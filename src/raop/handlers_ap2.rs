//! AP2 RTSP request handlers — pairing, encrypted SETUP, buffered audio, video.

use crate::codec::alac::AlacFormat;
use crate::crypto::pairing_homekit::{self, PairVerifyServer, SrpServer};
#[cfg(feature = "video")]
use crate::error::CryptoError;
use crate::error::{ProtocolError, ShairplayError};
use crate::proto::http::{HttpRequest, HttpResponse};
#[cfg(feature = "video")]
use crate::raop::rtp::RaopRtp;

use super::handlers_ap1::{RaopConnection, bind_addr_for, local_ip_from};

#[cfg(feature = "ap2")]
fn bind_tcp(addr: std::net::SocketAddr) -> Option<tokio::net::TcpListener> {
    let listener = std::net::TcpListener::bind(addr).ok()?;
    listener.set_nonblocking(true).ok()?;
    tokio::net::TcpListener::from_std(listener).ok()
}

#[cfg(feature = "ap2")]
fn bind_udp(addr: std::net::SocketAddr) -> Option<tokio::net::UdpSocket> {
    let socket = std::net::UdpSocket::bind(addr).ok()?;
    socket.set_nonblocking(true).ok()?;
    tokio::net::UdpSocket::from_std(socket).ok()
}

#[cfg(feature = "ap2")]
impl RaopConnection {
    /// Decouple network event stream listener spawning from high-level RTSP handlers.
    pub(crate) fn spawn_event_channel(
        &mut self,
        event_listener: tokio::net::TcpListener,
        event_channel_cipher: crate::crypto::chacha_transport::EncryptedChannel,
        rx: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
    ) {
        tokio::spawn(async move {
            if let Ok((stream, addr)) = event_listener.accept().await {
                tracing::info!(%addr, "RC event channel client connected");
                crate::raop::event_channel::EventChannel::handle_stream(
                    stream,
                    event_channel_cipher,
                    rx,
                )
                .await;
            }
        });
    }
}

#[cfg(feature = "ap2")]
/// AP2 pair-setup: SRP-6a + HomeKit pairing (M1→M5).
pub(crate) fn handle_pair_setup(
    conn: &mut RaopConnection,
    request: &HttpRequest,
    response: &mut HttpResponse,
) -> Option<Vec<u8>> {
    let data = request.data()?;
    response.add_header("Content-Type", "application/octet-stream");

    // Try AP2 TLV-based pairing first; fall back to AP1 if not valid TLV
    let tlv = match crate::crypto::tlv::TlvValues::decode(data) {
        Ok(t) if t.get(6).is_some() => t, // Must have State field
        _ => return super::handlers_ap1::handle_pair_setup(conn, request, response),
    };
    let state = *tlv.get(6)?.first()?;

    match state {
        1 => {
            tracing::info!("AP2 pair-setup M1 received");
            let mut srp = match SrpServer::new(conn.shared.pin.as_deref()) {
                Ok(srp) => srp,
                Err(e) => {
                    tracing::warn!("pair-setup M1 init failed: {e}");
                    conn.shared.handler.on_error(&ShairplayError::Crypto(e));
                    return Some(pairing_homekit::pairing_error_response(2));
                }
            };
            if let Err(e) = srp.process_m1(data) {
                tracing::warn!("pair-setup M1 failed: {e}");
                conn.shared.handler.on_error(&ShairplayError::Crypto(e));
                return Some(pairing_homekit::pairing_error_response(2));
            }
            let m2 = srp.build_m2();
            conn.srp_server = Some(srp);
            Some(m2)
        }
        3 => {
            let srp = conn.srp_server.as_mut()?;
            let ok = match srp.process_m3(data) {
                Ok(ok) => ok,
                Err(e) => {
                    tracing::warn!("pair-setup M3 failed: {e}");
                    conn.shared.handler.on_error(&ShairplayError::Crypto(e));
                    return None;
                }
            };
            let m4 = match srp.build_m4() {
                Ok(m4) => m4,
                Err(e) => {
                    tracing::warn!("pair-setup M4 build failed: {e}");
                    conn.shared.handler.on_error(&ShairplayError::Crypto(e));
                    return None;
                }
            };
            let (m4_has_proof, m4_error_code) = match crate::crypto::tlv::TlvValues::decode(&m4) {
                Ok(m4_tlv) => (
                    m4_tlv.get_type(crate::crypto::tlv::TlvType::Proof).is_some(),
                    m4_tlv
                        .get_type(crate::crypto::tlv::TlvType::Error)
                        .and_then(|v| v.first().copied()),
                ),
                Err(e) => {
                    tracing::debug!("pair-setup M4 TLV decode failed for summary: {e}");
                    (false, None)
                }
            };
            tracing::info!(
                ok,
                is_transient = srp.is_transient(),
                m4_has_proof,
                m4_error_code,
                m4_len = m4.len(),
                "AP2 pair-setup M3/M4 summary"
            );
            if ok && srp.is_transient() {
                conn.ap2_shared_secret = srp
                    .shared_secret()
                    .map(|s| zeroize::Zeroizing::new(s.to_vec()));
                conn.is_ap2 = true;
                tracing::info!("AP2 transient pair-setup complete");
            }
            Some(m4)
        }
        5 => {
            let srp = conn.srp_server.as_mut()?;
            match srp.process_m5(data) {
                Ok((client_id, client_pk)) => {
                    let m6 = srp
                        .build_m6(&conn.shared.device_id, &conn.shared.identity_seed)
                        .ok()?;
                    conn.shared.pairing_store.put(&client_id, client_pk);
                    tracing::info!(
                        client_id,
                        "AP2 normal pair-setup complete, client key stored"
                    );
                    Some(m6)
                }
                Err(e) => {
                    tracing::warn!("pair-setup M5 failed: {e}");
                    conn.shared.handler.on_error(&ShairplayError::Crypto(e));
                    let mut tlv = crate::crypto::tlv::TlvValues::new();
                    tlv.add(6, &[6]); // State=6
                    tlv.add(7, &[2]); // Error=Authentication
                    Some(tlv.encode())
                }
            }
        }
        _ => None,
    }
}

#[cfg(feature = "ap2")]
/// AP2 pair-verify: Ed25519 verify + HKDF shared secret derivation.
pub(crate) fn handle_pair_verify(
    conn: &mut RaopConnection,
    request: &HttpRequest,
    response: &mut HttpResponse,
) -> Option<Vec<u8>> {
    let data = request.data()?;
    response.add_header("Content-Type", "application/octet-stream");

    let tlv = match crate::crypto::tlv::TlvValues::decode(data) {
        Ok(t) if t.get(6).is_some() => t,
        _ => {
            tracing::debug!(
                data_len = data.len(),
                "pair-verify: no TLV state, falling back to legacy"
            );
            return super::handlers_ap1::handle_pair_verify(conn, request, response);
        }
    };
    let state = *tlv.get(6)?.first()?;
    tracing::debug!(state, data_len = data.len(), "pair-verify TLV state");

    match state {
        1 => {
            tracing::info!("AP2 pair-verify M1 received");
            let mut pv = PairVerifyServer::new(&conn.shared.device_id, &conn.shared.identity_seed);
            match pv.process_m1_build_m2(data) {
                Ok(m2) => {
                    tracing::debug!(m2_len = m2.len(), "pair-verify M2 built");
                    // Store ECDH shared secret immediately (needed for video even if M3 never arrives)
                    conn.pair_verify_secret = Some(*pv.ecdh_shared_secret());
                    conn.pair_verify = Some(pv);
                    Some(m2)
                }
                Err(e) => {
                    tracing::warn!("pair-verify M1 failed: {e}");
                    conn.shared.handler.on_error(&ShairplayError::Crypto(e));
                    None
                }
            }
        }
        3 => {
            let pv = conn.pair_verify.as_mut()?;
            let store = conn.shared.pairing_store.clone();
            match pv.process_m3_build_m4(data, Some(&|id| store.get(id))) {
                Ok(m4) => {
                    conn.pair_verify_secret = pv.shared_secret().copied();
                    conn.ap2_shared_secret = pv
                        .shared_secret()
                        .map(|s| zeroize::Zeroizing::new(s.to_vec()));
                    conn.is_ap2 = true;
                    tracing::info!("AP2 pair-verify complete, encrypted RTSP active");
                    Some(m4)
                }
                Err(e) => {
                    tracing::warn!("pair-verify M3 failed: {e}");
                    conn.shared.handler.on_error(&ShairplayError::Crypto(e));
                    None
                }
            }
        }
        _ => None,
    }
}

#[cfg(feature = "ap2")]
/// AP2 GET /info: return device capabilities as binary plist.
pub(crate) fn handle_info(
    conn: &mut RaopConnection,
    _request: &HttpRequest,
    response: &mut HttpResponse,
) -> Option<Vec<u8>> {
    use crate::raop::config;

    let (_, vk) = crate::crypto::pairing_homekit::identity_keypair(&conn.shared.identity_seed);
    let pk_hex: String = vk.as_bytes().iter().map(|b| format!("{b:02x}")).collect();

    let hw = crate::util::hwaddr_airplay(&conn.shared.hwaddr);
    let requires_pin_pairing = conn.shared.pin.is_some();
    let already_paired = conn.shared.pairing_store.has_any_pairing();
    let features = config::ap2_features_for_pairing(requires_pin_pairing);
    let status_flags = config::ap2_status_flags(requires_pin_pairing, already_paired);

    let mut dict = plist::Dictionary::new();
    dict.insert("deviceID".into(), plist::Value::String(hw.clone()));
    dict.insert("macAddress".into(), plist::Value::String(hw));
    dict.insert(
        "pi".into(),
        plist::Value::String(conn.shared.pairing_id.clone()),
    );
    dict.insert(
        "name".into(),
        plist::Value::String(conn.shared.airplay_name.clone()),
    );
    dict.insert(
        "features".into(),
        plist::Value::Integer((features as i64).into()),
    );
    dict.insert(
        "model".into(),
        plist::Value::String(config::GLOBAL_MODEL.into()),
    );
    dict.insert(
        "protocolVersion".into(),
        plist::Value::String(config::AP2_PROTOVERS.into()),
    );
    dict.insert(
        "sourceVersion".into(),
        plist::Value::String(config::AP2_SRCVERS.into()),
    );
    dict.insert(
        "statusFlags".into(),
        plist::Value::Integer((status_flags as i64).into()),
    );
    dict.insert("pk".into(), plist::Value::String(pk_hex));

    // Video: advertise a display so the iPhone offers screen mirroring
    #[cfg(feature = "video")]
    if conn.shared.video_handler.is_some() {
        let display = plist::Dictionary::from_iter([
            (
                "widthPixels".to_string(),
                plist::Value::Integer(config::MIRRORING_WIDTH.into()),
            ),
            (
                "heightPixels".to_string(),
                plist::Value::Integer(config::MIRRORING_HEIGHT.into()),
            ),
            (
                "uuid".to_string(),
                plist::Value::String(config::MIRRORING_UUID.into()),
            ),
            (
                "maxFPS".to_string(),
                plist::Value::Integer(config::MIRRORING_FPS.into()),
            ),
            (
                "features".to_string(),
                plist::Value::Integer(config::MIRRORING_FEATURES.into()),
            ),
        ]);
        dict.insert(
            "displays".into(),
            plist::Value::Array(vec![plist::Value::Dictionary(display)]),
        );
    }

    let keys: Vec<&str> = dict.keys().map(String::as_str).collect();
    tracing::debug!(
        ?keys,
        features = format_args!("{features:#x}"),
        status_flags = format_args!("{status_flags:#x}"),
        requires_pin_pairing,
        already_paired,
        "AP2 /info response summary"
    );

    response.set_plist_body(&dict)
}

#[cfg(feature = "ap2")]
/// AP2 `/pair-pin-start`: acknowledge that the accessory is ready for PIN entry.
///
/// macOS sends this after seeing PIN-required mDNS/status flags and aborts
/// normal pair-setup if the receiver answers 404.
pub(crate) fn handle_pair_pin_start(
    _conn: &mut RaopConnection,
    _request: &HttpRequest,
    response: &mut HttpResponse,
) -> Option<Vec<u8>> {
    response.add_header("Content-Type", "application/octet-stream");
    None
}

#[cfg(feature = "ap2")]
/// AP2 `/pair-setup-pin`: PIN-pairing setup variant used by some senders.
///
/// The payload and state machine are handled by the regular AP2 pair-setup path.
pub(crate) fn handle_pair_setup_pin(
    conn: &mut RaopConnection,
    request: &HttpRequest,
    response: &mut HttpResponse,
) -> Option<Vec<u8>> {
    tracing::debug!("Routing /pair-setup-pin through AP2 pair-setup handler");
    handle_pair_setup(conn, request, response)
}

#[cfg(feature = "ap2")]
/// Build the `updateInfo` `POST /command` message queued on a freshly-opened
/// event channel (status flags, features, model, versions). Identical for the
/// RC-only and normal event channels.
fn build_update_info_message(
    requires_pin_pairing: bool,
    already_paired: bool,
    device_id: &str,
    pairing_id: &str,
    airplay_name: &str,
    hwaddr: &[u8],
) -> Option<Vec<u8>> {
    use crate::raop::config;

    let mut update_info = plist::Dictionary::new();
    update_info.insert("type".into(), plist::Value::String("updateInfo".into()));
    let mut value = plist::Dictionary::new();
    let hw = crate::util::hwaddr_airplay(hwaddr);
    value.insert("deviceID".into(), plist::Value::String(device_id.to_string()));
    value.insert("macAddress".into(), plist::Value::String(hw));
    value.insert("pi".into(), plist::Value::String(pairing_id.to_string()));
    value.insert("name".into(), plist::Value::String(airplay_name.to_string()));
    value.insert(
        "statusFlags".into(),
        plist::Value::Integer(
            (config::ap2_status_flags(requires_pin_pairing, already_paired) as i64).into(),
        ),
    );
    value.insert(
        "features".into(),
        plist::Value::Integer((config::ap2_features_for_pairing(requires_pin_pairing) as i64).into()),
    );
    value.insert(
        "model".into(),
        plist::Value::String(config::GLOBAL_MODEL.into()),
    );
    value.insert(
        "sourceVersion".into(),
        plist::Value::String(config::AP2_SRCVERS.into()),
    );
    value.insert(
        "protocolVersion".into(),
        plist::Value::String(config::AP2_PROTOVERS.into()),
    );
    update_info.insert("value".into(), plist::Value::Dictionary(value));

    let mut body = Vec::new();
    plist::to_writer_binary(&mut body, &update_info).ok()?;
    let rtsp = format!(
        "POST /command RTSP/1.0\r\nContent-Length: {}\r\nContent-Type: application/x-apple-binary-plist\r\nCSeq: 0\r\n\r\n",
        body.len()
    );
    let mut msg = rtsp.into_bytes();
    msg.extend_from_slice(&body);
    Some(msg)
}

#[cfg(feature = "ap2")]
/// AP2 SETUP: configure streams (type 96/103/110/130), event channel, timing.
pub(crate) fn handle_setup(
    conn: &mut RaopConnection,
    request: &HttpRequest,
    response: &mut HttpResponse,
) -> Option<Vec<u8>> {
    let Some(data) = request.data() else {
        tracing::warn!("AP2 SETUP missing request body");
        response.set_disconnect(true);
        return None;
    };
    let plist_val: plist::Value = match plist::from_bytes(data) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!("AP2 SETUP invalid plist body: {e}");
            response.set_disconnect(true);
            return None;
        }
    };
    let Some(dict) = plist_val.as_dictionary() else {
        tracing::warn!("AP2 SETUP plist is not a dictionary");
        response.set_disconnect(true);
        return None;
    };
    let keys: Vec<_> = dict.keys().collect();
    let has_streams = dict.get("streams").is_some();
    let is_mirror = dict
        .get("isScreenMirroringSession")
        .and_then(|v| v.as_boolean())
        .unwrap_or(false);
    let has_ekey = dict.get("ekey").is_some();
    let timing = dict
        .get("timingProtocol")
        .and_then(|v| v.as_string())
        .unwrap_or("");
    let timing_peer_info_summary = dict
        .get("timingPeerInfo")
        .and_then(plist::Value::as_dictionary)
        .map(summarize_timing_peer_info)
        .unwrap_or_else(|| "none".to_string());
    let timing_peer_list_len = dict
        .get("timingPeerList")
        .and_then(plist::Value::as_array)
        .map(|v| v.len())
        .unwrap_or(0);
    tracing::info!(
        ?keys,
        has_streams,
        is_mirror,
        has_ekey,
        timing,
        timing_peer_info = %timing_peer_info_summary,
        timing_peer_list_len,
        "SETUP plist"
    );

    let resp_dict = if let Some(streams) = dict.get("streams").and_then(|v| v.as_array()) {
        match setup_streams(conn, streams) {
            Some(dict) => dict,
            None => {
                tracing::warn!("AP2 stream SETUP rejected");
                response.set_disconnect(true);
                return None;
            }
        }
    } else {
        match setup_initial(conn, dict) {
            Some(dict) => dict,
            None => {
                tracing::warn!("AP2 initial SETUP rejected");
                response.set_disconnect(true);
                return None;
            }
        }
    };

    tracing::debug!(summary = %summarize_setup_response(&resp_dict), "SETUP response summary");
    response.set_plist_body(&resp_dict)
}

#[cfg(feature = "ap2")]
fn summarize_setup_response(dict: &plist::Dictionary) -> String {
    let mut keys: Vec<&str> = dict.keys().map(String::as_str).collect();
    keys.sort_unstable();
    let mut summary = format!("keys={}", keys.join(","));

    if let Some(event_port) = dict
        .get("eventPort")
        .and_then(plist::Value::as_unsigned_integer)
    {
        summary.push_str(&format!(" eventPort={event_port}"));
    }

    if let Some(timing_port) = dict
        .get("timingPort")
        .and_then(plist::Value::as_unsigned_integer)
    {
        summary.push_str(&format!(" timingPort={timing_port}"));
    }

    if let Some(tpi) = dict
        .get("timingPeerInfo")
        .and_then(plist::Value::as_dictionary)
    {
        if let Some(id) = tpi.get("ID").and_then(plist::Value::as_string) {
            summary.push_str(&format!(" timingPeerInfo.ID={id}"));
        }
        if let Some(addrs) = tpi.get("Addresses").and_then(plist::Value::as_array) {
            let addresses: Vec<&str> = addrs
                .iter()
                .filter_map(plist::Value::as_string)
                .collect();
            if !addresses.is_empty() {
                summary.push_str(&format!(" timingPeerInfo.Addresses={}", addresses.join("|")));
            }
        }
    }

    if let Some(streams) = dict.get("streams").and_then(plist::Value::as_array)
        && let Some(stream0) = streams.first().and_then(plist::Value::as_dictionary)
    {
        let stream_type = stream0
            .get("type")
            .and_then(plist::Value::as_unsigned_integer)
            .unwrap_or(0);
        let data_port = stream0
            .get("dataPort")
            .and_then(plist::Value::as_unsigned_integer)
            .unwrap_or(0);
        let control_port = stream0
            .get("controlPort")
            .and_then(plist::Value::as_unsigned_integer)
            .unwrap_or(0);
        summary.push_str(&format!(
            " streamType={stream_type} dataPort={data_port} controlPort={control_port}"
        ));
    }

    summary
}

#[cfg(feature = "ap2")]
fn summarize_timing_peer_info(tpi: &plist::Dictionary) -> String {
    let id = tpi
        .get("ID")
        .and_then(plist::Value::as_string)
        .unwrap_or("-");
    let addresses = tpi
        .get("Addresses")
        .and_then(plist::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(plist::Value::as_string)
                .collect::<Vec<_>>()
                .join("|")
        })
        .unwrap_or_else(|| "-".to_string());
    let clock_id = tpi
        .get("ClockID")
        .and_then(plist::Value::as_string)
        .unwrap_or("-");
    let supports_clock_port_matching_override = tpi
        .get("SupportsClockPortMatchingOverride")
        .and_then(plist::Value::as_boolean)
        .unwrap_or(false);

    format!(
        "ID={id} Addresses={addresses} ClockID={clock_id} SupportsClockPortMatchingOverride={supports_clock_port_matching_override}"
    )
}

#[cfg(feature = "ap2")]
fn timing_peer_identity(conn: &RaopConnection) -> String {
    let local_ip = local_ip_from(conn);
    match (local_ip, conn.remote_socket) {
        (std::net::IpAddr::V6(local_v6), std::net::SocketAddr::V6(remote_v6))
            if local_v6.is_unicast_link_local() && remote_v6.scope_id() != 0 =>
        {
            format!("{local_v6}%{}", remote_v6.scope_id())
        }
        _ => local_ip.to_string(),
    }
}

#[cfg(feature = "ap2")]
/// Stream SETUP (`streams` present): dispatch by stream type, then add the shared control port.
fn setup_streams(conn: &mut RaopConnection, streams: &[plist::Value]) -> Option<plist::Dictionary> {
    // Stream SETUP — type 96 (realtime) or type 103 (buffered) or type 110 (video)
    let stream0 = streams.first()?.as_dictionary()?;
    let stream_type = stream0.get("type")?.as_unsigned_integer()?;
    let stream_keys: Vec<_> = stream0.keys().collect();
    tracing::info!(stream_type, ?stream_keys, "Stream SETUP");

    let mut stream_resp = plist::Dictionary::new();
    stream_resp.insert("type".into(), plist::Value::Integer(stream_type.into()));

    match stream_type {
        96 => setup_stream_realtime(conn, stream0, &mut stream_resp)?,
        103 => setup_stream_buffered(conn, stream0, &mut stream_resp)?,
        130 => setup_stream_rc(conn, stream0, &mut stream_resp)?,
        #[cfg(feature = "video")]
        110 => setup_stream_video(conn, stream0, &mut stream_resp)?,
        _ => {
            // Type 120 = Apple Music video (animated album art / music videos). Not implemented.
            tracing::warn!(stream_type, "Unknown AP2 stream type");
        }
    }

    // Control port (shared across streams)
    let ctrl_sock = std::net::UdpSocket::bind(bind_addr_for(conn)).ok()?;
    let ctrl_port = ctrl_sock.local_addr().ok()?.port();
    drop(ctrl_sock);
    stream_resp.insert(
        "controlPort".into(),
        plist::Value::Integer(ctrl_port.into()),
    );

    let mut resp_dict = plist::Dictionary::new();
    resp_dict.insert(
        "streams".into(),
        plist::Value::Array(vec![plist::Value::Dictionary(stream_resp)]),
    );
    Some(resp_dict)
}

#[cfg(feature = "ap2")]
/// Initial SETUP (no `streams`): capture FairPlay keys (video), establish the event
/// channel and timing, and return the response dictionary.
fn setup_initial(conn: &mut RaopConnection, dict: &plist::Dictionary) -> Option<plist::Dictionary> {
    let mut resp_dict = plist::Dictionary::new();
    let timing = dict
        .get("timingProtocol")
        .and_then(|v| v.as_string())
        .unwrap_or("None");

    // Capture FairPlay encryption keys for video.
    // The audio connection provides ekey (72 bytes, FairPlay-encrypted) + eiv (16 bytes).
    // The video connection (separate RTSP session) reads them from shared state.
    #[cfg(feature = "video")]
    {
        if let Some(ekey_data) = dict.get("ekey").and_then(|v| v.as_data())
            && ekey_data.len() == 72
            && let Ok(input) = <[u8; 72]>::try_from(ekey_data)
        {
            match conn.fairplay.decrypt(&input) {
                Ok(fp_key) => {
                    // SHA-512 two-step: hash FairPlay key with ECDH shared secret
                    // Stage 2: hash with ECDH only if AP2 pairing was used.
                    // With UxPlay-style features (bit 27 off), no pairing occurs
                    // and the raw FairPlay key is used directly.
                    let derived = if let Some(ref secret) = conn.ap2_shared_secret {
                        use sha2::{Digest, Sha512};
                        let mut hasher = Sha512::new();
                        hasher.update(fp_key);
                        hasher.update(secret.as_slice());
                        let hash = hasher.finalize();
                        let mut key = [0u8; 16];
                        key.copy_from_slice(&hash[..16]);
                        key
                    } else {
                        fp_key
                    };
                    conn.ekey = Some(derived);
                    // Store in shared state for the video connection
                    if let Ok(mut shared) = conn.shared.video_ekey.write() {
                        *shared = Some(derived);
                        tracing::debug!("Video ekey stored in shared state");
                    }
                }
                Err(e) => {
                    tracing::warn!("FairPlay decrypt failed: {e:?}");
                    conn.shared.handler.on_error(&ShairplayError::Crypto(e));
                }
            }
        }
        if let Some(eiv_data) = dict.get("eiv").and_then(|v| v.as_data())
            && let Ok(iv) = <[u8; 16]>::try_from(eiv_data)
        {
            conn.eiv = Some(iv);
            if let Ok(mut shared) = conn.shared.video_eiv.write() {
                *shared = Some(iv);
                tracing::debug!("Video eiv stored in shared state");
            }
        }
    }

    let is_rc_only = dict
        .get("isRemoteControlOnly")
        .and_then(|v| v.as_boolean())
        .unwrap_or(false);

    if is_rc_only {
        tracing::info!("Remote Control Only connection - establishing event channel");

        let event_port_resp = if let Some(shared_secret) = conn.ap2_shared_secret.as_ref() {
            let event_listener = bind_tcp(bind_addr_for(conn))?;
            let event_port = event_listener.local_addr().ok()?.port();

            if let Ok(event_channel_cipher) =
                crate::crypto::chacha_transport::EncryptedChannel::events(shared_secret.as_slice())
            {
                let event_sender = {
                    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();

                    if let Some(msg) = build_update_info_message(
                        conn.shared.pin.is_some(),
                        conn.shared.pairing_store.has_any_pairing(),
                        &conn.shared.device_id,
                        &conn.shared.pairing_id,
                        &conn.shared.airplay_name,
                        &conn.shared.hwaddr,
                    ) {
                        let _ = tx.send(msg);
                        tracing::debug!("updateInfo queued for RC event channel");
                    }

                    let sender = crate::raop::event_channel::EventSender::from_tx(tx);
                    conn.spawn_event_channel(event_listener, event_channel_cipher, rx);
                    sender
                };
                conn.event_sender = Some(event_sender);
            }
            event_port as u64
        } else {
            0
        };

        resp_dict.insert(
            "eventPort".into(),
            plist::Value::Integer(event_port_resp.into()),
        );

        return Some(resp_dict);
    }

    if timing == "PTP" {
        let mut tpi = plist::Dictionary::new();
        let self_ip = timing_peer_identity(conn);
        let req_timing_peer = dict.get("timingPeerInfo").and_then(plist::Value::as_dictionary);
        let timing_peer_id = req_timing_peer
            .and_then(|peer| peer.get("ID").and_then(plist::Value::as_string))
            .map(str::to_string)
            .unwrap_or_else(|| conn.shared.pairing_id.clone());
        let supports_clock_port_matching_override = req_timing_peer
            .and_then(|peer| {
                peer.get("SupportsClockPortMatchingOverride")
                    .and_then(plist::Value::as_boolean)
            })
            .unwrap_or(false);
        tracing::debug!(self_ip, "timingPeerInfo address");
        let addrs = vec![plist::Value::String(self_ip.clone())];
        tpi.insert("Addresses".into(), plist::Value::Array(addrs));
        tpi.insert("ID".into(), plist::Value::String(timing_peer_id));
        tpi.insert(
            "SupportsClockPortMatchingOverride".into(),
            plist::Value::Boolean(supports_clock_port_matching_override),
        );
        let tpi_value = plist::Value::Dictionary(tpi);
        resp_dict.insert("timingPeerInfo".into(), tpi_value.clone());
        resp_dict.insert("timingPeerList".into(), plist::Value::Array(vec![tpi_value]));
    }

    // Bind event port on same address family as the client connection
    let event_listener = bind_tcp(bind_addr_for(conn))?;
    let event_port = event_listener.local_addr().ok()?.port();
    tracing::info!(event_port, "Event channel opened");

    // Derive event channel encryption keys from shared secret (AP2 only).
    // In legacy mode there's no shared secret — skip the encrypted event channel.
    if let Some(shared_secret) = conn.ap2_shared_secret.as_ref()
        && let Ok(event_channel_cipher) =
            crate::crypto::chacha_transport::EncryptedChannel::events(shared_secret.as_slice())
    {
        // Spawn bidirectional event channel
        let event_sender = {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();

            // Queue updateInfo so it's sent immediately when client connects
            if let Some(msg) = build_update_info_message(
                conn.shared.pin.is_some(),
                conn.shared.pairing_store.has_any_pairing(),
                &conn.shared.device_id,
                &conn.shared.pairing_id,
                &conn.shared.airplay_name,
                &conn.shared.hwaddr,
            ) {
                let _ = tx.send(msg);
                tracing::debug!("updateInfo queued for event channel");
            }

            let sender = crate::raop::event_channel::EventSender::from_tx(tx);
            tokio::spawn(async move {
                if let Ok((stream, addr)) = event_listener.accept().await {
                    tracing::info!(%addr, "Event channel client connected");
                    crate::raop::event_channel::EventChannel::handle_stream(
                        stream,
                        event_channel_cipher,
                        rx,
                    )
                    .await;
                }
            });
            sender
        };
        conn.event_sender = Some(event_sender);
    }

    // In legacy mode, event channel is not encrypted — return port 0 like UxPlay.
    let event_port_resp = if conn.ap2_shared_secret.is_some() {
        event_port as u64
    } else {
        0
    };
    resp_dict.insert(
        "eventPort".into(),
        plist::Value::Integer(event_port_resp.into()),
    );

    // Legacy mode: bind a standalone NTP timing socket and return its port.
    // The iPhone needs NTP sync before it sends the stream SETUP.
    // RaopRtp is created later in the stream SETUP with real ALAC parameters.
    #[cfg(feature = "video")]
    let timing_port = if !conn.is_ap2 && conn.ekey.is_some() {
        let timing_rport = dict
            .get("timingPort")
            .and_then(|v| v.as_unsigned_integer())
            .unwrap_or(0) as u16;
        let tport = bind_udp(bind_addr_for(conn))
            .and_then(|tsock| {
                let local_port = tsock.local_addr().ok()?.port();
                let mut remote_timing = conn.remote_socket;
                remote_timing.set_port(timing_rport);
                crate::raop::ntp::spawn_ntp_responder(tsock, remote_timing);
                Some(local_port)
            })
            .unwrap_or(0);
        tracing::debug!(tport, timing_rport, "Legacy video: NTP timing socket bound");
        tport
    } else {
        0
    };
    #[cfg(not(feature = "video"))]
    let timing_port: u16 = 0;

    resp_dict.insert(
        "timingPort".into(),
        plist::Value::Integer((timing_port as u64).into()),
    );

    tracing::debug!(
        timing,
        has_shared_secret = conn.ap2_shared_secret.is_some(),
        event_port_response = event_port_resp,
        timing_port,
        "AP2 initial SETUP response values"
    );

    Some(resp_dict)
}

#[cfg(feature = "ap2")]
/// Stream type 96 — realtime ALAC (ChaCha20 per-packet), or legacy AES-CBC ALAC under `video`.
fn setup_stream_realtime(
    conn: &mut RaopConnection,
    stream0: &plist::Dictionary,
    stream_resp: &mut plist::Dictionary,
) -> Option<()> {
    let sr = stream0
        .get("sr")
        .and_then(|v| v.as_unsigned_integer())
        .unwrap_or(44100);
    let spf = stream0
        .get("spf")
        .and_then(|v| v.as_unsigned_integer())
        .unwrap_or(352);
    let audio_format = stream0
        .get("audioFormat")
        .and_then(|v| v.as_unsigned_integer())
        .unwrap_or(0) as u32;
    let alac_format = AlacFormat::from_audio_format(audio_format).unwrap_or(AlacFormat {
        sample_rate: sr as u32,
        bit_depth: 16,
        channels: 2,
    });
    let shk = stream0
        .get("shk")
        .and_then(|v| v.as_data())
        .and_then(crate::crypto::chacha_transport::StreamSharedKey::from_slice);

    if let Some(shk) = shk {
        // AP2 realtime ALAC — ChaCha20-Poly1305 per-packet encryption.
        tracing::info!(
            stream_type = 96,
            sample_rate = sr,
            samples_per_frame = spf,
            audio_format,
            alac_format = ?alac_format,
            "AP2 realtime ALAC (ChaCha20)"
        );
        if AlacFormat::from_audio_format(audio_format).is_none() {
            tracing::warn!(
                audio_format,
                sample_rate = sr,
                "Unknown AP2 realtime ALAC audioFormat; falling back to SETUP sr and 16-bit stereo"
            );
        }
        let socket = bind_udp(bind_addr_for(conn))?;
        let audio_port = socket.local_addr().ok()?.port();

        let handler = conn.shared.handler.clone();
        let output_config = crate::raop::realtime_audio::OutputConfig {
            source_sample_rate: alac_format.sample_rate,
            samples_per_frame: spf as u32,
            channels: alac_format.channels,
            bit_depth: alac_format.bit_depth,
            sample_rate: conn.shared.output_sample_rate,
            max_channels: conn.shared.output_max_channels,
        };

        let handle = tokio::spawn(crate::raop::realtime_audio::run(
            socket,
            shk,
            handler,
            output_config,
        ));
        conn.shared
            .set_active_audio(Box::new(move || handle.abort()));

        stream_resp.insert("dataPort".into(), plist::Value::Integer(audio_port.into()));
    } else {
        // Legacy ALAC — only available with video feature (UxPlay-style features).
        #[cfg(feature = "video")]
        {
            tracing::info!(
                stream_type = 96,
                sample_rate = sr,
                "Legacy ALAC (AES-CBC via ekey)"
            );

            let aes_key = conn.ekey.unwrap_or([0u8; 16]);
            let aes_iv = conn.eiv.unwrap_or([0u8; 16]);
            let fmtp = format!("96 {spf} 0 16 40 10 14 2 255 0 0 {sr}");
            conn.raop_rtp = RaopRtp::new(
                conn.shared.handler.clone(),
                crate::raop::rtp::RtpConfig {
                    remote: conn.remote_socket.ip().to_string(),
                    local_addr: local_ip_from(conn),
                    rtpmap: "96 AppleLossless".to_string(),
                    fmtp: Some(fmtp),
                    encryption: Some(crate::raop::rtp::RtpEncryption {
                        key: aes_key,
                        iv: aes_iv,
                    }),
                    output_sample_rate: conn.shared.output_sample_rate,
                    remote_socket: conn.remote_socket,
                },
            );
            if let Some(rtp) = &mut conn.raop_rtp {
                let control_port = stream0
                    .get("controlPort")
                    .and_then(|v| v.as_unsigned_integer())
                    .unwrap_or(0) as u16;
                let (cport, _tport, dport) = rtp.start(true, control_port, 0).ok()?;
                stream_resp.insert("dataPort".into(), plist::Value::Integer(dport.into()));
                stream_resp.insert("controlPort".into(), plist::Value::Integer(cport.into()));
            }
        }
        #[cfg(not(feature = "video"))]
        {
            tracing::warn!("Type 96 without shk — requires video feature");
            conn.shared
                .handler
                .on_error(&ShairplayError::Protocol(ProtocolError::InvalidRtsp(
                    "realtime (type 96) SETUP requires a shared key or the video feature".into(),
                )));
            return None;
        }
    }
    Some(())
}

#[cfg(feature = "ap2")]
/// Stream type 103 — buffered audio over TCP with a timed playout buffer.
fn setup_stream_buffered(
    conn: &mut RaopConnection,
    stream0: &plist::Dictionary,
    stream_resp: &mut plist::Dictionary,
) -> Option<()> {
    let audio_format = stream0
        .get("audioFormat")
        .and_then(|v| v.as_unsigned_integer())
        .unwrap_or(0);
    tracing::info!(
        stream_type = 103,
        audio_format,
        "AP2 buffered audio stream setup"
    );

    let shk = stream0.get("shk").and_then(|v| v.as_data()).unwrap_or(&[]);
    let Some(shk) = crate::crypto::chacha_transport::StreamSharedKey::from_slice(shk) else {
        tracing::warn!("Invalid buffered stream setup key");
        conn.shared
            .handler
            .on_error(&ShairplayError::Protocol(ProtocolError::InvalidRtsp(
                "buffered (type 103) SETUP contains invalid key material".into(),
            )));
        return None;
    };

    let listener = bind_tcp(bind_addr_for(conn))?;
    let audio_port = listener.local_addr().ok()?.port();
    tracing::info!(audio_port, "Buffered audio TCP port opened");

    let handler = conn.shared.handler.clone();
    let output_config = crate::raop::buffered_audio::OutputConfig {
        sample_rate: conn.shared.output_sample_rate,
        max_channels: conn.shared.output_max_channels,
    };

    let proc = crate::raop::buffered_audio::BufferedAudioProcessor { listener };
    let cmd_tx = proc.start(shk, output_config, handler);
    conn.playout_cmd = Some(cmd_tx.clone());
    conn.shared.set_active_audio(Box::new(move || {
        let _ = cmd_tx.send(crate::raop::buffered_audio::PlayoutCommand::Stop);
    }));

    stream_resp.insert("dataPort".into(), plist::Value::Integer(audio_port.into()));
    stream_resp.insert(
        "audioBufferSize".into(),
        plist::Value::Integer(i64::from(conn.shared.audio_buffer_size).into()),
    );
    Some(())
}

#[cfg(feature = "ap2")]
/// Stream type 130 — remote-control data channel (acknowledged on PTP, opened on RC).
fn setup_stream_rc(
    conn: &mut RaopConnection,
    stream0: &plist::Dictionary,
    stream_resp: &mut plist::Dictionary,
) -> Option<()> {
    tracing::info!("Remote Control stream setup (type 130)");

    // On PTP connections, type 130 is just acknowledged.
    // On RC connections, it sets up an encrypted data channel.
    if let Some(_seed) = stream0.get("seed").and_then(|v| v.as_unsigned_integer()) {
        let data_listener = bind_tcp(bind_addr_for(conn))?;
        let data_port = data_listener.local_addr().ok()?.port();
        tracing::debug!(data_port, "RC data channel opened");

        tokio::spawn(async move {
            if let Ok((_, addr)) = data_listener.accept().await {
                tracing::info!(%addr, "RC data channel client connected");
            }
        });

        stream_resp.insert("streamID".into(), plist::Value::Integer(1_i64.into()));
        stream_resp.insert("dataPort".into(), plist::Value::Integer(data_port.into()));
    } else {
        stream_resp.insert("streamID".into(), plist::Value::Integer(1_i64.into()));
    }
    Some(())
}

#[cfg(feature = "video")]
/// Stream type 110 — screen-mirroring video. Derives the per-stream AES key/IV
/// (see [`crate::crypto::video_key`]) and spawns the video receiver.
fn setup_stream_video(
    conn: &mut RaopConnection,
    stream0: &plist::Dictionary,
    stream_resp: &mut plist::Dictionary,
) -> Option<()> {
    let stream_connection_id = match stream0
        .get("streamConnectionID")
        .and_then(|v| v.as_signed_integer())
    {
        Some(id) if id < 0 => {
            tracing::warn!(
                stream_connection_id = id,
                "AP2 video streamConnectionID is negative"
            );
            conn.shared
                .handler
                .on_error(&ShairplayError::Crypto(CryptoError::FairPlay(
                    "video stream setup failed".into(),
                )));
            return None;
        }
        Some(id) => id as u64,
        None => 0,
    };
    tracing::info!(
        stream_type = 110,
        stream_connection_id,
        "AP2 video stream setup"
    );

    // Seed is either the audio AES key directly (Stage-3) or
    // eaesKey = SHA-512(fairplay_key ‖ ecdh) (full FairPlay + ECDH path).
    let (ekey, eiv) = if let Some(aeskey_audio) = conn
        .ekey
        .or_else(|| conn.shared.video_ekey.read().ok()?.as_ref().copied())
    {
        tracing::debug!("Video key: Stage 3 derivation from aeskey_audio");
        crate::crypto::video_key::derive_stream_key_iv(&aeskey_audio, stream_connection_id)
    } else if let Some(ecdh) = conn.pair_verify_secret.as_ref() {
        let fp_key = conn.shared.video_ekey.read().ok().and_then(|k| *k);
        if let Some(fp_key) = fp_key {
            let eaes_key = crate::crypto::video_key::derive_eaes_key(&fp_key, ecdh);
            crate::crypto::video_key::derive_stream_key_iv(&eaes_key, stream_connection_id)
        } else {
            // iOS 18+ with HomeKit pairing does not send ekey; derivation is unsolved
            // (see AP2-STATUS.md). Decline the stream rather than installing a zeroed key
            // and feeding the app undecryptable "garbage" NAL units.
            tracing::warn!(
                "Video: no ekey available — iOS 18 HomeKit video decryption unsupported; declining stream"
            );
            conn.shared
                .handler
                .on_error(&ShairplayError::Crypto(CryptoError::FairPlay(
                    "video stream setup failed".into(),
                )));
            return None;
        }
    } else {
        tracing::warn!("Video stream: no encryption keys available");
        conn.shared
            .handler
            .on_error(&ShairplayError::Crypto(CryptoError::FairPlay(
                "video stream setup failed".into(),
            )));
        return None;
    };

    let cipher = crate::crypto::video_cipher::VideoCipher::new(&ekey, &eiv);

    let listener = bind_tcp(bind_addr_for(conn))?;
    let video_port = listener.local_addr().ok()?.port();
    tracing::info!(video_port, "Video stream TCP port opened");

    if let Some(vh) = &conn.shared.video_handler {
        let session = vh.video_init();
        let expected_peer_ip = conn.remote_socket.ip();
        tokio::spawn(crate::raop::video_stream::run(
            listener,
            expected_peer_ip,
            cipher,
            session,
        ));
    }

    stream_resp.insert("dataPort".into(), plist::Value::Integer(video_port.into()));
    Some(())
}

#[cfg(feature = "ap2")]
/// AP2 RECORD: start buffered audio playout.
pub(crate) fn handle_record(
    _conn: &mut RaopConnection,
    _request: &HttpRequest,
    response: &mut HttpResponse,
) -> Option<Vec<u8>> {
    tracing::debug!("RECORD");
    response.add_header("Audio-Latency", "0");
    None
}

#[cfg(feature = "ap2")]
/// AP2 SETRATEANCHORTI: set PTP anchor for timed playout.
pub(crate) fn handle_set_rate_anchor_time(
    conn: &mut RaopConnection,
    request: &HttpRequest,
    _response: &mut HttpResponse,
) -> Option<Vec<u8>> {
    let data = request.data()?;
    let plist_val: plist::Value = plist::from_bytes(data).ok()?;
    let dict = plist_val.as_dictionary()?;

    let rate = dict
        .get("rate")
        .and_then(|v| v.as_unsigned_integer())
        .unwrap_or(0) as u32;
    let rtp_time = dict
        .get("rtpTime")
        .and_then(|v| v.as_unsigned_integer())
        .unwrap_or(0) as u32;
    let net_secs = dict
        .get("networkTimeSecs")
        .and_then(|v| v.as_unsigned_integer())
        .unwrap_or(0);
    let net_frac = dict
        .get("networkTimeFrac")
        .and_then(|v| v.as_unsigned_integer())
        .unwrap_or(0);

    // Convert network time to nanoseconds (saturating: net_secs is peer-supplied).
    let frac_ns = ((net_frac >> 32) * 1_000_000_000) >> 32;
    let anchor_time_ns = net_secs
        .saturating_mul(1_000_000_000)
        .saturating_add(frac_ns);

    if rate & 1 != 0 {
        tracing::info!(rtp_time, anchor_time_ns, "AP2 play start");
    } else {
        tracing::info!("AP2 play pause");
    }

    if let Some(cmd) = &conn.playout_cmd {
        let _ = cmd.send(crate::raop::buffered_audio::PlayoutCommand::SetRate {
            anchor_rtp: rtp_time,
            anchor_time_ns,
            rate,
        });
    }

    None
}

#[cfg(feature = "ap2")]
/// AP2 SETPEERS: receive PTP peer addresses (informational).
pub(crate) fn handle_set_peers(
    _conn: &mut RaopConnection,
    request: &HttpRequest,
    _response: &mut HttpResponse,
) -> Option<Vec<u8>> {
    if let Some(data) = request.data()
        && let Ok(plist_val) = plist::from_bytes::<plist::Value>(data)
        && let Some(arr) = plist_val.as_array()
    {
        let peers: Vec<&str> = arr.iter().filter_map(|v| v.as_string()).collect();
        tracing::debug!(?peers, "SETPEERS");
    }
    None
}

#[cfg(feature = "ap2")]
/// AP2 FLUSHBUFFERED: flush playout buffer up to sequence/timestamp.
pub(crate) fn handle_flush_buffered(
    conn: &mut RaopConnection,
    request: &HttpRequest,
    _response: &mut HttpResponse,
) -> Option<Vec<u8>> {
    if let Some(data) = request.data()
        && let Ok(plist_val) = plist::from_bytes::<plist::Value>(data)
    {
        let dict = plist_val.as_dictionary();
        let from_seq = dict
            .and_then(|d| d.get("flushFromSeq"))
            .and_then(|v| v.as_unsigned_integer())
            .unwrap_or(0) as u32;
        let until_seq = dict
            .and_then(|d| d.get("flushUntilSeq"))
            .and_then(|v| v.as_unsigned_integer())
            .unwrap_or(0) as u32;
        tracing::debug!(from_seq, until_seq, "FLUSHBUFFERED");
        if let Some(cmd) = &conn.playout_cmd {
            let _ = cmd.send(crate::raop::buffered_audio::PlayoutCommand::Flush {
                from_seq,
                until_seq,
            });
        }
    }
    None
}

// --- AP2 POST sub-handlers ---

#[cfg(feature = "ap2")]
fn plist_number(value: &plist::Value) -> Option<f64> {
    value
        .as_real()
        .or_else(|| value.as_signed_integer().map(|v| v as f64))
        .or_else(|| value.as_unsigned_integer().map(|v| v as f64))
}

#[cfg(feature = "ap2")]
fn volume_key_candidate(key: &str) -> bool {
    let key_lc = key.to_ascii_lowercase();
    if !key_lc.contains("volume") {
        return false;
    }

    // Capability descriptors are not live volume values.
    !key_lc.contains("capab")
}

#[cfg(feature = "ap2")]
fn find_volume_scalar(value: &plist::Value) -> Option<f64> {
    if let Some(dict) = value.as_dictionary() {
        for (key, entry) in dict {
            if volume_key_candidate(key)
                && let Some(v) = plist_number(entry)
            {
                return Some(v);
            }
        }

        // Restrict deep search to typical AP2 command payload containers.
        for key in [
            "params",
            "value",
            "args",
            "arguments",
            "command",
            "commandParams",
        ] {
            let Some(entry) = dict.get(key) else {
                continue;
            };
            if let Some(v) = find_volume_scalar(entry) {
                return Some(v);
            }
        }
    }

    if let Some(items) = value.as_array() {
        for item in items {
            if let Some(v) = find_volume_scalar(item) {
                return Some(v);
            }
        }
    }

    None
}

#[cfg(feature = "ap2")]
fn command_mentions_volume(dict: &plist::Dictionary) -> bool {
    let type_mentions_volume = dict
        .get("type")
        .and_then(|v| v.as_string())
        .map(|s| s.to_ascii_lowercase().contains("volume"))
        .unwrap_or(false);

    if type_mentions_volume {
        return true;
    }

    dict.get("params")
        .and_then(|v| v.as_dictionary())
        .and_then(|v| v.get("command"))
        .and_then(|v| v.as_string())
        .map(|s| s.to_ascii_lowercase().contains("volume"))
        .unwrap_or(false)
}

#[cfg(feature = "ap2")]
fn ap2_command_volume_db(dict: &plist::Dictionary) -> Option<f32> {
    let cmd_type = dict
        .get("type")
        .and_then(|v| v.as_string())
        .unwrap_or("unknown")
        .to_ascii_lowercase();

    if cmd_type == "updatemrsupportedcommands" {
        return None;
    }

    let mentions_volume = command_mentions_volume(dict);
    if !mentions_volume && (cmd_type == "unknown" || cmd_type.starts_with("update")) {
        return None;
    }

    let scalar = find_volume_scalar(&plist::Value::Dictionary(dict.clone()))?;

    if !scalar.is_finite() {
        return None;
    }

    if (-144.0..=0.0).contains(&scalar) {
        return Some(scalar as f32);
    }

    if (0.0..=1.0).contains(&scalar) {
        if scalar <= 0.0 {
            return Some(-144.0);
        }
        let db = 20.0 * scalar.log10();
        return Some(db.clamp(-144.0, 0.0) as f32);
    }

    if (0.0..=100.0).contains(&scalar) {
        let linear = scalar / 100.0;
        if linear <= 0.0 {
            return Some(-144.0);
        }
        let db = 20.0 * linear.log10();
        return Some(db.clamp(-144.0, 0.0) as f32);
    }

    None
}

#[cfg(feature = "ap2")]
/// AP2 POST /feedback: empty response (required by protocol).
pub(crate) fn handle_feedback(
    conn: &mut RaopConnection,
    _request: &HttpRequest,
    response: &mut HttpResponse,
) -> Option<Vec<u8>> {
    // Only return stream info when audio is actually playing (matches shairport-sync)
    #[cfg(feature = "ap2")]
    if conn.playout_cmd.is_some() {
        let mut stream_dict = plist::Dictionary::new();
        stream_dict.insert("type".into(), plist::Value::Integer(103_i64.into()));
        stream_dict.insert("sr".into(), plist::Value::Real(44100.0));
        let mut resp_dict = plist::Dictionary::new();
        resp_dict.insert(
            "streams".into(),
            plist::Value::Array(vec![plist::Value::Dictionary(stream_dict)]),
        );
        let mut buf = Vec::new();
        plist::to_writer_binary(&mut buf, &resp_dict).ok()?;
        response.add_header("Content-Type", "application/x-apple-binary-plist");
        return Some(buf);
    }
    let _ = conn;
    None
}

#[cfg(feature = "ap2")]
/// AP2 POST /command: forward binary plist commands to event channel.
pub(crate) fn handle_command(
    conn: &mut RaopConnection,
    request: &HttpRequest,
    _response: &mut HttpResponse,
) -> Option<Vec<u8>> {
    if let Some(data) = request.data()
        && let Ok(plist_val) = plist::from_bytes::<plist::Value>(data)
        && let Some(dict) = plist_val.as_dictionary()
    {
        let cmd_type = dict
            .get("type")
            .and_then(|v| v.as_string())
            .unwrap_or("unknown");
        tracing::debug!(cmd_type, "POST /command");
        if let Some(volume_db) = ap2_command_volume_db(dict) {
            tracing::debug!(cmd_type, volume_db, "AP2 volume update");
            conn.shared.handler.on_volume(volume_db);
        }
    }
    None
}

#[cfg(feature = "ap2")]
/// AP2 POST /audioMode: acknowledge audio mode change.
pub(crate) fn handle_audio_mode(
    _conn: &mut RaopConnection,
    request: &HttpRequest,
    _response: &mut HttpResponse,
) -> Option<Vec<u8>> {
    if let Some(data) = request.data()
        && let Ok(plist_val) = plist::from_bytes::<plist::Value>(data)
        && let Some(dict) = plist_val.as_dictionary()
    {
        let mode = dict
            .get("audioMode")
            .and_then(|v| v.as_string())
            .unwrap_or("unknown");
        tracing::debug!(mode, "POST /audioMode");
    }
    None
}

#[cfg(all(test, feature = "ap2"))]
mod tests {
    use super::*;
    use crate::crypto::fairplay::FairPlay;
    use crate::crypto::pairing::Pairing;
    use crate::crypto::rsa::test_rsa_key_arc;
    use crate::proto::http::{HttpRequest, HttpResponse};
    use crate::raop::connection::RaopShared;
    use crate::raop::{AudioFormat, AudioHandler, AudioSession, MemoryPairingStore};
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct RecordingState {
        volumes: Mutex<Vec<f32>>,
    }

    struct NoopSession;

    impl AudioSession for NoopSession {
        fn audio_process(&mut self, _samples: &[f32]) {}
    }

    struct NoopHandler;

    impl AudioHandler for NoopHandler {
        fn audio_init(&self, _format: AudioFormat) -> Box<dyn AudioSession> {
            Box::new(NoopSession)
        }
    }

    struct RecordingHandler {
        state: Arc<RecordingState>,
    }

    impl AudioHandler for RecordingHandler {
        fn audio_init(&self, _format: AudioFormat) -> Box<dyn AudioSession> {
            Box::new(NoopSession)
        }

        fn on_volume(&self, volume: f32) {
            self.state.volumes.lock().unwrap().push(volume);
        }
    }

    fn test_connection() -> RaopConnection {
        test_connection_with_handler(Arc::new(NoopHandler))
    }

    fn test_connection_with_handler(handler: Arc<dyn AudioHandler>) -> RaopConnection {
        let shared = Arc::new(RaopShared {
            rsakey: Some(test_rsa_key_arc()),
            pairing: Arc::new(Pairing::generate().unwrap()),
            hwaddr: vec![0x10, 0x20, 0x30, 0x40, 0x50, 0x60],
            password: String::new(),
            #[cfg(feature = "pipewire-auth-setup-compat")]
            pipewire_auth_setup_compat: false,
            handler,
            pairing_store: Arc::new(MemoryPairingStore::default()),
            identity_seed: [3u8; 32],
            output_sample_rate: None,
            output_max_channels: None,
            audio_buffer_size: 0x10_0000,
            pin: Some("1234".into()),
            #[cfg(feature = "video")]
            video_handler: None,
            #[cfg(feature = "video")]
            video_ekey: Arc::new(std::sync::RwLock::new(None)),
            #[cfg(feature = "video")]
            video_eiv: Arc::new(std::sync::RwLock::new(None)),
            pairing_id: "pairing-id".into(),
            device_id: "10:20:30:40:50:60".into(),
            airplay_name: "test-airplay".into(),
            active_audio: Mutex::new(None),
            #[cfg(feature = "hls")]
            hls_handler: None,
        });

        RaopConnection {
            raop_rtp: None,
            fairplay: FairPlay::new(),
            pairing: shared.pairing.create_session(),
            local_addr: vec![127, 0, 0, 1],
            remote_addr: vec![127, 0, 0, 1],
            remote_socket: "127.0.0.1:7000".parse().unwrap(),
            nonce: String::new(),
            shared,
            srp_server: None,
            pair_verify: None,
            ap2_shared_secret: None,
            pair_verify_secret: None,
            is_ap2: true,
            playout_cmd: None,
            event_sender: None,
            #[cfg(feature = "video")]
            ekey: None,
            #[cfg(feature = "video")]
            eiv: None,
            #[cfg(feature = "hls")]
            hls_state: crate::raop::hls::HlsState::new(),
        }
    }

    #[test]
    fn handle_command_dispatches_volume_from_normalized_scalar() {
        let state = Arc::new(RecordingState::default());
        let handler: Arc<dyn AudioHandler> = Arc::new(RecordingHandler {
            state: Arc::clone(&state),
        });
        let mut conn = test_connection_with_handler(handler);

        let mut dict = plist::Dictionary::new();
        dict.insert("type".into(), plist::Value::String("setVolume".into()));
        dict.insert("volume".into(), plist::Value::Real(0.5));
        let mut body = Vec::new();
        plist::to_writer_binary(&mut body, &plist::Value::Dictionary(dict)).unwrap();

        let req = request_with_body(
            "POST",
            "/command",
            &body,
            Some("application/x-apple-binary-plist"),
        );
        let mut resp = HttpResponse::new("RTSP/1.0", 200, "OK");
        assert!(handle_command(&mut conn, &req, &mut resp).is_none());

        let recorded = state.volumes.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert!((recorded[0] - (-6.0206)).abs() < 0.01);
    }

    #[test]
    fn handle_command_ignores_update_supported_commands() {
        let state = Arc::new(RecordingState::default());
        let handler: Arc<dyn AudioHandler> = Arc::new(RecordingHandler {
            state: Arc::clone(&state),
        });
        let mut conn = test_connection_with_handler(handler);

        let mut dict = plist::Dictionary::new();
        dict.insert(
            "type".into(),
            plist::Value::String("updateMRSupportedCommands".into()),
        );
        dict.insert("deviceVolumeCapabilities".into(), plist::Value::Real(1.0));
        let mut body = Vec::new();
        plist::to_writer_binary(&mut body, &plist::Value::Dictionary(dict)).unwrap();

        let req = request_with_body(
            "POST",
            "/command",
            &body,
            Some("application/x-apple-binary-plist"),
        );
        let mut resp = HttpResponse::new("RTSP/1.0", 200, "OK");
        assert!(handle_command(&mut conn, &req, &mut resp).is_none());

        let recorded = state.volumes.lock().unwrap();
        assert!(recorded.is_empty());
    }

    #[test]
    fn handle_command_ignores_volume_capability_only_payloads() {
        let state = Arc::new(RecordingState::default());
        let handler: Arc<dyn AudioHandler> = Arc::new(RecordingHandler {
            state: Arc::clone(&state),
        });
        let mut conn = test_connection_with_handler(handler);

        let mut dict = plist::Dictionary::new();
        dict.insert("type".into(), plist::Value::String("setState".into()));
        dict.insert("deviceVolumeCapabilities".into(), plist::Value::Real(0.0));
        let mut body = Vec::new();
        plist::to_writer_binary(&mut body, &plist::Value::Dictionary(dict)).unwrap();

        let req = request_with_body(
            "POST",
            "/command",
            &body,
            Some("application/x-apple-binary-plist"),
        );
        let mut resp = HttpResponse::new("RTSP/1.0", 200, "OK");
        assert!(handle_command(&mut conn, &req, &mut resp).is_none());

        let recorded = state.volumes.lock().unwrap();
        assert!(recorded.is_empty());
    }

    fn request_with_body(
        method: &str,
        url: &str,
        body: &[u8],
        content_type: Option<&str>,
    ) -> HttpRequest {
        let mut req = HttpRequest::new();
        let ct_header = content_type
            .map(|ct| format!("Content-Type: {ct}\r\n"))
            .unwrap_or_default();
        let mut raw = format!(
            "{method} {url} RTSP/1.0\r\nCSeq: 1\r\n{ct_header}Content-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        raw.extend_from_slice(body);
        req.add_data(&raw).unwrap();
        req
    }

    fn request_without_body(method: &str, url: &str) -> HttpRequest {
        let mut req = HttpRequest::new();
        let raw = format!("{method} {url} RTSP/1.0\r\nCSeq: 1\r\n\r\n");
        req.add_data(raw.as_bytes()).unwrap();
        req
    }

    #[test]
    fn build_update_info_message_contains_command_and_plist() {
        let msg = build_update_info_message(
            true,
            false,
            "10:20:30:40:50:60",
            "pairing-id",
            "test-airplay",
            &[0x10, 0x20, 0x30, 0x40, 0x50, 0x60],
        )
        .expect("updateInfo should build");
        let header_end = msg
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("rtsp header terminator")
            + 4;
        let headers = std::str::from_utf8(&msg[..header_end]).expect("ascii headers");
        assert!(headers.starts_with("POST /command RTSP/1.0\r\n"));
        assert!(headers.contains("Content-Type: application/x-apple-binary-plist"));

        let plist: plist::Value =
            plist::from_bytes(&msg[header_end..]).expect("valid binary plist");
        let dict = plist.as_dictionary().expect("plist dictionary");
        assert_eq!(
            dict.get("type").and_then(|v| v.as_string()),
            Some("updateInfo")
        );
        assert!(dict.get("value").and_then(|v| v.as_dictionary()).is_some());
    }

    #[test]
    fn build_update_info_message_uses_config_status_flags() {
        let msg = build_update_info_message(
            true,
            true,
            "10:20:30:40:50:60",
            "pairing-id",
            "test-airplay",
            &[0x10, 0x20, 0x30, 0x40, 0x50, 0x60],
        )
        .expect("updateInfo should build");
        let header_end = msg
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("rtsp header terminator")
            + 4;
        let plist: plist::Value =
            plist::from_bytes(&msg[header_end..]).expect("valid binary plist");
        let dict = plist.as_dictionary().expect("plist dictionary");
        let value = dict
            .get("value")
            .and_then(|v| v.as_dictionary())
            .expect("value dictionary");
        let status_flags = value
            .get("statusFlags")
            .and_then(|v| v.as_signed_integer())
            .expect("statusFlags integer");
        assert_eq!(
            status_flags as u32,
            crate::raop::config::ap2_status_flags(true, true)
        );
    }

    #[test]
    fn handle_info_status_flags_follow_pairing_store_state() {
        let mut conn = test_connection();
        let req = request_without_body("GET", "/info");

        let mut resp_unpaired = HttpResponse::new("RTSP/1.0", 200, "OK");
        let body_unpaired = handle_info(&mut conn, &req, &mut resp_unpaired).expect("info body");
        let plist_unpaired: plist::Value = plist::from_bytes(&body_unpaired).expect("plist");
        let dict_unpaired = plist_unpaired.as_dictionary().expect("dict");
        let unpaired_flags = dict_unpaired
            .get("statusFlags")
            .and_then(|v| v.as_signed_integer())
            .expect("statusFlags");
        assert_eq!(
            unpaired_flags as u32,
            crate::raop::config::ap2_status_flags(true, false)
        );

        conn.shared.pairing_store.put("client", [7u8; 32]);

        let mut resp_paired = HttpResponse::new("RTSP/1.0", 200, "OK");
        let body_paired = handle_info(&mut conn, &req, &mut resp_paired).expect("info body");
        let plist_paired: plist::Value = plist::from_bytes(&body_paired).expect("plist");
        let dict_paired = plist_paired.as_dictionary().expect("dict");
        let paired_flags = dict_paired
            .get("statusFlags")
            .and_then(|v| v.as_signed_integer())
            .expect("statusFlags");
        assert_eq!(
            paired_flags as u32,
            crate::raop::config::ap2_status_flags(true, true)
        );
    }

    #[test]
    fn handle_pair_pin_start_and_record_add_expected_headers() {
        let mut conn = test_connection();

        let req = request_without_body("POST", "/pair-pin-start");
        let mut resp = HttpResponse::new("RTSP/1.0", 200, "OK");
        assert!(handle_pair_pin_start(&mut conn, &req, &mut resp).is_none());
        let pin_wire = String::from_utf8(resp.get_data().to_vec()).unwrap();
        assert!(pin_wire.contains("Content-Type: application/octet-stream"));

        let req_record = request_without_body("RECORD", "*");
        let mut resp_record = HttpResponse::new("RTSP/1.0", 200, "OK");
        assert!(handle_record(&mut conn, &req_record, &mut resp_record).is_none());
        let rec_wire = String::from_utf8(resp_record.get_data().to_vec()).unwrap();
        assert!(rec_wire.contains("Audio-Latency: 0"));
    }

    #[test]
    fn handle_feedback_returns_stream_info_only_when_playout_active() {
        let mut conn = test_connection();
        let req = request_without_body("POST", "/feedback");
        let mut resp = HttpResponse::new("RTSP/1.0", 200, "OK");
        assert!(handle_feedback(&mut conn, &req, &mut resp).is_none());

        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        conn.playout_cmd = Some(tx);

        let mut resp2 = HttpResponse::new("RTSP/1.0", 200, "OK");
        let body = handle_feedback(&mut conn, &req, &mut resp2).expect("feedback plist body");
        let parsed: plist::Value = plist::from_bytes(&body).expect("valid feedback plist");
        let dict = parsed.as_dictionary().expect("feedback dictionary");
        let streams = dict
            .get("streams")
            .and_then(|v| v.as_array())
            .expect("streams array");
        let first = streams
            .first()
            .and_then(|v| v.as_dictionary())
            .expect("first stream dictionary");
        assert_eq!(
            first.get("type").and_then(|v| v.as_signed_integer()),
            Some(103)
        );

        let wire = String::from_utf8(resp2.get_data().to_vec()).unwrap();
        assert!(wire.contains("Content-Type: application/x-apple-binary-plist"));
    }

    #[test]
    fn handle_set_rate_anchor_time_sends_playout_command() {
        let mut conn = test_connection();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        conn.playout_cmd = Some(tx);

        let mut dict = plist::Dictionary::new();
        dict.insert("rate".into(), plist::Value::Integer(1_i64.into()));
        dict.insert("rtpTime".into(), plist::Value::Integer(12345_i64.into()));
        dict.insert(
            "networkTimeSecs".into(),
            plist::Value::Integer(7_i64.into()),
        );
        dict.insert(
            "networkTimeFrac".into(),
            plist::Value::Integer((1_u64 << 32).into()),
        );
        let mut body = Vec::new();
        plist::to_writer_binary(&mut body, &plist::Value::Dictionary(dict)).unwrap();

        let req = request_with_body(
            "POST",
            "/setrateanchorti",
            &body,
            Some("application/x-apple-binary-plist"),
        );
        let mut resp = HttpResponse::new("RTSP/1.0", 200, "OK");
        assert!(handle_set_rate_anchor_time(&mut conn, &req, &mut resp).is_none());

        let cmd = rx.try_recv().expect("playout command should be sent");
        match cmd {
            crate::raop::buffered_audio::PlayoutCommand::SetRate {
                anchor_rtp,
                anchor_time_ns,
                rate,
            } => {
                assert_eq!(anchor_rtp, 12345);
                assert_eq!(rate, 1);
                assert_eq!(anchor_time_ns, 7_000_000_000);
            }
            other => panic!("unexpected playout command: {other:?}"),
        }
    }

    #[test]
    fn handle_flush_buffered_sends_flush_command() {
        let mut conn = test_connection();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        conn.playout_cmd = Some(tx);

        let mut dict = plist::Dictionary::new();
        dict.insert("flushFromSeq".into(), plist::Value::Integer(10_i64.into()));
        dict.insert("flushUntilSeq".into(), plist::Value::Integer(20_i64.into()));
        let mut body = Vec::new();
        plist::to_writer_binary(&mut body, &plist::Value::Dictionary(dict)).unwrap();

        let req = request_with_body(
            "POST",
            "/flushbuffered",
            &body,
            Some("application/x-apple-binary-plist"),
        );
        let mut resp = HttpResponse::new("RTSP/1.0", 200, "OK");
        assert!(handle_flush_buffered(&mut conn, &req, &mut resp).is_none());

        let cmd = rx.try_recv().expect("flush command should be sent");
        match cmd {
            crate::raop::buffered_audio::PlayoutCommand::Flush {
                from_seq,
                until_seq,
            } => {
                assert_eq!(from_seq, 10);
                assert_eq!(until_seq, 20);
            }
            other => panic!("unexpected playout command: {other:?}"),
        }
    }

    #[test]
    fn handle_flush_buffered_defaults_to_zero_range_when_keys_missing() {
        let mut conn = test_connection();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        conn.playout_cmd = Some(tx);

        let mut body = Vec::new();
        plist::to_writer_binary(
            &mut body,
            &plist::Value::Dictionary(plist::Dictionary::new()),
        )
        .unwrap();
        let req = request_with_body(
            "POST",
            "/flushbuffered",
            &body,
            Some("application/x-apple-binary-plist"),
        );
        let mut resp = HttpResponse::new("RTSP/1.0", 200, "OK");
        assert!(handle_flush_buffered(&mut conn, &req, &mut resp).is_none());

        let cmd = rx.try_recv().expect("flush command should be sent");
        match cmd {
            crate::raop::buffered_audio::PlayoutCommand::Flush {
                from_seq,
                until_seq,
            } => {
                assert_eq!(from_seq, 0);
                assert_eq!(until_seq, 0);
            }
            other => panic!("unexpected playout command: {other:?}"),
        }
    }

    #[test]
    fn handle_set_rate_anchor_time_invalid_plist_does_not_send_command() {
        let mut conn = test_connection();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        conn.playout_cmd = Some(tx);

        let req = request_with_body(
            "POST",
            "/setrateanchorti",
            b"not-a-plist",
            Some("application/x-apple-binary-plist"),
        );
        let mut resp = HttpResponse::new("RTSP/1.0", 200, "OK");
        assert!(handle_set_rate_anchor_time(&mut conn, &req, &mut resp).is_none());
        assert!(
            rx.try_recv().is_err(),
            "invalid payload must not queue commands"
        );
    }

    #[test]
    fn handle_setup_rejects_invalid_plist_and_disconnects() {
        let mut conn = test_connection();
        let req = request_with_body(
            "SETUP",
            "*",
            b"not-a-plist",
            Some("application/x-apple-binary-plist"),
        );
        let mut resp = HttpResponse::new("RTSP/1.0", 200, "OK");

        assert!(handle_setup(&mut conn, &req, &mut resp).is_none());
        assert!(resp.get_disconnect());
    }

    #[tokio::test]
    async fn setup_streams_type_96_realtime_returns_data_and_control_ports() {
        let mut conn = test_connection();
        let mut stream = plist::Dictionary::new();
        stream.insert("type".into(), plist::Value::Integer(96_i64.into()));
        stream.insert("sr".into(), plist::Value::Integer(48_000_i64.into()));
        stream.insert("spf".into(), plist::Value::Integer(480_i64.into()));
        stream.insert("audioFormat".into(), plist::Value::Integer(0_i64.into()));
        stream.insert("shk".into(), plist::Value::Data(vec![7u8; 32]));

        let resp = setup_streams(&mut conn, &[plist::Value::Dictionary(stream)])
            .expect("96 setup should succeed");
        let streams = resp
            .get("streams")
            .and_then(|v| v.as_array())
            .expect("streams array");
        let s0 = streams
            .first()
            .and_then(|v| v.as_dictionary())
            .expect("first stream dictionary");
        assert_eq!(s0.get("type").and_then(|v| v.as_signed_integer()), Some(96));
        assert!(
            s0.get("dataPort")
                .and_then(|v| v.as_unsigned_integer())
                .unwrap_or(0)
                > 0
        );
        assert!(
            s0.get("controlPort")
                .and_then(|v| v.as_unsigned_integer())
                .unwrap_or(0)
                > 0
        );

        // Stop the spawned realtime task to avoid background leakage.
        let stop = conn.shared.active_audio.lock().unwrap().take();
        if let Some(stop) = stop {
            stop();
        }
    }

    #[tokio::test]
    async fn setup_streams_type_103_buffered_sets_playout_and_buffer_size() {
        let mut conn = test_connection();
        let mut stream = plist::Dictionary::new();
        stream.insert("type".into(), plist::Value::Integer(103_i64.into()));
        stream.insert("audioFormat".into(), plist::Value::Integer(0_i64.into()));
        stream.insert("shk".into(), plist::Value::Data(vec![9u8; 32]));

        let resp = setup_streams(&mut conn, &[plist::Value::Dictionary(stream)])
            .expect("103 setup should succeed");
        let streams = resp
            .get("streams")
            .and_then(|v| v.as_array())
            .expect("streams array");
        let s0 = streams
            .first()
            .and_then(|v| v.as_dictionary())
            .expect("first stream dictionary");
        assert_eq!(
            s0.get("type").and_then(|v| v.as_signed_integer()),
            Some(103)
        );
        assert!(
            s0.get("dataPort")
                .and_then(|v| v.as_unsigned_integer())
                .unwrap_or(0)
                > 0
        );
        assert_eq!(
            s0.get("audioBufferSize")
                .and_then(|v| v.as_signed_integer()),
            Some(0x10_0000)
        );
        assert!(conn.playout_cmd.is_some());

        let stop = conn.shared.active_audio.lock().unwrap().take();
        if let Some(stop) = stop {
            stop();
        }
    }

    #[tokio::test]
    async fn setup_streams_type_130_with_seed_opens_data_channel() {
        let mut conn = test_connection();
        let mut stream = plist::Dictionary::new();
        stream.insert("type".into(), plist::Value::Integer(130_i64.into()));
        stream.insert("seed".into(), plist::Value::Integer(1_i64.into()));

        let resp = setup_streams(&mut conn, &[plist::Value::Dictionary(stream)])
            .expect("130 setup should succeed");
        let streams = resp
            .get("streams")
            .and_then(|v| v.as_array())
            .expect("streams array");
        let s0 = streams
            .first()
            .and_then(|v| v.as_dictionary())
            .expect("first stream dictionary");
        assert_eq!(
            s0.get("streamID").and_then(|v| v.as_signed_integer()),
            Some(1)
        );
        assert!(
            s0.get("dataPort")
                .and_then(|v| v.as_unsigned_integer())
                .unwrap_or(0)
                > 0
        );
        assert!(
            s0.get("controlPort")
                .and_then(|v| v.as_unsigned_integer())
                .unwrap_or(0)
                > 0
        );
    }

    #[test]
    fn setup_streams_type_130_without_seed_only_returns_stream_id() {
        let mut conn = test_connection();
        let mut stream = plist::Dictionary::new();
        stream.insert("type".into(), plist::Value::Integer(130_i64.into()));

        let resp = setup_streams(&mut conn, &[plist::Value::Dictionary(stream)])
            .expect("130 setup should succeed");
        let streams = resp
            .get("streams")
            .and_then(|v| v.as_array())
            .expect("streams array");
        let s0 = streams
            .first()
            .and_then(|v| v.as_dictionary())
            .expect("first stream dictionary");
        assert_eq!(
            s0.get("streamID").and_then(|v| v.as_signed_integer()),
            Some(1)
        );
        assert!(s0.get("dataPort").is_none());
        assert!(
            s0.get("controlPort")
                .and_then(|v| v.as_unsigned_integer())
                .unwrap_or(0)
                > 0
        );
    }

    #[test]
    fn setup_streams_unknown_type_is_acknowledged_with_type_and_control_port() {
        let mut conn = test_connection();
        let mut stream = plist::Dictionary::new();
        stream.insert("type".into(), plist::Value::Integer(120_i64.into()));

        let resp = setup_streams(&mut conn, &[plist::Value::Dictionary(stream)])
            .expect("unknown stream type should be acknowledged");
        let streams = resp
            .get("streams")
            .and_then(|v| v.as_array())
            .expect("streams array");
        let s0 = streams
            .first()
            .and_then(|v| v.as_dictionary())
            .expect("first stream dictionary");
        assert_eq!(
            s0.get("type").and_then(|v| v.as_signed_integer()),
            Some(120)
        );
        assert!(s0.get("dataPort").is_none());
        assert!(
            s0.get("controlPort")
                .and_then(|v| v.as_unsigned_integer())
                .unwrap_or(0)
                > 0
        );
    }

    #[test]
    fn setup_streams_rejects_missing_type_field() {
        let mut conn = test_connection();
        let stream = plist::Dictionary::new();
        assert!(setup_streams(&mut conn, &[plist::Value::Dictionary(stream)]).is_none());
    }

    #[test]
    fn handle_setup_disconnects_when_stream_103_has_invalid_shk() {
        let mut conn = test_connection();
        let mut stream = plist::Dictionary::new();
        stream.insert("type".into(), plist::Value::Integer(103_i64.into()));
        stream.insert("audioFormat".into(), plist::Value::Integer(0_i64.into()));
        stream.insert("shk".into(), plist::Value::Data(vec![1u8; 3]));

        let mut dict = plist::Dictionary::new();
        dict.insert(
            "streams".into(),
            plist::Value::Array(vec![plist::Value::Dictionary(stream)]),
        );
        let mut body = Vec::new();
        plist::to_writer_binary(&mut body, &plist::Value::Dictionary(dict)).unwrap();

        let req = request_with_body(
            "SETUP",
            "*",
            &body,
            Some("application/x-apple-binary-plist"),
        );
        let mut resp = HttpResponse::new("RTSP/1.0", 200, "OK");
        assert!(handle_setup(&mut conn, &req, &mut resp).is_none());
        assert!(resp.get_disconnect());
    }

    #[tokio::test]
    async fn setup_initial_rc_only_returns_event_port_when_shared_secret_present() {
        let mut conn = test_connection();
        conn.ap2_shared_secret = Some(zeroize::Zeroizing::new(vec![0xAA; 32]));

        let mut dict = plist::Dictionary::new();
        dict.insert("isRemoteControlOnly".into(), plist::Value::Boolean(true));

        let resp = setup_initial(&mut conn, &dict).expect("rc-only setup should succeed");
        let event_port = resp
            .get("eventPort")
            .and_then(|v| v.as_unsigned_integer())
            .expect("eventPort should exist");
        assert!(event_port > 0);
        assert!(conn.event_sender.is_some());
    }

    #[tokio::test]
    async fn setup_initial_ptp_includes_timing_peer_info() {
        let mut conn = test_connection();
        conn.local_addr = vec![127, 0, 0, 1];

        let mut dict = plist::Dictionary::new();
        dict.insert("timingProtocol".into(), plist::Value::String("PTP".into()));
        let mut req_tpi = plist::Dictionary::new();
        req_tpi.insert(
            "SupportsClockPortMatchingOverride".into(),
            plist::Value::Boolean(true),
        );
        dict.insert("timingPeerInfo".into(), plist::Value::Dictionary(req_tpi));

        let resp = setup_initial(&mut conn, &dict).expect("ptp setup should succeed");
        let tpi = resp
            .get("timingPeerInfo")
            .and_then(|v| v.as_dictionary())
            .expect("timingPeerInfo dictionary");
        let id = tpi
            .get("ID")
            .and_then(|v| v.as_string())
            .expect("timing peer ID");
        assert_eq!(id, "pairing-id");
        assert_eq!(
            tpi.get("SupportsClockPortMatchingOverride")
                .and_then(|v| v.as_boolean()),
            Some(true)
        );

        let addrs = tpi
            .get("Addresses")
            .and_then(|v| v.as_array())
            .expect("Addresses array");
        assert_eq!(addrs.len(), 1);
        assert_eq!(addrs[0].as_string(), Some("127.0.0.1"));

        let tpl = resp
            .get("timingPeerList")
            .and_then(|v| v.as_array())
            .expect("timingPeerList array");
        assert_eq!(tpl.len(), 1);
    }

    #[tokio::test]
    async fn setup_initial_ptp_uses_scope_for_link_local_ipv6_timing_peer_info() {
        let mut conn = test_connection();
        conn.local_addr = "fe80::1"
            .parse::<std::net::Ipv6Addr>()
            .expect("valid link-local ipv6")
            .octets()
            .to_vec();
        conn.remote_socket = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::2".parse().expect("valid remote link-local ipv6"),
            7000,
            0,
            2,
        ));

        let mut dict = plist::Dictionary::new();
        dict.insert("timingProtocol".into(), plist::Value::String("PTP".into()));
        let mut req_tpi = plist::Dictionary::new();
        req_tpi.insert(
            "SupportsClockPortMatchingOverride".into(),
            plist::Value::Boolean(true),
        );
        dict.insert("timingPeerInfo".into(), plist::Value::Dictionary(req_tpi));

        let resp = setup_initial(&mut conn, &dict).expect("ptp setup should succeed");
        let tpi = resp
            .get("timingPeerInfo")
            .and_then(|v| v.as_dictionary())
            .expect("timingPeerInfo dictionary");
        let id = tpi
            .get("ID")
            .and_then(|v| v.as_string())
            .expect("timing peer ID");
        assert_eq!(id, "pairing-id");
        assert_eq!(
            tpi.get("SupportsClockPortMatchingOverride")
                .and_then(|v| v.as_boolean()),
            Some(true)
        );

        let addrs = tpi
            .get("Addresses")
            .and_then(|v| v.as_array())
            .expect("Addresses array");
        assert_eq!(addrs.len(), 1);
        assert_eq!(addrs[0].as_string(), Some("fe80::1%2"));

        let tpl = resp
            .get("timingPeerList")
            .and_then(|v| v.as_array())
            .expect("timingPeerList array");
        assert_eq!(tpl.len(), 1);
    }

    #[tokio::test]
    async fn setup_initial_without_shared_secret_reports_legacy_event_port_zero() {
        let mut conn = test_connection();
        conn.ap2_shared_secret = None;

        let dict = plist::Dictionary::new();
        let resp = setup_initial(&mut conn, &dict).expect("initial setup should succeed");
        assert_eq!(
            resp.get("eventPort").and_then(|v| v.as_unsigned_integer()),
            Some(0)
        );
        assert_eq!(
            resp.get("timingPort").and_then(|v| v.as_unsigned_integer()),
            Some(0)
        );
    }

    #[test]
    fn pair_setup_falls_back_to_legacy_ap1_for_non_tlv_payload() {
        let mut conn = test_connection();
        let req = request_with_body(
            "POST",
            "/pair-setup",
            &[0x11u8; 32],
            Some("application/octet-stream"),
        );
        let mut resp = HttpResponse::new("RTSP/1.0", 200, "OK");

        let out = handle_pair_setup(&mut conn, &req, &mut resp)
            .expect("legacy pair-setup should return key");
        assert_eq!(out.len(), 32);
        assert!(conn.srp_server.is_none());
    }

    #[test]
    fn pair_setup_pin_routes_through_pair_setup_logic() {
        let mut conn = test_connection();
        let req = request_with_body(
            "POST",
            "/pair-setup-pin",
            &[0x11u8; 32],
            Some("application/octet-stream"),
        );
        let mut resp = HttpResponse::new("RTSP/1.0", 200, "OK");

        let out = handle_pair_setup_pin(&mut conn, &req, &mut resp)
            .expect("legacy pair-setup should return key");
        assert_eq!(out.len(), 32);
        assert!(conn.srp_server.is_none());
    }

    #[test]
    fn pair_setup_state1_malformed_tlv_returns_auth_error_tlv() {
        let mut conn = test_connection();
        let mut tlv = crate::crypto::tlv::TlvValues::new();
        tlv.add(6, &[1]); // M1 state without required SRP fields
        let body = tlv.encode();
        let req = request_with_body(
            "POST",
            "/pair-setup",
            &body,
            Some("application/octet-stream"),
        );
        let mut resp = HttpResponse::new("RTSP/1.0", 200, "OK");

        let out =
            handle_pair_setup(&mut conn, &req, &mut resp).expect("should return pairing error TLV");
        let decoded = crate::crypto::tlv::TlvValues::decode(&out).expect("valid tlv");
        assert_eq!(decoded.get(6), Some(&[2u8][..]));
        assert_eq!(decoded.get(7), Some(&[2u8][..]));
    }

    #[test]
    fn pair_verify_falls_back_to_legacy_ap1_for_non_tlv_payload() {
        let mut conn = test_connection();
        let mut ap1_m1 = vec![0u8; 4 + 32 + 32];
        ap1_m1[0] = 1;
        let req = request_with_body(
            "POST",
            "/pair-verify",
            &ap1_m1,
            Some("application/octet-stream"),
        );
        let mut resp = HttpResponse::new("RTSP/1.0", 200, "OK");

        let out = handle_pair_verify(&mut conn, &req, &mut resp);
        assert!(
            out.is_some(),
            "legacy AP1 pair-verify M1 should produce M2 reply"
        );
        assert!(conn.pair_verify.is_none());
        assert!(conn.ap2_shared_secret.is_none());
    }

    #[test]
    fn pair_verify_state1_malformed_tlv_returns_none() {
        let mut conn = test_connection();
        let mut tlv = crate::crypto::tlv::TlvValues::new();
        tlv.add(6, &[1]); // missing required public key material
        let body = tlv.encode();
        let req = request_with_body(
            "POST",
            "/pair-verify",
            &body,
            Some("application/octet-stream"),
        );
        let mut resp = HttpResponse::new("RTSP/1.0", 200, "OK");

        assert!(handle_pair_verify(&mut conn, &req, &mut resp).is_none());
        assert!(conn.pair_verify.is_none());
    }

    #[cfg(feature = "video")]
    #[tokio::test]
    async fn setup_initial_sets_video_eiv_into_connection_and_shared_state() {
        let mut conn = test_connection();
        let mut dict = plist::Dictionary::new();
        let eiv = rand::random::<[u8; 16]>();
        dict.insert("eiv".into(), plist::Value::Data(eiv.to_vec()));

        let _resp = setup_initial(&mut conn, &dict).expect("setup_initial should succeed");

        assert_eq!(conn.eiv, Some(eiv));
        assert_eq!(*conn.shared.video_eiv.read().unwrap(), Some(eiv));
    }

    #[cfg(feature = "video")]
    #[tokio::test]
    async fn setup_initial_with_malformed_ekey_does_not_store_video_key() {
        let mut conn = test_connection();
        let mut dict = plist::Dictionary::new();
        dict.insert("ekey".into(), plist::Value::Data(vec![0x11; 72]));

        let _resp = setup_initial(&mut conn, &dict).expect("setup_initial should still succeed");

        assert!(conn.ekey.is_none());
        assert!(conn.shared.video_ekey.read().unwrap().is_none());
    }

    #[cfg(feature = "video")]
    #[tokio::test]
    async fn setup_stream_realtime_legacy_path_under_video_feature() {
        let mut conn = test_connection();
        conn.ekey = Some(rand::random::<[u8; 16]>());
        conn.eiv = Some(rand::random::<[u8; 16]>());

        let mut stream0 = plist::Dictionary::new();
        stream0.insert("sr".into(), plist::Value::Integer(44_100_i64.into()));
        stream0.insert("spf".into(), plist::Value::Integer(352_i64.into()));
        stream0.insert("audioFormat".into(), plist::Value::Integer(0_i64.into()));
        stream0.insert("controlPort".into(), plist::Value::Integer(0_i64.into()));
        // No shk => legacy path under video feature.

        let mut stream_resp = plist::Dictionary::new();
        setup_stream_realtime(&mut conn, &stream0, &mut stream_resp)
            .expect("legacy realtime setup should succeed under video feature");

        assert!(
            stream_resp
                .get("dataPort")
                .and_then(|v| v.as_unsigned_integer())
                .unwrap_or(0)
                > 0
        );
        assert!(
            stream_resp
                .get("controlPort")
                .and_then(|v| v.as_unsigned_integer())
                .unwrap_or(0)
                > 0
        );
        assert!(conn.raop_rtp.is_some());

        if let Some(rtp) = &mut conn.raop_rtp {
            rtp.stop();
        }
    }
}
