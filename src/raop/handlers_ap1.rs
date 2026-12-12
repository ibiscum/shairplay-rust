//! RTSP request handlers for AP1 and AP2 AirPlay sessions.

use std::sync::Arc;

#[cfg(feature = "fairplay")]
use crate::crypto::fairplay::FairPlay;
use crate::crypto::pairing::PairingSession;
use crate::error::{CodecError, ShairplayError};
use crate::proto::http::{HttpRequest, HttpResponse};
use crate::proto::sdp::Sdp;
use crate::raop::rtp::{RaopRtp, RtpEncryption};

#[cfg(feature = "ap2")]
use crate::crypto::pairing_homekit::{PairVerifyServer, SrpServer};

/// Per-connection state for RTSP handler dispatch. Equivalent to raop_conn_t.
pub(crate) struct RaopConnection {
    pub(crate) raop_rtp: Option<RaopRtp>,
    #[cfg(feature = "fairplay")]
    pub(crate) fairplay: FairPlay,
    pub(crate) pairing: PairingSession,
    pub(crate) local_addr: Vec<u8>,
    #[allow(dead_code)] // read in AP2 event channel binding
    pub(crate) remote_addr: Vec<u8>,
    pub(crate) remote_socket: std::net::SocketAddr,
    pub(crate) nonce: String,
    /// Cheap shared handle to server-wide config (identity, keys, handler, settings).
    /// Replaces the ~17 fields that were previously deep-copied into every connection.
    pub(crate) shared: Arc<crate::raop::connection::RaopShared>,
    // AirPlay 2 state
    #[cfg(feature = "ap2")]
    pub(crate) srp_server: Option<SrpServer>,
    #[cfg(feature = "ap2")]
    pub(crate) pair_verify: Option<PairVerifyServer>,
    #[cfg(feature = "ap2")]
    pub(crate) ap2_shared_secret: Option<zeroize::Zeroizing<Vec<u8>>>,
    /// X25519 shared secret from pair-verify (32 bytes). Used for video key derivation.
    #[cfg(feature = "ap2")]
    pub(crate) pair_verify_secret: Option<[u8; 32]>,
    #[cfg(feature = "ap2")]
    pub(crate) is_ap2: bool,
    #[cfg(feature = "ap2")]
    pub(crate) playout_cmd:
        Option<tokio::sync::mpsc::UnboundedSender<crate::raop::buffered_audio::PlayoutCommand>>,
    #[cfg(feature = "ap2")]
    pub(crate) event_sender: Option<crate::raop::event_channel::EventSender>,
    #[cfg(feature = "video")]
    pub(crate) ekey: Option<[u8; 16]>,
    #[cfg(feature = "video")]
    pub(crate) eiv: Option<[u8; 16]>,
    #[cfg(feature = "hls")]
    pub(crate) hls_state: std::sync::Arc<std::sync::Mutex<crate::raop::hls::HlsState>>,
}

/// Returns the connection's local IP address.
pub(crate) fn local_ip_from(conn: &RaopConnection) -> std::net::IpAddr {
    ip_from_bytes(&conn.local_addr)
}

pub(crate) fn ip_from_bytes(bytes: &[u8]) -> std::net::IpAddr {
    if bytes.len() == 16 {
        let ip: [u8; 16] = bytes[..16].try_into().unwrap_or([0; 16]);
        std::net::IpAddr::V6(std::net::Ipv6Addr::from(ip))
    } else {
        let ip: [u8; 4] = bytes[..4].try_into().unwrap_or([0; 4]);
        std::net::IpAddr::V4(std::net::Ipv4Addr::from(ip))
    }
}

/// Returns a bind address for sub-listeners (buffered audio, event channel, etc.).
/// Uses the specific local IP for routable addresses (respects BindConfig).
/// Falls back to unspecified for link-local IPv6.
#[cfg(feature = "ap2")]
pub(crate) fn bind_addr_for(conn: &RaopConnection) -> std::net::SocketAddr {
    let ip = local_ip_from(conn);
    let bind_ip = match ip {
        std::net::IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80 => {
            std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
        }
        other => other,
    };
    std::net::SocketAddr::new(bind_ip, 0)
}
/// AP1 pair-setup: return Ed25519 public key.
pub(crate) fn handle_pair_setup(
    conn: &mut RaopConnection,
    request: &HttpRequest,
    response: &mut HttpResponse,
) -> Option<Vec<u8>> {
    let data = request.data()?;
    if data.len() != 32 {
        return None;
    }
    let public_key = conn.shared.pairing.public_key();
    response.add_header("Content-Type", "application/octet-stream");
    Some(public_key.to_vec())
}

/// AP1 pair-verify: Ed25519/Curve25519 handshake (M1/M2).
pub(crate) fn handle_pair_verify(
    conn: &mut RaopConnection,
    request: &HttpRequest,
    response: &mut HttpResponse,
) -> Option<Vec<u8>> {
    let data = request.data()?;
    if data.len() < 4 {
        return None;
    }

    match data[0] {
        1 => {
            if data.len() != 4 + 32 + 32 {
                return None;
            }
            let ecdh_key: &[u8; 32] = data[4..36].try_into().ok()?;
            let ed_key: &[u8; 32] = data[36..68].try_into().ok()?;
            let _ = conn.pairing.handshake(ecdh_key, ed_key);
            let public_key = conn.pairing.get_public_key().ok()?;
            let signature = conn.pairing.get_signature().ok()?;
            response.add_header("Content-Type", "application/octet-stream");
            let mut resp = Vec::with_capacity(96);
            resp.extend_from_slice(&public_key);
            resp.extend_from_slice(&signature);
            Some(resp)
        }
        0 => {
            if data.len() != 4 + 64 {
                return None;
            }
            let sig: &[u8; 64] = data[4..68].try_into().ok()?;
            if let Err(e) = conn.pairing.finish(sig) {
                tracing::warn!("AP1 pair-verify finish failed: {e}");
                conn.shared.handler.on_error(&ShairplayError::Crypto(e));
                response.set_disconnect(true);
            }
            None
        }
        _ => None,
    }
}

/// FairPlay DRM handshake (fp-setup M1/M2).
#[cfg(feature = "fairplay")]
pub(crate) fn handle_fp_setup(
    conn: &mut RaopConnection,
    request: &HttpRequest,
    _response: &mut HttpResponse,
) -> Option<Vec<u8>> {
    let data = request.data()?;
    tracing::debug!(data_len = data.len(), "fp-setup");
    match data.len() {
        16 => {
            let req: &[u8; 16] = data.try_into().ok()?;
            let res = match conn.fairplay.setup(req) {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!("fp-setup M1 failed: {e}");
                    conn.shared.handler.on_error(&ShairplayError::Crypto(e));
                    return None;
                }
            };
            Some(res.to_vec())
        }
        164 => {
            let req: &[u8; 164] = data.try_into().ok()?;
            let res = match conn.fairplay.handshake(req) {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!("fp-setup M2 failed: {e}");
                    conn.shared.handler.on_error(&ShairplayError::Crypto(e));
                    return None;
                }
            };
            Some(res.to_vec())
        }
        _ => None,
    }
}

/// Recover the AES session key from an `a=fpaeskey` SDP attribute.
#[cfg(feature = "fairplay")]
fn decrypt_fpaeskey(conn: &mut RaopConnection, fp_key_str: &str) -> Option<Vec<u8>> {
    let Some(rsakey) = conn.shared.rsakey.as_ref() else {
        tracing::warn!("ANNOUNCE fpaeskey rejected: RSA key unavailable in this mode");
        return None;
    };
    match rsakey.decode(fp_key_str) {
        Ok(fp_data) if fp_data.len() == 72 => {
            let input: &[u8; 72] = fp_data.as_slice().try_into().ok()?;
            match conn.fairplay.decrypt(input) {
                Ok(key) => Some(key.to_vec()),
                Err(e) => {
                    tracing::warn!("ANNOUNCE fpaeskey decrypt failed: {e}");
                    conn.shared.handler.on_error(&ShairplayError::Crypto(e));
                    None
                }
            }
        }
        Ok(fp_data) => {
            tracing::warn!(len = fp_data.len(), "ANNOUNCE fpaeskey has invalid length");
            None
        }
        Err(e) => {
            tracing::warn!("ANNOUNCE fpaeskey decode failed: {e}");
            conn.shared.handler.on_error(&ShairplayError::Crypto(e));
            None
        }
    }
}

/// Without the `fairplay` feature no FairPlay key can be recovered, so a sender
/// that negotiated it is refused like any other undecryptable stream.
#[cfg(not(feature = "fairplay"))]
fn decrypt_fpaeskey(_conn: &mut RaopConnection, _fp_key_str: &str) -> Option<Vec<u8>> {
    tracing::warn!("ANNOUNCE fpaeskey rejected: built without the `fairplay` feature");
    None
}

/// RTSP OPTIONS: return supported methods.
pub(crate) fn handle_options(
    _conn: &mut RaopConnection,
    _request: &HttpRequest,
    response: &mut HttpResponse,
) -> Option<Vec<u8>> {
    #[cfg(feature = "ap2")]
    response.add_header(
        "Public",
        "ANNOUNCE, SETUP, RECORD, PAUSE, FLUSH, FLUSHBUFFERED, TEARDOWN, OPTIONS, POST, GET, PUT",
    );
    #[cfg(not(feature = "ap2"))]
    response.add_header(
        "Public",
        "ANNOUNCE, SETUP, RECORD, PAUSE, FLUSH, TEARDOWN, OPTIONS, GET_PARAMETER, SET_PARAMETER",
    );
    None
}

/// RTSP ANNOUNCE: parse SDP, extract AES keys, create RTP session.
pub(crate) fn handle_announce(
    conn: &mut RaopConnection,
    request: &HttpRequest,
    response: &mut HttpResponse,
) -> Option<Vec<u8>> {
    let data = request.data()?;
    let sdp_str = std::str::from_utf8(data).ok()?;
    let sdp = Sdp::parse(sdp_str);

    let remote = sdp.connection()?;
    let rtpmap = sdp.rtpmap()?;
    let fmtp = sdp.fmtp();
    // aesiv/rsaaeskey are absent when the sender negotiated no encryption
    // (e.g. PipeWire's et=0 mode).
    let rsa_key = sdp.rsaaeskey();
    let fairplay_key = sdp.fpaeskey();
    let aesiv_str = sdp.aesiv();

    if rsa_key.is_some() && fairplay_key.is_some() {
        tracing::warn!("ANNOUNCE: multiple audio encryption keys supplied");
        response.set_disconnect(true);
        return None;
    }

    let encryption_expected = rsa_key.is_some() || fairplay_key.is_some();
    if !encryption_expected && aesiv_str.is_some() {
        tracing::warn!("ANNOUNCE: aesiv supplied without an audio encryption key");
        response.set_disconnect(true);
        return None;
    }

    let mut aeskey = [0u8; 16];
    let mut aesiv = [0u8; 16];

    // Decrypt AES key from RSA or FairPlay
    let key_bytes = if let Some(rsa_key_str) = rsa_key {
        let Some(rsakey) = conn.shared.rsakey.as_ref() else {
            tracing::warn!("ANNOUNCE rsaaeskey supplied but RSA key is unavailable");
            response.set_disconnect(true);
            return None;
        };
        match rsakey.decrypt(rsa_key_str) {
            Ok(k) => Some(k),
            Err(e) => {
                tracing::warn!("ANNOUNCE rsaaeskey decrypt failed: {e}");
                conn.shared.handler.on_error(&ShairplayError::Crypto(e));
                None
            }
        }
    } else if let Some(fp_key_str) = fairplay_key {
        decrypt_fpaeskey(conn, fp_key_str)
    } else {
        None
    };

    // Did the sender negotiate encryption? If it advertised a key
    // (`a=rsaaeskey`/`a=fpaeskey`) but we can't recover a usable key+iv, we must
    // fail the connection rather than silently fall back to the unencrypted
    // passthrough — feeding still-encrypted bytes to the decoder as PCM plays
    // loud static. Only a sender that advertised no key at all is unencrypted.
    if encryption_expected {
        let Some(key_bytes) = key_bytes.filter(|k| k.len() >= 16) else {
            tracing::warn!(
                "ANNOUNCE: encryption negotiated but AES key unavailable/short; aborting"
            );
            response.set_disconnect(true);
            return None;
        };
        aeskey.copy_from_slice(&key_bytes[..16]);

        // An encrypted stream carries `a=aesiv`; require it to decode cleanly.
        let iv_ok = aesiv_str.and_then(|iv_str| {
            conn.shared
                .rsakey
                .as_ref()
                .and_then(|key| key.decode(iv_str).ok())
        });
        let iv_ok = iv_ok.filter(|iv| iv.len() >= 16);
        let Some(iv_bytes) = iv_ok else {
            tracing::warn!("ANNOUNCE: encryption negotiated but aesiv missing/malformed; aborting");
            response.set_disconnect(true);
            return None;
        };
        aesiv.copy_from_slice(&iv_bytes[..16]);
    }
    let encryption = encryption_expected.then_some(RtpEncryption {
        key: aeskey,
        iv: aesiv,
    });

    // Destroy existing RTP session if any
    conn.raop_rtp = None;

    conn.raop_rtp = RaopRtp::new(
        conn.shared.handler.clone(),
        crate::raop::rtp::RtpConfig {
            remote: remote.to_string(),
            local_addr: local_ip_from(conn),
            rtpmap: rtpmap.to_string(),
            fmtp: fmtp.map(str::to_owned),
            encryption,
            output_sample_rate: conn.shared.output_sample_rate,
            remote_socket: conn.remote_socket,
        },
    );

    if conn.raop_rtp.is_none() {
        let fmtp = fmtp.unwrap_or("<missing>");
        tracing::warn!(
            rtpmap,
            fmtp,
            "ANNOUNCE: unsupported or malformed audio format"
        );
        conn.shared
            .handler
            .on_error(&ShairplayError::Codec(CodecError::UnsupportedFormat(
                format!("ANNOUNCE rtpmap={rtpmap} fmtp={fmtp}"),
            )));
        response.set_disconnect(true);
    }
    None
}

/// AP1 RTSP SETUP: bind RTP ports and start audio receiver.
pub(crate) fn handle_setup(
    conn: &mut RaopConnection,
    request: &HttpRequest,
    response: &mut HttpResponse,
) -> Option<Vec<u8>> {
    let transport = request.header("Transport")?;
    tracing::debug!(transport, "AP1 SETUP");

    // Check for DACP remote control headers
    if let (Some(dacp_id), Some(active_remote)) =
        (request.header("DACP-ID"), request.header("Active-Remote"))
    {
        let addr_bytes = crate::raop::rtp::remote_addr_bytes(&conn.remote_socket.ip().to_string());
        let remote = std::sync::Arc::new(crate::raop::DacpRemoteControl::new(
            dacp_id,
            active_remote,
            &addr_bytes,
        ));
        conn.shared.handler.on_remote_control(remote);
    }

    let use_udp = !transport.starts_with("RTP/AVP/TCP");
    let mut remote_cport = 0u16;
    let mut remote_tport = 0u16;

    if use_udp {
        for part in transport.split(';') {
            if let Some(val) = part.strip_prefix("control_port=") {
                remote_cport = val.parse().unwrap_or(0);
            } else if let Some(val) = part.strip_prefix("timing_port=") {
                remote_tport = val.parse().unwrap_or(0);
            }
        }
    }

    if let Some(rtp) = &mut conn.raop_rtp {
        let (cport, tport, dport) = match rtp.start(use_udp, remote_cport, remote_tport) {
            Ok(ports) => ports,
            Err(e) => {
                tracing::warn!("AP1 SETUP rtp.start failed: {e}");
                conn.shared.handler.on_error(&e);
                return None;
            }
        };

        let transport_resp = if use_udp {
            format!(
                "RTP/AVP/UDP;unicast;mode=record;timing_port={tport};events;control_port={cport};server_port={dport}"
            )
        } else {
            format!("RTP/AVP/TCP;unicast;interleaved=0-1;mode=record;server_port={dport}")
        };
        response.add_header("Transport", &transport_resp);
        response.add_header("Session", "DEADBEEF");
    } else {
        response.set_disconnect(true);
    }
    None
}

/// AP1 RTSP RECORD: acknowledge the start of RTP streaming.
pub(crate) fn handle_record(
    _conn: &mut RaopConnection,
    _request: &HttpRequest,
    response: &mut HttpResponse,
) -> Option<Vec<u8>> {
    // Mirror the AP2 RECORD response: classic RAOP clients expect an
    // Audio-Latency header. The value is a placeholder — actual playback
    // timing is handled by the RTP layer, not advertised here.
    response.add_header("Audio-Latency", "0");
    None
}

/// RTSP GET_PARAMETER: return volume or other parameters.
pub(crate) fn handle_get_parameter(
    _conn: &mut RaopConnection,
    request: &HttpRequest,
    response: &mut HttpResponse,
) -> Option<Vec<u8>> {
    let content_type = request.header("Content-Type")?;
    if content_type != "text/parameters" {
        return None;
    }

    let data = request.data()?;
    let text = std::str::from_utf8(data).ok()?;
    if text.contains("volume") {
        response.add_header("Content-Type", "text/parameters");
        return Some(b"volume: 0.000000\r\n".to_vec());
    }
    None
}

/// RTSP SET_PARAMETER: handle volume, metadata, artwork, progress.
pub(crate) fn handle_set_parameter(
    conn: &mut RaopConnection,
    request: &HttpRequest,
    _response: &mut HttpResponse,
) -> Option<Vec<u8>> {
    let content_type = request.header("Content-Type")?;
    let data = request.data()?;
    tracing::debug!(content_type, len = data.len(), "SET_PARAMETER");

    // Volume, progress, cover art, and DMAP metadata are delivered straight to the
    // AudioHandler (never blocking the audio pipeline). This dispatch is identical
    // for AP1 and AP2 — only audio-pipeline commands (rate/flush) differ, and those
    // arrive on their own RTSP methods, not here.
    match content_type {
        "text/parameters" => {
            let text = std::str::from_utf8(data).ok()?;
            if let Some(rest) = text.strip_prefix("volume: ") {
                if let Ok(vol) = rest.trim().parse::<f32>() {
                    conn.shared.handler.on_volume(vol);
                }
            } else if let Some(rest) = text.strip_prefix("progress: ") {
                let mut parts = rest.trim().split('/');
                if let (Some(start), Some(current), Some(end), None) =
                    (parts.next(), parts.next(), parts.next(), parts.next())
                    && let (Ok(start), Ok(current), Ok(end)) = (
                        start.parse::<u32>(),
                        current.parse::<u32>(),
                        end.parse::<u32>(),
                    )
                {
                    conn.shared.handler.on_progress(start, current, end);
                }
            }
        }
        "image/jpeg" | "image/png" => conn.shared.handler.on_coverart(data),
        "application/x-dmap-tagged" => {
            let meta = crate::proto::dmap::TrackMetadata::from_dmap(data);
            conn.shared.handler.on_metadata(&meta);
        }
        _ => {}
    }
    None
}

// --- AirPlay 2 handlers ---

// Verifies that handler-facing error notification (`AudioHandler::on_error`) is
// actually wired to a representative failure path. Gated to AP1-only builds so the
// `RaopShared`/`RaopConnection` literals below need only the base (non-AP2) fields.
// Requires the `fairplay` feature because the path under test is `/fp-setup`.
#[cfg(all(test, not(feature = "ap2"), feature = "fairplay"))]
mod tests {
    use super::*;
    use crate::crypto::pairing::Pairing;
    use crate::crypto::rsa::test_rsa_key_arc;
    use crate::raop::connection::RaopShared;
    use crate::raop::{AudioFormat, AudioHandler, AudioSession};
    use std::sync::{Arc, Mutex};

    /// An `AudioHandler` that records every error passed to `on_error`.
    #[derive(Default)]
    struct RecordingHandler {
        errors: Mutex<Vec<String>>,
        progress: Mutex<Vec<(u32, u32, u32)>>,
    }

    impl AudioHandler for RecordingHandler {
        fn audio_init(&self, _format: AudioFormat) -> Box<dyn AudioSession> {
            unreachable!("audio_init is not exercised by the fp-setup error path")
        }
        fn on_error(&self, error: &ShairplayError) {
            self.errors.lock().unwrap().push(error.to_string());
        }

        fn on_progress(&self, start: u32, current: u32, end: u32) {
            self.progress.lock().unwrap().push((start, current, end));
        }
    }

    fn test_connection(handler: Arc<RecordingHandler>) -> RaopConnection {
        let shared = Arc::new(RaopShared {
            rsakey: Some(test_rsa_key_arc()),
            pairing: Arc::new(Pairing::generate().unwrap()),
            hwaddr: vec![0u8; 6],
            password: String::new(),
            #[cfg(feature = "pipewire-auth-setup-compat")]
            pipewire_auth_setup_compat: false,
            handler,
            output_sample_rate: None,
            output_max_channels: None,
            audio_buffer_size: 0x10_0000,
        });
        let pairing = shared.pairing.create_session();
        RaopConnection {
            raop_rtp: None,
            fairplay: FairPlay::new(),
            pairing,
            local_addr: vec![127, 0, 0, 1],
            remote_addr: vec![127, 0, 0, 1],
            remote_socket: "127.0.0.1:5000".parse().unwrap(),
            nonce: String::new(),
            shared,
        }
    }

    fn fp_setup_request(body: &[u8]) -> HttpRequest {
        let mut msg = format!(
            "POST /fp-setup RTSP/1.0\r\nCSeq: 1\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        msg.extend_from_slice(body);
        let mut req = HttpRequest::new();
        req.add_data(&msg).unwrap();
        assert_eq!(
            req.data().map(|d| d.len()),
            Some(body.len()),
            "body should parse"
        );
        req
    }

    fn binary_post_request(path: &str, body: &[u8]) -> HttpRequest {
        let mut msg = format!(
            "POST {path} RTSP/1.0\r\nCSeq: 1\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        msg.extend_from_slice(body);
        let mut req = HttpRequest::new();
        req.add_data(&msg).unwrap();
        req
    }

    /// A malformed fp-setup M1 (version byte != 0x03) must surface the FairPlay
    /// `CryptoError` to the application via `on_error`, exactly once.
    #[test]
    fn fp_setup_failure_notifies_handler() {
        let handler = Arc::new(RecordingHandler::default());
        let mut conn = test_connection(handler.clone());

        // 16-byte M1 with valid magic but unsupported version at byte[4].
        let mut body = [0u8; 16];
        body[..4].copy_from_slice(b"FPLY");
        let req = fp_setup_request(&body);
        let mut resp = HttpResponse::new("RTSP/1.0", 200, "OK");

        let out = handle_fp_setup(&mut conn, &req, &mut resp);

        assert!(out.is_none(), "malformed fp-setup should decline");
        let errors = handler.errors.lock().unwrap();
        assert_eq!(
            errors.len(),
            1,
            "on_error should fire exactly once: {errors:?}"
        );
        assert!(
            errors[0].contains("unsupported version"),
            "on_error should carry the FairPlay error, got: {:?}",
            errors[0]
        );
    }

    /// A well-formed fp-setup M1 must NOT trigger `on_error`.
    #[test]
    fn fp_setup_success_does_not_notify() {
        let handler = Arc::new(RecordingHandler::default());
        let mut conn = test_connection(handler.clone());

        // Valid M1: "FPLY" magic, byte[4] = 0x03 (version), byte[14] = 0 (mode).
        let mut body = [0u8; 16];
        body[..4].copy_from_slice(b"FPLY");
        body[4] = 0x03;
        let req = fp_setup_request(&body);
        let mut resp = HttpResponse::new("RTSP/1.0", 200, "OK");

        let out = handle_fp_setup(&mut conn, &req, &mut resp);

        assert!(out.is_some(), "valid fp-setup M1 should produce a reply");
        assert!(
            handler.errors.lock().unwrap().is_empty(),
            "no error expected on success"
        );
    }

    fn set_parameter_request(body: &str) -> HttpRequest {
        let msg = format!(
            "SET_PARAMETER rtsp://127.0.0.1/stream RTSP/1.0\r\nCSeq: 1\r\nContent-Type: text/parameters\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        )
        .into_bytes();
        let mut req = HttpRequest::new();
        req.add_data(&msg).unwrap();
        req
    }

    #[test]
    fn set_parameter_progress_valid_notifies_handler() {
        let handler = Arc::new(RecordingHandler::default());
        let mut conn = test_connection(handler.clone());
        let req = set_parameter_request("progress: 1/2/3\r\n");
        let mut resp = HttpResponse::new("RTSP/1.0", 200, "OK");

        let out = handle_set_parameter(&mut conn, &req, &mut resp);

        assert!(out.is_none());
        assert_eq!(*handler.progress.lock().unwrap(), vec![(1, 2, 3)]);
    }

    #[test]
    fn set_parameter_progress_malformed_is_ignored() {
        let handler = Arc::new(RecordingHandler::default());
        let mut conn = test_connection(handler.clone());
        let req = set_parameter_request("progress: nope/2/3\r\n");
        let mut resp = HttpResponse::new("RTSP/1.0", 200, "OK");

        let out = handle_set_parameter(&mut conn, &req, &mut resp);

        assert!(out.is_none());
        assert!(handler.progress.lock().unwrap().is_empty());
    }

    #[test]
    fn pair_setup_requires_exact_m1_length_and_sets_binary_content_type() {
        let handler = Arc::new(RecordingHandler::default());
        let mut conn = test_connection(handler);

        let short_req = binary_post_request("/pair-setup", &[0u8; 31]);
        let mut resp = HttpResponse::new("RTSP/1.0", 200, "OK");
        assert!(handle_pair_setup(&mut conn, &short_req, &mut resp).is_none());

        let ok_req = binary_post_request("/pair-setup", &[0u8; 32]);
        let mut ok_resp = HttpResponse::new("RTSP/1.0", 200, "OK");
        let body = handle_pair_setup(&mut conn, &ok_req, &mut ok_resp).expect("pair-setup body");
        assert_eq!(body.len(), 32);
        let wire = String::from_utf8(ok_resp.get_data().to_vec()).unwrap();
        assert!(wire.contains("Content-Type: application/octet-stream"));
    }

    #[test]
    fn pair_verify_finish_failure_surfaces_error_and_disconnects() {
        let handler = Arc::new(RecordingHandler::default());
        let mut conn = test_connection(handler.clone());

        let mut body = vec![0u8; 4 + 64];
        body[0] = 0; // M3/finalize step
        let req = binary_post_request("/pair-verify", &body);
        let mut resp = HttpResponse::new("RTSP/1.0", 200, "OK");

        assert!(handle_pair_verify(&mut conn, &req, &mut resp).is_none());
        assert!(resp.get_disconnect());
        assert_eq!(handler.errors.lock().unwrap().len(), 1);
    }
}

#[cfg(all(test, feature = "ap2"))]
mod ap2_tests {
    use super::*;
    use crate::crypto::pairing::Pairing;
    use crate::crypto::rsa::test_rsa_key_arc;
    use crate::proto::http::{HttpRequest, HttpResponse};
    use crate::raop::connection::RaopShared;
    use crate::raop::{AudioFormat, AudioHandler, AudioSession, MemoryPairingStore};
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct RecordingHandler {
        volumes: Mutex<Vec<f32>>,
        progress: Mutex<Vec<(u32, u32, u32)>>,
        coverart_sizes: Mutex<Vec<usize>>,
        metadata_calls: Mutex<usize>,
    }

    impl AudioHandler for RecordingHandler {
        fn audio_init(&self, _format: AudioFormat) -> Box<dyn AudioSession> {
            unreachable!("audio_init is not used in these handler tests")
        }

        fn on_volume(&self, volume: f32) {
            self.volumes.lock().unwrap().push(volume);
        }

        fn on_progress(&self, start: u32, current: u32, end: u32) {
            self.progress.lock().unwrap().push((start, current, end));
        }

        fn on_coverart(&self, coverart: &[u8]) {
            self.coverart_sizes.lock().unwrap().push(coverart.len());
        }

        fn on_metadata(&self, _metadata: &crate::proto::dmap::TrackMetadata) {
            *self.metadata_calls.lock().unwrap() += 1;
        }
    }

    fn test_connection(handler: Arc<RecordingHandler>, local_addr: Vec<u8>) -> RaopConnection {
        let shared = Arc::new(RaopShared {
            rsakey: Some(test_rsa_key_arc()),
            pairing: Arc::new(Pairing::generate().unwrap()),
            hwaddr: vec![0, 1, 2, 3, 4, 5],
            password: String::new(),
            #[cfg(feature = "pipewire-auth-setup-compat")]
            pipewire_auth_setup_compat: false,
            handler,
            pairing_store: Arc::new(MemoryPairingStore::default()),
            identity_seed: [2u8; 32],
            output_sample_rate: None,
            output_max_channels: None,
            audio_buffer_size: 0x10_0000,
            pin: None,
            #[cfg(feature = "video")]
            video_handler: None,
            #[cfg(feature = "video")]
            video_ekey: Arc::new(std::sync::RwLock::new(None)),
            #[cfg(feature = "video")]
            video_eiv: Arc::new(std::sync::RwLock::new(None)),
            pairing_id: "pairing-id".into(),
            device_id: "00:01:02:03:04:05".into(),
            airplay_name: "test-airplay".into(),
            active_audio: Mutex::new(None),
            #[cfg(feature = "hls")]
            hls_handler: None,
        });

        RaopConnection {
            raop_rtp: None,
            fairplay: FairPlay::new(),
            pairing: shared.pairing.create_session(),
            local_addr,
            remote_addr: vec![127, 0, 0, 1],
            remote_socket: "127.0.0.1:5000".parse().unwrap(),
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

    fn request_with_body(method: &str, url: &str, content_type: &str, body: &[u8]) -> HttpRequest {
        let mut req = HttpRequest::new();
        let mut msg = format!(
            "{method} {url} RTSP/1.0\r\nCSeq: 1\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        msg.extend_from_slice(body);
        req.add_data(&msg).unwrap();
        req
    }

    #[test]
    fn local_ip_from_and_ip_from_bytes_support_v4_and_v6() {
        let handler = Arc::new(RecordingHandler::default());
        let conn_v4 = test_connection(handler.clone(), vec![192, 168, 0, 10]);
        assert_eq!(local_ip_from(&conn_v4).to_string(), "192.168.0.10");

        let conn_v6 = test_connection(
            handler,
            "2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
                .to_vec(),
        );
        assert_eq!(local_ip_from(&conn_v6), ip_from_bytes(&conn_v6.local_addr));
    }

    #[test]
    fn bind_addr_for_link_local_v6_falls_back_to_unspecified() {
        let handler = Arc::new(RecordingHandler::default());
        let conn = test_connection(
            handler,
            "fe80::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
                .to_vec(),
        );
        let bind = bind_addr_for(&conn);
        assert_eq!(
            bind.ip(),
            std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
        );
        assert_eq!(bind.port(), 0);
    }

    #[test]
    fn handle_options_ap2_includes_flushbuffered() {
        let handler = Arc::new(RecordingHandler::default());
        let mut conn = test_connection(handler, vec![127, 0, 0, 1]);
        let req = request_with_body("OPTIONS", "*", "text/plain", b"");
        let mut resp = HttpResponse::new("RTSP/1.0", 200, "OK");

        assert!(handle_options(&mut conn, &req, &mut resp).is_none());
        let wire = String::from_utf8(resp.get_data().to_vec()).unwrap();
        assert!(wire.contains("FLUSHBUFFERED"));
        assert!(wire.contains("ANNOUNCE"));
    }

    #[test]
    fn handle_get_parameter_returns_volume_payload_for_text_parameters() {
        let handler = Arc::new(RecordingHandler::default());
        let mut conn = test_connection(handler, vec![127, 0, 0, 1]);
        let req = request_with_body("GET_PARAMETER", "*", "text/parameters", b"volume\r\n");
        let mut resp = HttpResponse::new("RTSP/1.0", 200, "OK");

        let body = handle_get_parameter(&mut conn, &req, &mut resp).expect("volume body");
        assert_eq!(body, b"volume: 0.000000\r\n");
        let wire = String::from_utf8(resp.get_data().to_vec()).unwrap();
        assert!(wire.contains("Content-Type: text/parameters"));
    }

    #[test]
    fn handle_set_parameter_dispatches_volume_progress_coverart_and_metadata() {
        let handler = Arc::new(RecordingHandler::default());
        let mut conn = test_connection(handler.clone(), vec![127, 0, 0, 1]);

        let mut resp = HttpResponse::new("RTSP/1.0", 200, "OK");
        let req_volume = request_with_body(
            "SET_PARAMETER",
            "*",
            "text/parameters",
            b"volume: -18.5\r\n",
        );
        assert!(handle_set_parameter(&mut conn, &req_volume, &mut resp).is_none());

        let req_progress = request_with_body(
            "SET_PARAMETER",
            "*",
            "text/parameters",
            b"progress: 1/2/3\r\n",
        );
        assert!(handle_set_parameter(&mut conn, &req_progress, &mut resp).is_none());

        let req_bad_progress = request_with_body(
            "SET_PARAMETER",
            "*",
            "text/parameters",
            b"progress: x/2/3\r\n",
        );
        assert!(handle_set_parameter(&mut conn, &req_bad_progress, &mut resp).is_none());

        let req_coverart = request_with_body("SET_PARAMETER", "*", "image/png", b"PNGDATA");
        assert!(handle_set_parameter(&mut conn, &req_coverart, &mut resp).is_none());

        let req_meta = request_with_body(
            "SET_PARAMETER",
            "*",
            "application/x-dmap-tagged",
            b"dmappayload",
        );
        assert!(handle_set_parameter(&mut conn, &req_meta, &mut resp).is_none());

        assert_eq!(handler.volumes.lock().unwrap().as_slice(), &[-18.5]);
        assert_eq!(handler.progress.lock().unwrap().as_slice(), &[(1, 2, 3)]);
        assert_eq!(handler.coverart_sizes.lock().unwrap().as_slice(), &[7]);
        assert_eq!(*handler.metadata_calls.lock().unwrap(), 1);
    }

    #[test]
    fn handle_record_adds_audio_latency_header() {
        let handler = Arc::new(RecordingHandler::default());
        let mut conn = test_connection(handler, vec![127, 0, 0, 1]);
        let req = request_with_body("RECORD", "*", "text/plain", b"");
        let mut resp = HttpResponse::new("RTSP/1.0", 200, "OK");

        assert!(handle_record(&mut conn, &req, &mut resp).is_none());
        let wire = String::from_utf8(resp.get_data().to_vec()).unwrap();
        assert!(wire.contains("Audio-Latency: 0"));
    }
}
