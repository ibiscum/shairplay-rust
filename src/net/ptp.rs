//! Minimal PTP timing client for AirPlay 2 (Apple aPTP profile).
//!
//! Listens on UDP ports 319 (event) and 320 (general) for PTP Sync/Follow_Up/Announce
//! messages. Tracks master clock ID and computes local-to-master time offset with smoothing.
//! Ports 319/320 require root or CAP_NET_BIND_SERVICE.

// Unwired AP2 PTP timing client — implemented but not yet connected to the playout
// path; retained for future multi-room sync.
#![allow(dead_code)]

use std::sync::{Arc, RwLock};

use crate::util::now_ns;

/// PTP message types (IEEE 1588).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PtpMessageType {
    /// Sync message.
    Sync = 0,
    /// Follow-up message (carries precise timestamp).
    FollowUp = 8,
    /// Announce message (master clock election).
    Announce = 11,
    /// Unrecognized message type.
    Other = 0xFF,
}

impl From<u8> for PtpMessageType {
    fn from(v: u8) -> Self {
        match v & 0x0F {
            0 => Self::Sync,
            8 => Self::FollowUp,
            11 => Self::Announce,
            _ => Self::Other,
        }
    }
}

/// Clock info shared between PTP receiver and audio pipeline.
#[derive(Debug, Clone, Default)]
pub struct PtpClockInfo {
    /// IEEE 1588 clock identity of the current master.
    pub master_clock_id: u64,
    /// Local time (ns) when offset was last calculated.
    pub local_time: u64, // ns, when offset was last calculated
    /// Add to local time to get master time (ns).
    pub offset: u64, // add to local time to get master time
    /// Local time (ns) when this master was first seen.
    pub mastership_start_time: u64, // ns
}

/// Thread-safe PTP clock state.
#[derive(Clone)]
pub struct PtpClock {
    info: Arc<RwLock<PtpClockInfo>>,
}

impl Default for PtpClock {
    fn default() -> Self {
        Self::new()
    }
}

impl PtpClock {
    /// Create a new instance with default state.
    pub fn new() -> Self {
        Self {
            info: Arc::new(RwLock::new(PtpClockInfo::default())),
        }
    }

    /// Get a snapshot of the current clock state.
    pub fn get_info(&self) -> PtpClockInfo {
        self.info.read().unwrap().clone()
    }

    /// Update the clock state with a new offset measurement.
    pub fn update(&self, clock_id: u64, local_time: u64, offset: u64, mastership_start: u64) {
        let mut info = self.info.write().unwrap();
        info.master_clock_id = clock_id;
        info.local_time = local_time;
        info.offset = offset;
        info.mastership_start_time = mastership_start;
    }

    /// Get current master time in nanoseconds.
    pub fn master_time_now(&self) -> Option<u64> {
        let info = self.info.read().unwrap();
        if info.master_clock_id == 0 {
            return None;
        }
        let now = now_ns();
        Some(now.wrapping_add(info.offset))
    }
}

/// Parse a PTP Follow_Up message and extract the preciseOriginTimestamp.
/// Returns (clock_id, precise_origin_timestamp_ns, correction_field_ns).
pub fn parse_follow_up(buf: &[u8]) -> Option<(u64, u64, i64)> {
    if buf.len() < 54 {
        return None;
    }
    let msg_type = PtpMessageType::from(buf[0]);
    if msg_type != PtpMessageType::FollowUp {
        return None;
    }

    // Clock identity: bytes 20..28
    let clock_id = u64::from_be_bytes(buf[20..28].try_into().ok()?);

    // Correction field: bytes 8..16 (signed, in units of 2^-16 ns)
    let correction_raw = i64::from_be_bytes(buf[8..16].try_into().ok()?);
    let correction_ns = correction_raw / 65536;

    // preciseOriginTimestamp: bytes 34..44 (6-byte seconds + 4-byte nanoseconds)
    let seconds_hi = u16::from_be_bytes([buf[34], buf[35]]) as u64;
    let seconds_lo = u32::from_be_bytes(buf[36..40].try_into().ok()?) as u64;
    let nanoseconds = u32::from_be_bytes(buf[40..44].try_into().ok()?) as u64;
    if nanoseconds >= 1_000_000_000 {
        return None;
    }
    let seconds = (seconds_hi << 32) | seconds_lo;
    let timestamp_ns = seconds
        .checked_mul(1_000_000_000)?
        .checked_add(nanoseconds)?;
    let adjusted_timestamp = timestamp_ns.checked_add_signed(correction_ns)?;

    Some((clock_id, adjusted_timestamp, correction_ns))
}

/// Parse a PTP Announce message and extract the clock identity.
pub fn parse_announce(buf: &[u8]) -> Option<u64> {
    if buf.len() < 64 {
        return None;
    }
    let msg_type = PtpMessageType::from(buf[0]);
    if msg_type != PtpMessageType::Announce {
        return None;
    }
    let clock_id = u64::from_be_bytes(buf[20..28].try_into().ok()?);
    Some(clock_id)
}

fn ptp_port_role(port: u16) -> &'static str {
    match port {
        319 => "event",
        320 => "general",
        _ => "unknown",
    }
}

fn ptp_message_name(raw_type: u8) -> &'static str {
    match raw_type {
        0 => "Sync",
        1 => "Delay_Req",
        8 => "Follow_Up",
        9 => "Delay_Resp",
        11 => "Announce",
        12 => "Signaling",
        13 => "Management",
        _ => "?",
    }
}

fn ptp_port_interpretation(port: u16, raw_type: u8) -> &'static str {
    match (port, raw_type) {
        (319, 0 | 1) => "event-lane timing message",
        (319, 8 | 9 | 11 | 12 | 13) => "general-lane message on event port (sender-specific)",
        (320, 8 | 9 | 11 | 12 | 13) => "general-lane control/timing message",
        (320, 0 | 1) => "event-lane message on general port (sender-specific)",
        _ => "unrecognized/other PTP message",
    }
}

fn ptp_sequence_id(buf: &[u8]) -> Option<u16> {
    let bytes: [u8; 2] = buf.get(30..32)?.try_into().ok()?;
    Some(u16::from_be_bytes(bytes))
}

/// Socket creation can report an unsupported family through an OS-specific error.
fn ipv6_unavailable(error: &std::io::Error) -> bool {
    #[cfg(unix)]
    const FAMILY_ERRORS: &[i32] = &[libc::EAFNOSUPPORT, libc::EPROTONOSUPPORT];
    #[cfg(windows)]
    const FAMILY_ERRORS: &[i32] = &[
        windows_sys::Win32::Networking::WinSock::WSAEAFNOSUPPORT,
        windows_sys::Win32::Networking::WinSock::WSAEPROTONOSUPPORT,
    ];
    #[cfg(not(any(unix, windows)))]
    const FAMILY_ERRORS: &[i32] = &[];

    matches!(
        error.kind(),
        std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::Unsupported
    ) || error
        .raw_os_error()
        .is_some_and(|code| FAMILY_ERRORS.contains(&code))
}

/// AirPlay 2 PTP sink: bind the PTP event (319) and general (320) ports and
/// drain the sender's clock stream. We do not discipline a clock — draining is
/// enough. With nothing bound, every PTP packet the sender emits bounces an
/// ICMPv6 port-unreachable, which the sender reads as "no PTP peer here" and
/// stalls the buffered-audio start by several seconds; accepting the packets
/// removes that stall (measured ~2.6s → ~0.5s before the type-103 SETUP).
///
/// Received messages are decoded at `debug`; the first is noted once at `info`.
/// Binds gracefully — ports <1024 may need root / `CAP_NET_BIND_SERVICE`; on bind
/// failure it logs one line and returns, leaving normal operation untouched.
/// IPv6-unspecified bind (AirPlay timing traffic is IPv6), IPv4 on hosts without IPv6. Set `SHAIRPLAY_NO_PTP`
/// to skip the bind (for A/B measuring the effect).
pub(crate) async fn spawn_ptp_sink() {
    if std::env::var("SHAIRPLAY_NO_PTP").is_ok() {
        tracing::info!("PTP sink disabled via SHAIRPLAY_NO_PTP — expect slow AP2 connect");
        return;
    }
    let seen = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut bound = 0u8;
    for port in [319u16, 320u16] {
        tracing::debug!(
            port,
            role = ptp_port_role(port),
            bind_addr = %std::net::SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), port),
            "PTP sink bind attempt (IPv6)"
        );
        let bind = match tokio::net::UdpSocket::bind((std::net::Ipv6Addr::UNSPECIFIED, port)).await
        {
            Err(e) if ipv6_unavailable(&e) => {
                tracing::debug!(
                    port,
                    role = ptp_port_role(port),
                    error = %e,
                    "IPv6 unavailable for PTP; falling back to IPv4 bind"
                );
                tokio::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, port)).await
            }
            r => r,
        };
        match bind {
            Ok(sock) => {
                bound += 1;
                let local = sock.local_addr().ok();
                tracing::debug!(
                    port,
                    role = ptp_port_role(port),
                    local = ?local,
                    "PTP sink bound"
                );
                let seen = seen.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    loop {
                        match sock.recv_from(&mut buf).await {
                            Ok((n, from)) => log_ptp_packet(port, from, &buf[..n], &seen),
                            Err(e) => {
                                tracing::warn!(port, "PTP sink recv error: {e}");
                                break;
                            }
                        }
                    }
                });
            }
            Err(e) => tracing::warn!(
                port,
                error = %e,
                "PTP sink: cannot bind (ports <1024 may need sudo / setcap CAP_NET_BIND_SERVICE)"
            ),
        }
    }
    if bound > 0 {
        tracing::info!(
            ports = bound,
            "PTP sink active on 319/320 — accepting sender clock (keeps AP2 connect fast)"
        );
    }
}

/// Decode one inbound PTP datagram at `debug` (message type from the low nibble
/// of byte 0, domain, source, length, plus Follow_Up/Announce detail). The first
/// packet seen is noted once at `info` to confirm the sender engaged PTP.
fn log_ptp_packet(
    port: u16,
    from: std::net::SocketAddr,
    buf: &[u8],
    seen: &std::sync::atomic::AtomicBool,
) {
    if !seen.swap(true, std::sync::atomic::Ordering::Relaxed) {
        tracing::info!(%from, "PTP: receiving sender clock — AP2 timing path healthy");
    }
    let raw_type = buf.first().map(|b| b & 0x0F).unwrap_or(0xFF);
    let domain = buf.get(4).copied().unwrap_or(0);
    let sequence_id = ptp_sequence_id(buf);
    let name = ptp_message_name(raw_type);
    tracing::debug!(
        port,
        role = ptp_port_role(port),
        %from,
        len = buf.len(),
        msg = name,
        raw_type,
        domain,
        sequence_id = ?sequence_id,
        interpretation = ptp_port_interpretation(port, raw_type),
        "PTP in"
    );
    if let Some((clock_id, origin_ns, corr_ns)) = parse_follow_up(buf) {
        tracing::debug!(
            clock_id = format!("{clock_id:016x}"),
            origin_ns,
            corr_ns,
            "  ↳ Follow_Up"
        );
    } else if let Some(clock_id) = parse_announce(buf) {
        tracing::debug!(
            clock_id = format!("{clock_id:016x}"),
            "  ↳ Announce (grandmaster)"
        );
    }
}

/// Offset smoother matching NQPTP behavior.
pub struct OffsetSmoother {
    previous_offset: u64,
    previous_time: u64,
    mastership_start: u64,
    initialized: bool,
}

impl Default for OffsetSmoother {
    fn default() -> Self {
        Self::new()
    }
}

impl OffsetSmoother {
    /// Create a new instance with default state.
    pub fn new() -> Self {
        Self {
            previous_offset: 0,
            previous_time: 0,
            mastership_start: 0,
            initialized: false,
        }
    }

    /// Process a new offset sample. Returns the smoothed offset.
    pub fn update(&mut self, raw_offset: u64, reception_time: u64) -> u64 {
        if !self.initialized {
            self.previous_offset = raw_offset;
            self.previous_time = reception_time;
            self.mastership_start = reception_time;
            self.initialized = true;
            return raw_offset;
        }

        let jitter = raw_offset as i64 - self.previous_offset as i64;
        let mastership_time = reception_time.saturating_sub(self.mastership_start) as i64;

        let smoothed = if jitter < 0 {
            // Negative jitter: clamp and apply slowly
            let clamped = jitter.max(-2_500_000);
            if mastership_time > 1_000_000_000 {
                (self.previous_offset as i64 + clamped / 256) as u64
            } else {
                self.previous_offset
            }
        } else if mastership_time < 1_000_000_000 {
            // Early: accept positive changes quickly
            (self.previous_offset as i64 + jitter) as u64
        } else {
            // Later: smooth positive changes
            (self.previous_offset as i64 + jitter / 16) as u64
        };

        self.previous_offset = smoothed;
        self.previous_time = reception_time;
        smoothed
    }

    /// Reset the smoother to uninitialized state.
    pub fn reset(&mut self) {
        self.initialized = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_fallback_requires_unavailable_ipv6() {
        use std::io::{Error, ErrorKind};

        assert!(ipv6_unavailable(&Error::from(ErrorKind::AddrNotAvailable)));
        #[cfg(unix)]
        assert!(ipv6_unavailable(&Error::from_raw_os_error(
            libc::EAFNOSUPPORT
        )));
        #[cfg(windows)]
        assert!(ipv6_unavailable(&Error::from_raw_os_error(
            windows_sys::Win32::Networking::WinSock::WSAEAFNOSUPPORT
        )));
        for kind in [
            ErrorKind::AddrInUse,
            ErrorKind::PermissionDenied,
            ErrorKind::OutOfMemory,
        ] {
            assert!(!ipv6_unavailable(&Error::from(kind)));
        }
    }

    #[test]
    fn parse_follow_up_valid() {
        // Construct a minimal Follow_Up message (54 bytes)
        let mut buf = vec![0u8; 54];
        buf[0] = 0x08; // Follow_Up type
        // Clock identity at bytes 20..28
        buf[20..28].copy_from_slice(&0xAABBCCDD11223344u64.to_be_bytes());
        // Correction field at bytes 8..16 (0 for simplicity)
        // preciseOriginTimestamp at bytes 34..44
        // seconds_hi = 0, seconds_lo = 1000, nanoseconds = 500000000
        buf[36..40].copy_from_slice(&1000u32.to_be_bytes());
        buf[40..44].copy_from_slice(&500_000_000u32.to_be_bytes());

        let (clock_id, ts, corr) = parse_follow_up(&buf).unwrap();
        assert_eq!(clock_id, 0xAABBCCDD11223344);
        assert_eq!(ts, 1000 * 1_000_000_000 + 500_000_000);
        assert_eq!(corr, 0);
    }

    #[test]
    fn parse_announce_valid() {
        let mut buf = vec![0u8; 64];
        buf[0] = 0x0B; // Announce type
        buf[20..28].copy_from_slice(&0x1234567890ABCDEFu64.to_be_bytes());
        let clock_id = parse_announce(&buf).unwrap();
        assert_eq!(clock_id, 0x1234567890ABCDEF);
    }

    #[test]
    fn parse_follow_up_rejects_invalid_nanoseconds() {
        let mut buf = vec![0u8; 54];
        buf[0] = 0x08; // Follow_Up type
        buf[40..44].copy_from_slice(&1_000_000_000u32.to_be_bytes());
        assert!(parse_follow_up(&buf).is_none());
    }

    #[test]
    fn parse_follow_up_rejects_non_follow_up_type() {
        let mut buf = vec![0u8; 54];
        buf[0] = 0x00; // Sync type, not Follow_Up
        assert!(parse_follow_up(&buf).is_none());
    }

    #[test]
    fn parse_follow_up_applies_negative_correction() {
        let mut buf = vec![0u8; 54];
        buf[0] = 0x08; // Follow_Up type
        buf[20..28].copy_from_slice(&0xAABBCCDD11223344u64.to_be_bytes());
        // -1ns in 2^-16ns units.
        buf[8..16].copy_from_slice(&(-65_536i64).to_be_bytes());
        buf[36..40].copy_from_slice(&1000u32.to_be_bytes());
        buf[40..44].copy_from_slice(&500_000_000u32.to_be_bytes());

        let (_, ts, corr) = parse_follow_up(&buf).unwrap();
        assert_eq!(corr, -1);
        assert_eq!(ts, 1_000_499_999_999);
    }

    #[test]
    fn parse_follow_up_rejects_signed_underflow() {
        let mut buf = vec![0u8; 54];
        buf[0] = 0x08; // Follow_Up type
        // -1ns with zero timestamp should underflow and be rejected.
        buf[8..16].copy_from_slice(&(-65_536i64).to_be_bytes());
        assert!(parse_follow_up(&buf).is_none());
    }

    #[test]
    fn port_helpers_and_sequence_id_parsing() {
        assert_eq!(ptp_port_role(319), "event");
        assert_eq!(ptp_port_role(320), "general");
        assert_eq!(
            ptp_port_interpretation(319, 0),
            "event-lane timing message"
        );
        assert_eq!(
            ptp_port_interpretation(320, 11),
            "general-lane control/timing message"
        );

        let mut buf = [0u8; 64];
        buf[30..32].copy_from_slice(&0x1234_u16.to_be_bytes());
        assert_eq!(ptp_sequence_id(&buf), Some(0x1234));
        assert_eq!(ptp_sequence_id(&buf[..31]), None);
    }

    #[test]
    fn smoother_first_sample_passthrough() {
        let mut s = OffsetSmoother::new();
        let result = s.update(1_000_000, 100_000_000);
        assert_eq!(result, 1_000_000);
    }

    #[test]
    fn smoother_positive_jitter_early() {
        let mut s = OffsetSmoother::new();
        s.update(1_000_000, 0);
        // Early phase (< 1s mastership): positive jitter accepted fully
        let result = s.update(1_100_000, 500_000_000);
        assert_eq!(result, 1_100_000);
    }

    #[test]
    fn smoother_negative_jitter_clamped() {
        let mut s = OffsetSmoother::new();
        s.update(1_000_000, 0);
        // Early phase: negative jitter ignored
        let result = s.update(900_000, 500_000_000);
        assert_eq!(result, 1_000_000); // unchanged
    }

    #[test]
    fn smoother_positive_jitter_late_is_divided_by_16() {
        let mut s = OffsetSmoother::new();
        s.update(1_000_000, 0);
        // After 1s mastership, positive jitter is smoothed by /16.
        let result = s.update(1_160_000, 1_500_000_000);
        assert_eq!(result, 1_010_000);
    }

    #[test]
    fn smoother_negative_jitter_late_is_clamped_and_divided_by_256() {
        let mut s = OffsetSmoother::new();
        s.update(10_000_000, 0);
        // Very large negative jitter gets clamped to -2_500_000 then /256.
        let result = s.update(1_000_000, 2_000_000_000);
        assert_eq!(result, 9_990_235);
    }

    #[test]
    fn smoother_reset_restores_first_sample_passthrough() {
        let mut s = OffsetSmoother::new();
        s.update(1_000_000, 0);
        let smoothed = s.update(1_160_000, 1_500_000_000);
        assert_eq!(smoothed, 1_010_000);

        s.reset();
        let reinitialized = s.update(2_500_000, 2_000_000_000);
        assert_eq!(reinitialized, 2_500_000);
    }

    #[test]
    fn ptp_clock_master_time() {
        let clock = PtpClock::new();
        assert!(clock.master_time_now().is_none());
        clock.update(1, now_ns(), 42, now_ns());
        let mt = clock.master_time_now().unwrap();
        assert!(mt > 42); // should be now + 42
    }
}

/// PTP-anchored audio playout timing.
/// Converts RTP timestamps to local playout times using PTP clock offset.
pub struct PtpAnchor {
    /// PTP master clock identity.
    pub clock_id: u64,
    /// RTP timestamp at the anchor point.
    pub anchor_rtp: u32,
    /// Master network time (ns) at the anchor point.
    pub anchor_network_time_ns: u64,
    /// Audio sample rate (for RTP timestamp → time conversion).
    pub sample_rate: u32,
}

impl PtpAnchor {
    /// Set anchor from SETRATEANCHORTI parameters.
    pub fn new(
        clock_id: u64,
        rtp_time: u32,
        network_secs: u64,
        network_frac: u64,
        sample_rate: u32,
    ) -> Self {
        // Convert network time to nanoseconds (frac is 64-bit fixed point, MSB = 0.5)
        let frac_ns = ((network_frac as u128) * 1_000_000_000u128) >> 64;
        let network_time_ns = (network_secs as u128)
            .saturating_mul(1_000_000_000u128)
            .saturating_add(frac_ns)
            .min(u64::MAX as u128) as u64;
        Self {
            clock_id,
            anchor_rtp: rtp_time,
            anchor_network_time_ns: network_time_ns,
            sample_rate,
        }
    }

    /// Given a PTP clock offset, compute the local time (ns) when an RTP frame should play.
    /// `ptp_offset` = add to local time to get master time (from PtpClock), and can be negative.
    pub fn local_playout_time(&self, rtp_timestamp: u32, ptp_offset: i64) -> u64 {
        if self.sample_rate == 0 {
            // Defensive fallback for malformed or absent sample-rate signaling.
            let local = (self.anchor_network_time_ns as i128) - (ptp_offset as i128);
            return local.clamp(0, u64::MAX as i128) as u64;
        }
        // Cast through i32 so near-wrap old/out-of-order packets keep a negative delta.
        let frame_diff = rtp_timestamp.wrapping_sub(self.anchor_rtp) as i32 as i128;
        let time_diff_ns = (frame_diff * 1_000_000_000) / self.sample_rate as i128;
        let master_playout = (self.anchor_network_time_ns as i128) + time_diff_ns;
        // local_time = master_time - offset
        let local = master_playout - (ptp_offset as i128);
        local.clamp(0, u64::MAX as i128) as u64
    }

    /// How many nanoseconds until this RTP frame should play?
    pub fn delay_until_playout(&self, rtp_timestamp: u32, ptp_offset: i64) -> i64 {
        let target = self.local_playout_time(rtp_timestamp, ptp_offset);
        let now = now_ns();
        (target as i128 - now as i128).clamp(i64::MIN as i128, i64::MAX as i128) as i64
    }
}

#[cfg(test)]
mod anchor_tests {
    use super::*;

    #[test]
    fn anchor_playout_at_anchor_point() {
        let anchor = PtpAnchor::new(1, 1000, 5, 0, 44100);
        // At the anchor RTP time, playout should be at anchor_network_time - offset
        let local = anchor.local_playout_time(1000, 100);
        assert_eq!(local, 5_000_000_000 - 100);
    }

    #[test]
    fn anchor_playout_one_second_later() {
        let anchor = PtpAnchor::new(1, 0, 10, 0, 44100);
        // 44100 frames later = 1 second
        let local = anchor.local_playout_time(44100, 0);
        assert_eq!(local, 11_000_000_000); // 10s + 1s
    }

    #[test]
    fn anchor_playout_with_offset() {
        let anchor = PtpAnchor::new(1, 0, 10, 0, 48000);
        // 48000 frames = 1 second, offset = 500ms
        let local = anchor.local_playout_time(48000, 500_000_000);
        // master time = 11s, local = 11s - 0.5s = 10.5s
        assert_eq!(local, 10_500_000_000);
    }

    #[test]
    fn anchor_playout_48000_half_second() {
        let anchor = PtpAnchor::new(1, 0, 3, 0, 48000);
        // 24000 frames later = 0.5 second
        let local = anchor.local_playout_time(24_000, 0);
        assert_eq!(local, 3_500_000_000);
    }

    #[test]
    fn anchor_playout_96000_one_second() {
        let anchor = PtpAnchor::new(1, 0, 20, 0, 96_000);
        // 96000 frames later = 1 second
        let local = anchor.local_playout_time(96_000, 0);
        assert_eq!(local, 21_000_000_000);
    }

    #[test]
    fn anchor_playout_96000_quarter_second_with_offset() {
        let anchor = PtpAnchor::new(1, 0, 8, 0, 96_000);
        // 24000 frames later = 0.25 second, then subtract 10ms offset
        let local = anchor.local_playout_time(24_000, 10_000_000);
        assert_eq!(local, 8_240_000_000);
    }

    #[test]
    fn anchor_network_frac_conversion() {
        // frac = 0x8000000000000000 means 0.5 seconds
        let anchor = PtpAnchor::new(1, 0, 1, 0x8000_0000_0000_0000, 44100);
        assert_eq!(anchor.anchor_network_time_ns, 1_500_000_000);
    }

    #[test]
    fn anchor_zero_sample_rate_falls_back_to_anchor_time() {
        let anchor = PtpAnchor::new(1, 1234, 5, 0, 0);
        let local = anchor.local_playout_time(5678, 100);
        assert_eq!(local, 4_999_999_900);
    }

    #[test]
    fn anchor_uses_wrapping_rtp_delta() {
        let anchor = PtpAnchor::new(1, u32::MAX - 100, 10, 0, 44100);
        // RTP wrapped: delta should be 200 samples, not a large negative jump.
        let local = anchor.local_playout_time(99, 0);
        assert_eq!(local, 10_004_535_147);
    }

    #[test]
    fn anchor_allows_negative_ptp_offset() {
        let anchor = PtpAnchor::new(1, 0, 10, 0, 44100);
        let local = anchor.local_playout_time(0, -500_000_000);
        assert_eq!(local, 10_500_000_000);
    }

    #[test]
    fn anchor_old_packet_uses_negative_delta() {
        let anchor = PtpAnchor::new(1, 1000, 10, 0, 44100);
        let local = anchor.local_playout_time(900, 0);
        assert_eq!(local, 9_997_732_427);
    }

    #[test]
    fn anchor_clamps_negative_local_time_to_zero() {
        let anchor = PtpAnchor::new(1, 0, 0, 0, 44100);
        let local = anchor.local_playout_time(0, 1);
        assert_eq!(local, 0);
    }
}
