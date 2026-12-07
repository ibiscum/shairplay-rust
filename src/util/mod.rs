//! Utility functions — hardware address formatting, hex encoding, monotonic-ish time.

use std::fmt::Write;

#[cfg(feature = "ap2")]
fn nanos_u128_to_u64_saturating(nanos: u128) -> u64 {
    nanos.min(u64::MAX as u128) as u64
}

/// Current wall-clock time in nanoseconds since the UNIX epoch.
///
/// Saturates to 0 if the clock is before the epoch. Used by the AP2 audio
/// playout scheduler and PTP timing code.
#[cfg(feature = "ap2")]
pub fn now_ns() -> u64 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    nanos_u128_to_u64_saturating(nanos)
}

/// Format a hardware address for RAOP service name: "AABBCCDDEEFF" (uppercase hex, no separators).
/// Equivalent to utils_hwaddr_raop.
pub fn hwaddr_raop(hwaddr: &[u8]) -> String {
    let mut s = String::with_capacity(hwaddr.len() * 2);
    for &b in hwaddr {
        write!(s, "{b:02X}").unwrap();
    }
    s
}

/// Format a hardware address for AirPlay device ID: "aa:bb:cc:dd:ee:ff" (lowercase hex, colon-separated).
/// Equivalent to utils_hwaddr_airplay.
pub fn hwaddr_airplay(hwaddr: &[u8]) -> String {
    let mut s = String::with_capacity(hwaddr.len() * 3);
    for (i, &b) in hwaddr.iter().enumerate() {
        if i > 0 {
            s.push(':');
        }
        write!(s, "{b:02x}").unwrap();
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hwaddr_raop_c_vector() {
        assert_eq!(
            hwaddr_raop(&[0x48, 0x5d, 0x60, 0x7c, 0xee, 0x22]),
            "485D607CEE22"
        );
    }

    #[test]
    fn hwaddr_airplay_c_vector() {
        assert_eq!(
            hwaddr_airplay(&[0x48, 0x5d, 0x60, 0x7c, 0xee, 0x22]),
            "48:5d:60:7c:ee:22"
        );
    }

    #[test]
    fn hwaddr_formatting_empty_input() {
        assert_eq!(hwaddr_raop(&[]), "");
        assert_eq!(hwaddr_airplay(&[]), "");
    }

    #[test]
    fn hwaddr_formatting_single_byte_has_no_extra_separators() {
        assert_eq!(hwaddr_raop(&[0x0a]), "0A");
        assert_eq!(hwaddr_airplay(&[0x0a]), "0a");
    }

    #[test]
    fn hwaddr_formatting_preserves_full_width_and_separator_count() {
        let hw = [0x00, 0x01, 0x0a, 0x10];
        let raop = hwaddr_raop(&hw);
        let airplay = hwaddr_airplay(&hw);

        assert_eq!(raop, "00010A10");
        assert_eq!(airplay, "00:01:0a:10");
        assert_eq!(raop.len(), hw.len() * 2);
        assert_eq!(airplay.matches(':').count(), hw.len() - 1);
    }

    #[cfg(feature = "ap2")]
    #[test]
    fn nanos_u128_to_u64_saturates() {
        assert_eq!(nanos_u128_to_u64_saturating(123), 123);
        assert_eq!(nanos_u128_to_u64_saturating(u64::MAX as u128), u64::MAX);
        assert_eq!(
            nanos_u128_to_u64_saturating((u64::MAX as u128) + 1),
            u64::MAX
        );
        assert_eq!(nanos_u128_to_u64_saturating(u128::MAX), u64::MAX);
    }
}
