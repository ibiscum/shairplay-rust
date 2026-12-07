//! Protocol labels/constants used for AP2 key derivation.

#[cfg(feature = "ap2")]
pub(crate) const CONTROL_SALT: &str = "Control-Salt";
#[cfg(feature = "ap2")]
pub(crate) const CONTROL_READ_KEY_INFO: &str = "Control-Read-Encryption-Key";
#[cfg(feature = "ap2")]
pub(crate) const CONTROL_WRITE_KEY_INFO: &str = "Control-Write-Encryption-Key";

#[cfg(feature = "ap2")]
pub(crate) const EVENTS_SALT: &str = "Events-Salt";
#[cfg(feature = "ap2")]
pub(crate) const EVENTS_READ_KEY_INFO: &str = "Events-Read-Encryption-Key";
#[cfg(feature = "ap2")]
pub(crate) const EVENTS_WRITE_KEY_INFO: &str = "Events-Write-Encryption-Key";

#[cfg(all(feature = "ap2", feature = "video"))]
pub(crate) const VIDEO_STREAM_KEY_LABEL: &str = "AirPlayStreamKey";
#[cfg(all(feature = "ap2", feature = "video"))]
pub(crate) const VIDEO_STREAM_IV_LABEL: &str = "AirPlayStreamIV";

#[cfg(test)]
mod tests {
    #[cfg(feature = "ap2")]
    use super::{
        CONTROL_READ_KEY_INFO, CONTROL_SALT, CONTROL_WRITE_KEY_INFO, EVENTS_READ_KEY_INFO,
        EVENTS_SALT, EVENTS_WRITE_KEY_INFO,
    };

    #[cfg(all(feature = "ap2", feature = "video"))]
    use super::{VIDEO_STREAM_IV_LABEL, VIDEO_STREAM_KEY_LABEL};

    #[cfg(feature = "ap2")]
    #[test]
    fn control_and_event_labels_are_non_empty_and_distinct() {
        for label in [
            CONTROL_SALT,
            CONTROL_READ_KEY_INFO,
            CONTROL_WRITE_KEY_INFO,
            EVENTS_SALT,
            EVENTS_READ_KEY_INFO,
            EVENTS_WRITE_KEY_INFO,
        ] {
            assert!(!label.is_empty(), "label must not be empty");
        }

        assert_ne!(CONTROL_SALT, EVENTS_SALT);
        assert_ne!(CONTROL_READ_KEY_INFO, CONTROL_WRITE_KEY_INFO);
        assert_ne!(EVENTS_READ_KEY_INFO, EVENTS_WRITE_KEY_INFO);
    }

    #[cfg(feature = "ap2")]
    #[test]
    fn read_write_labels_match_channel_namespace() {
        assert!(CONTROL_READ_KEY_INFO.starts_with("Control-"));
        assert!(CONTROL_WRITE_KEY_INFO.starts_with("Control-"));
        assert!(EVENTS_READ_KEY_INFO.starts_with("Events-"));
        assert!(EVENTS_WRITE_KEY_INFO.starts_with("Events-"));
    }

    #[cfg(all(feature = "ap2", feature = "video"))]
    #[test]
    fn video_labels_are_stable_and_distinct() {
        assert_eq!(VIDEO_STREAM_KEY_LABEL, "AirPlayStreamKey");
        assert_eq!(VIDEO_STREAM_IV_LABEL, "AirPlayStreamIV");
        assert_ne!(VIDEO_STREAM_KEY_LABEL, VIDEO_STREAM_IV_LABEL);
    }
}
