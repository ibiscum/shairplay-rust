// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Fabian Schmieder

//! Single Source of Truth (SSOT) for global AirPlay receiver capabilities and profiles.

use super::types::{Ap1Codec, Ap1Encryption};
use crate::error::ServerError;

/// Global device hardware model advertised to Apple clients.
pub(crate) const GLOBAL_MODEL: &str = "AppleTV2,1";

/// Default AP1 codec advertisement. PCM is listed for PipeWire compatibility;
/// ALAC remains available to classic AirPlay senders.
const AP1_DEFAULT_CODECS: &[Ap1Codec] = &[Ap1Codec::Pcm, Ap1Codec::Alac];

/// Default AP1 encryption advertisement. Unencrypted transport is the most
/// interoperable baseline; applications can explicitly require RSA or FairPlay.
const AP1_DEFAULT_ENCRYPTION: &[Ap1Encryption] = &[Ap1Encryption::None];

/// Validated, serialized AP1 mDNS capability advertisement.
///
/// Keeping validation and TXT serialization together prevents the builder and
/// mDNS backends from developing independent interpretations of `cn` and `et`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Ap1Advertisement {
    codecs_txt: String,
    encryption_txt: String,
}

impl Ap1Advertisement {
    pub(crate) fn try_new(
        codecs: Option<Vec<Ap1Codec>>,
        encryption: Option<Vec<Ap1Encryption>>,
    ) -> Result<Self, ServerError> {
        let codecs = configured_or_default(
            codecs,
            AP1_DEFAULT_CODECS,
            "AP1 codec advertisement cannot be empty",
            "AP1 codec advertisement contains duplicates",
        )?;
        let encryption = configured_or_default(
            encryption,
            AP1_DEFAULT_ENCRYPTION,
            "AP1 encryption advertisement cannot be empty",
            "AP1 encryption advertisement contains duplicates",
        )?;

        Ok(Self {
            codecs_txt: encode_txt_values(&codecs, Ap1Codec::txt_value),
            encryption_txt: encode_txt_values(&encryption, Ap1Encryption::txt_value),
        })
    }

    pub(crate) fn codecs_txt(&self) -> &str {
        &self.codecs_txt
    }

    pub(crate) fn encryption_txt(&self) -> &str {
        &self.encryption_txt
    }
}

impl Default for Ap1Advertisement {
    fn default() -> Self {
        Self {
            codecs_txt: encode_txt_values(AP1_DEFAULT_CODECS, Ap1Codec::txt_value),
            encryption_txt: encode_txt_values(AP1_DEFAULT_ENCRYPTION, Ap1Encryption::txt_value),
        }
    }
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
mod ap1_advertisement_tests {
    use super::*;

    #[test]
    fn defaults_are_stable_and_interoperable() {
        let adv = Ap1Advertisement::default();
        assert_eq!(adv.codecs_txt(), "0,1");
        assert_eq!(adv.encryption_txt(), "0");
    }

    #[test]
    fn custom_order_is_preserved() {
        #[cfg(feature = "fairplay")]
        let encryption = vec![Ap1Encryption::FairPlay, Ap1Encryption::Rsa];
        #[cfg(not(feature = "fairplay"))]
        let encryption = vec![Ap1Encryption::None, Ap1Encryption::Rsa];

        let adv = Ap1Advertisement::try_new(
            Some(vec![Ap1Codec::Alac, Ap1Codec::Pcm]),
            Some(encryption),
        )
        .unwrap();
        assert_eq!(adv.codecs_txt(), "1,0");
        #[cfg(feature = "fairplay")]
        assert_eq!(adv.encryption_txt(), "3,1");
        #[cfg(not(feature = "fairplay"))]
        assert_eq!(adv.encryption_txt(), "0,1");
    }

    #[test]
    fn rejects_empty_and_duplicate_configurations() {
        assert!(Ap1Advertisement::try_new(Some(Vec::new()), None).is_err());
        assert!(Ap1Advertisement::try_new(None, Some(Vec::new())).is_err());
        assert!(Ap1Advertisement::try_new(Some(vec![Ap1Codec::Pcm, Ap1Codec::Pcm]), None).is_err());
        assert!(
            Ap1Advertisement::try_new(None, Some(vec![Ap1Encryption::None, Ap1Encryption::None]),)
                .is_err()
        );
    }

    #[test]
    fn try_new_uses_defaults_when_fields_are_omitted() {
        let from_defaults = Ap1Advertisement::default();
        let from_try_new = Ap1Advertisement::try_new(None, None).unwrap();
        assert_eq!(from_try_new, from_defaults);
    }

    #[test]
    fn try_new_overrides_only_requested_dimension() {
        let codecs_only = Ap1Advertisement::try_new(Some(vec![Ap1Codec::Alac]), None).unwrap();
        assert_eq!(codecs_only.codecs_txt(), "1");
        assert_eq!(codecs_only.encryption_txt(), "0");

        let encryption_only =
            Ap1Advertisement::try_new(None, Some(vec![Ap1Encryption::Rsa])).unwrap();
        assert_eq!(encryption_only.codecs_txt(), "0,1");
        assert_eq!(encryption_only.encryption_txt(), "1");
    }
}

fn configured_or_default<T: Copy + Eq>(
    configured: Option<Vec<T>>,
    default: &[T],
    empty_error: &'static str,
    duplicate_error: &'static str,
) -> Result<Vec<T>, ServerError> {
    let values = configured.unwrap_or_else(|| default.to_vec());
    if values.is_empty() {
        return Err(ServerError::InvalidConfiguration(empty_error));
    }
    if values
        .iter()
        .enumerate()
        .any(|(index, value)| values[..index].contains(value))
    {
        return Err(ServerError::InvalidConfiguration(duplicate_error));
    }
    Ok(values)
}

fn encode_txt_values<T: Copy>(values: &[T], encode: fn(T) -> &'static str) -> String {
    let mut result = String::new();
    for (index, value) in values.iter().copied().enumerate() {
        if index != 0 {
            result.push(',');
        }
        result.push_str(encode(value));
    }
    result
}

/// RTSP/mDNS protocol version for AirPlay 2.
#[cfg(feature = "ap2")]
pub(crate) const AP2_PROTOVERS: &str = "1.1";

/// Software build/source version reported in GET /info and mDNS.
#[cfg(feature = "ap2")]
pub(crate) const AP2_SRCVERS: &str = "366.0";

/// AP2 status flag: audio output is available.
#[cfg(feature = "ap2")]
pub(crate) const AP2_STATUS_AUDIO_ATTACHED: u32 = 1 << 2;

/// AP2 status flag (bit 9): one-time HomeKit pairing (a PIN) is required. A PIN
/// accessory advertises this whether paired or not — matches real Apple TVs.
#[cfg(feature = "ap2")]
pub(crate) const AP2_STATUS_ONE_TIME_PAIRING_REQUIRED: u32 = 1 << 9;

/// AP2 status flag (bit 10): the accessory has completed HomeKit access-control
/// setup (i.e. it is paired). Advertised alongside bit 9 once paired.
#[cfg(feature = "ap2")]
pub(crate) const AP2_STATUS_DEVICE_SETUP_FOR_HK_ACCESS_CONTROL: u32 = 1 << 10;

/// Optional debug override for AP2 status flags used by `/info`, `updateInfo`,
/// and mDNS (`sf`/`flags`) generation.
#[cfg(feature = "ap2")]
const AP2_STATUS_FLAGS_OVERRIDE_ENV: &str = "SHAIRPLAY_AP2_STATUS_FLAGS_OVERRIDE";
/// Optional debug override for AP2 features used by `/info`, `updateInfo`, and
/// mDNS (`ft`/`features`) generation.
#[cfg(feature = "ap2")]
const AP2_FEATURES_OVERRIDE_ENV: &str = "SHAIRPLAY_AP2_FEATURES_OVERRIDE";

/// Build AP2 statusFlags for the selected pairing mode.
///
/// Matches the flag *structure* real Apple TVs advertise (`flags=0x18644` =
/// bits 2,6,9,10,15,16): a PIN accessory always keeps bit 9
/// (`OneTimePairingRequired`) and, once paired, *adds* bit 10
/// (`DeviceSetupForHKAccessControl`) — so `sf=0x204` unpaired, `sf=0x604` paired.
///
/// Do NOT instead clear bit 9 to `0x004`: that is a transient (PIN-less)
/// accessory's flag value, so the sender treats us as transient and attempts a
/// transient pair-setup we must reject (stalling the connection). And bit 10
/// *without* bit 9 (`0x404`) makes the sender attempt transient on every
/// connection. Bit 9 says "I'm a PIN device"; bit 10 says "already set up".
#[cfg(feature = "ap2")]
pub(crate) fn ap2_status_flags(requires_pin_pairing: bool, already_paired: bool) -> u32 {
    if let Some(override_flags) = ap2_status_flags_override() {
        return override_flags;
    }
    ap2_status_flags_default(requires_pin_pairing, already_paired)
}

/// Build AP2 feature bitfield for the selected pairing mode.
#[cfg(feature = "ap2")]
pub(crate) fn ap2_features_for_pairing(requires_pin_pairing: bool) -> u64 {
    if let Some(override_features) = ap2_features_override() {
        return override_features;
    }
    crate::net::features::receiver_features_for_pairing(requires_pin_pairing)
}

#[cfg(feature = "ap2")]
fn ap2_status_flags_default(requires_pin_pairing: bool, already_paired: bool) -> u32 {
    let mut flags = AP2_STATUS_AUDIO_ATTACHED;
    if requires_pin_pairing {
        flags |= AP2_STATUS_ONE_TIME_PAIRING_REQUIRED;
        if already_paired {
            flags |= AP2_STATUS_DEVICE_SETUP_FOR_HK_ACCESS_CONTROL;
        }
    }
    flags
}

#[cfg(feature = "ap2")]
fn ap2_status_flags_override() -> Option<u32> {
    use std::sync::OnceLock;

    static OVERRIDE: OnceLock<Option<u32>> = OnceLock::new();
    *OVERRIDE.get_or_init(|| {
        let Some(raw) = std::env::var(AP2_STATUS_FLAGS_OVERRIDE_ENV).ok() else {
            return None;
        };
        let value = raw.trim();
        if value.is_empty() {
            return None;
        }

        match parse_status_flags_override(value) {
            Some(flags) => {
                tracing::warn!(
                    env = AP2_STATUS_FLAGS_OVERRIDE_ENV,
                    status_flags = format_args!("{flags:#x}"),
                    "AP2 status flags override active (debug only)"
                );
                Some(flags)
            }
            None => {
                tracing::warn!(
                    env = AP2_STATUS_FLAGS_OVERRIDE_ENV,
                    value,
                    "Ignoring invalid AP2 status flags override"
                );
                None
            }
        }
    })
}

#[cfg(feature = "ap2")]
fn ap2_features_override() -> Option<u64> {
    use std::sync::OnceLock;

    static OVERRIDE: OnceLock<Option<u64>> = OnceLock::new();
    *OVERRIDE.get_or_init(|| {
        let Some(raw) = std::env::var(AP2_FEATURES_OVERRIDE_ENV).ok() else {
            return None;
        };
        let value = raw.trim();
        if value.is_empty() {
            return None;
        }

        match parse_features_override(value) {
            Some(features) => {
                tracing::warn!(
                    env = AP2_FEATURES_OVERRIDE_ENV,
                    features = format_args!("{features:#x}"),
                    "AP2 features override active (debug only)"
                );
                Some(features)
            }
            None => {
                tracing::warn!(
                    env = AP2_FEATURES_OVERRIDE_ENV,
                    value,
                    "Ignoring invalid AP2 features override"
                );
                None
            }
        }
    })
}

#[cfg(all(test, feature = "ap2"))]
mod status_flag_tests {
    use super::*;

    #[test]
    fn status_flags_match_apple_tv_structure() {
        assert_eq!(
            ap2_status_flags_default(false, false),
            0x004,
            "transient (PIN-less)"
        );
        assert_eq!(
            ap2_status_flags_default(false, true),
            0x004,
            "transient (paired irrelevant)"
        );
        assert_eq!(ap2_status_flags_default(true, false), 0x204, "PIN, unpaired");
        assert_eq!(
            ap2_status_flags_default(true, true),
            0x604,
            "PIN, paired (bits 9+10, like Apple TV)"
        );
    }

    #[test]
    fn status_flags_are_composed_from_named_bits() {
        let transient = ap2_status_flags_default(false, false);
        assert_eq!(transient, AP2_STATUS_AUDIO_ATTACHED);

        let pin_unpaired = ap2_status_flags_default(true, false);
        assert_eq!(
            pin_unpaired,
            AP2_STATUS_AUDIO_ATTACHED | AP2_STATUS_ONE_TIME_PAIRING_REQUIRED
        );

        let pin_paired = ap2_status_flags_default(true, true);
        assert_eq!(
            pin_paired,
            AP2_STATUS_AUDIO_ATTACHED
                | AP2_STATUS_ONE_TIME_PAIRING_REQUIRED
                | AP2_STATUS_DEVICE_SETUP_FOR_HK_ACCESS_CONTROL
        );
    }

    #[test]
    fn status_flags_override_parser_accepts_hex_and_decimal() {
        assert_eq!(parse_status_flags_override("0x204"), Some(0x204));
        assert_eq!(parse_status_flags_override("604"), Some(604));
        assert_eq!(parse_status_flags_override(""), None);
        assert_eq!(parse_status_flags_override("0x"), None);
        assert_eq!(parse_status_flags_override("bogus"), None);
    }

    #[test]
    fn features_override_parser_accepts_hex_and_decimal() {
        assert_eq!(parse_features_override("0x527FFEE6"), Some(0x527FFEE6));
        assert_eq!(parse_features_override("1234"), Some(1234));
        assert_eq!(parse_features_override(""), None);
        assert_eq!(parse_features_override("0x"), None);
        assert_eq!(parse_features_override("bogus"), None);
    }
}

#[cfg(feature = "ap2")]
fn parse_status_flags_override(value: &str) -> Option<u32> {
    parse_u64_override(value).and_then(|v| u32::try_from(v).ok())
}

#[cfg(feature = "ap2")]
fn parse_features_override(value: &str) -> Option<u64> {
    parse_u64_override(value)
}

#[cfg(feature = "ap2")]
fn parse_u64_override(value: &str) -> Option<u64> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        return u64::from_str_radix(hex, 16).ok();
    }
    value.parse::<u64>().ok()
}

// --- Screen Mirroring (Video) Display Specifications ---
// Only consumed by the `video` screen-mirroring path in handlers_ap2.

/// Width in pixels advertised for the virtual display target.
#[cfg(feature = "video")]
pub(crate) const MIRRORING_WIDTH: i64 = 1920;

/// Height in pixels advertised for the virtual display target.
#[cfg(feature = "video")]
pub(crate) const MIRRORING_HEIGHT: i64 = 1080;

/// Frame rate advertised for the virtual display target.
#[cfg(feature = "video")]
pub(crate) const MIRRORING_FPS: i64 = 60;

/// Static UUID tag for the virtual display target.
#[cfg(feature = "video")]
pub(crate) const MIRRORING_UUID: &str = "shairplay_display";

/// Display features bitmask advertised for screen mirroring.
#[cfg(feature = "video")]
pub(crate) const MIRRORING_FEATURES: i64 = 2;
