//! Audio codec implementations (ALAC, AAC, resampling).

pub(crate) mod alac;
#[cfg(feature = "resample")]
pub(crate) mod resample;

#[cfg(feature = "ap2")]
pub(crate) mod aac;

#[cfg(test)]
mod tests {
    use super::alac::{AlacDecoder, AlacFormat};

    #[test]
    fn alac_module_is_available_in_default_build() {
        let mut dec = AlacDecoder::new(16, 2);
        let mut out = [0u8; 8];
        assert_eq!(dec.decode_frame(&[], &mut out), 0);
    }

    #[test]
    fn alac_audio_format_mapping_stays_stable() {
        let parsed = AlacFormat::from_audio_format(0x0004_0000);
        assert_eq!(parsed.map(|f| (f.sample_rate, f.bit_depth, f.channels)), Some((44_100, 16, 2)));
        assert_eq!(AlacFormat::from_audio_format(0x0000_FACE), None);
    }

    #[cfg(feature = "resample")]
    #[test]
    fn resample_module_is_accessible_when_feature_enabled() {
        assert!(super::resample::StreamResampler::new(44_100, 44_100, 2).is_none());
    }

    #[cfg(feature = "ap2")]
    #[test]
    fn aac_module_is_accessible_when_feature_enabled() {
        let ssrc = super::aac::AudioSsrc::from_u32(0x1600_0000);
        assert_eq!(ssrc.sample_rate(), Some(44_100));
        assert_eq!(ssrc.channels(), Some(2));
    }
}
