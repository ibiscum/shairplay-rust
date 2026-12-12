//! AAC decoder with ADTS framing for AirPlay 2 buffered audio.
//!
//! Raw AAC packets from the buffered audio stream need ADTS headers
//! prepended before they can be decoded. Ported from ap2_buffered_audio_processor.c.

/// SSRC values identifying the audio format (from shairport-sync player.h).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
/// Audio format identifier from the RTP SSRC field. Apple uses magic values to signal codec/rate.
pub(crate) enum AudioSsrc {
    /// Unknown or unrecognized format.
    None = 0,
    /// ALAC 44100 Hz 16-bit stereo.
    Alac44100S16Stereo = 0x0000FACE,
    /// ALAC 48000 Hz 24-bit stereo.
    Alac48000S24Stereo = 0x15000000,
    /// AAC 44100 Hz 24-bit float stereo.
    Aac44100F24Stereo = 0x16000000,
    /// AAC 48000 Hz 24-bit float stereo.
    Aac48000F24Stereo = 0x17000000,
    /// AAC 48000 Hz 24-bit float 5.1 surround.
    Aac48000F24Surround51 = 0x27000000,
    /// AAC 48000 Hz 24-bit float 7.1 surround.
    Aac48000F24Surround71 = 0x28000000,
}

impl AudioSsrc {
    /// Parse an SSRC value into a known audio format.
    pub(crate) fn from_u32(v: u32) -> Self {
        match v {
            0x0000FACE => Self::Alac44100S16Stereo,
            0x15000000 => Self::Alac48000S24Stereo,
            0x16000000 => Self::Aac44100F24Stereo,
            0x17000000 => Self::Aac48000F24Stereo,
            0x27000000 => Self::Aac48000F24Surround51,
            0x28000000 => Self::Aac48000F24Surround71,
            _ => Self::None,
        }
    }

    /// Whether this format uses AAC encoding.
    // Part of the AudioSsrc accessor set, exercised by the unit tests; the
    // production AP2 path only calls `from_u32`/`sample_rate`/`channels`.
    #[allow(dead_code)]
    pub(crate) fn is_aac(self) -> bool {
        matches!(
            self,
            Self::Aac44100F24Stereo
                | Self::Aac48000F24Stereo
                | Self::Aac48000F24Surround51
                | Self::Aac48000F24Surround71
        )
    }

    /// Whether this format uses ALAC encoding.
    #[allow(dead_code)]
    pub(crate) fn is_alac(self) -> bool {
        matches!(self, Self::Alac44100S16Stereo | Self::Alac48000S24Stereo)
    }

    /// Source sample rate for this format.
    pub(crate) fn sample_rate(self) -> Option<u32> {
        match self {
            Self::None => None,
            Self::Alac44100S16Stereo | Self::Aac44100F24Stereo => Some(44_100),
            _ => Some(48_000),
        }
    }

    /// Number of audio channels for this format.
    pub(crate) fn channels(self) -> Option<u8> {
        match self {
            Self::None => None,
            Self::Aac48000F24Surround51 => Some(6),
            Self::Aac48000F24Surround71 => Some(8),
            _ => Some(2),
        }
    }

    /// Source bit depth for ALAC formats.
    #[allow(dead_code)]
    pub(crate) fn bit_depth(self) -> Option<u8> {
        match self {
            Self::Alac44100S16Stereo => Some(16),
            Self::Alac48000S24Stereo => Some(24),
            _ => None,
        }
    }

    /// ADTS channel configuration index for this format.
    #[allow(dead_code)]
    pub(crate) fn adts_channel_config(self) -> Option<u8> {
        match self {
            Self::None => None,
            Self::Aac48000F24Surround51 => Some(6),
            Self::Aac48000F24Surround71 => Some(7),
            _ => Some(2),
        }
    }
}

/// Construct a 7-byte ADTS header for a raw AAC packet.
///
/// `packet_len` is the total length including the 7-byte header itself.
/// `rate` is the AAC sample rate.
/// `channels` is the ADTS channel configuration index (not raw channel count).
#[allow(dead_code)]
pub(crate) fn adts_header(packet_len: usize, rate: u32, channels: u8) -> Result<[u8; 7], String> {
    if packet_len < 7 {
        return Err("ADTS frame length must include 7-byte header".to_string());
    }
    if packet_len > 0x1FFF {
        return Err(format!(
            "ADTS frame length exceeds 13-bit limit: {} > 8191",
            packet_len
        ));
    }
    if !(1..=7).contains(&channels) {
        return Err(format!(
            "ADTS channel configuration out of range: {}",
            channels
        ));
    }

    let profile = 2u8; // AAC-LC
    let freq_idx: u8 = match rate {
        96000 => 0,
        88200 => 1,
        64000 => 2,
        48000 => 3,
        44100 => 4,
        32000 => 5,
        24000 => 6,
        22050 => 7,
        16000 => 8,
        12000 => 9,
        11025 => 10,
        8000 => 11,
        7350 => 12,
        _ => return Err(format!("Unsupported ADTS sample rate: {} Hz", rate)),
    };
    let chan_cfg = channels;

    let len = packet_len as u16;
    Ok([
        0xFF,
        0xF9,
        ((profile - 1) << 6) | (freq_idx << 2) | (chan_cfg >> 2),
        ((chan_cfg & 3) << 6) | ((len >> 11) as u8),
        ((len & 0x7FF) >> 3) as u8,
        (((len & 7) as u8) << 5) | 0x1F,
        0xFC,
    ])
}

/// Wrap a raw AAC frame with an ADTS header.
#[allow(dead_code)]
pub(crate) fn wrap_adts(raw_aac: &[u8], rate: u32, channels: u8) -> Result<Vec<u8>, String> {
    let total_len = raw_aac.len() + 7;
    let header = adts_header(total_len, rate, channels)?;
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&header);
    out.extend_from_slice(raw_aac);
    Ok(out)
}

/// Persistent AAC decoder using symphonia. Decodes raw AAC by first ADTS-framing it.
pub(crate) struct AacDecoder {
    decoder: Box<dyn symphonia::core::codecs::audio::AudioDecoder>,
    sample_rate: u32,
    adts_channel_config: u8,
}

impl AacDecoder {
    /// Create a new decoder for the given format.
    pub(crate) fn new(sample_rate: u32, channels: u8) -> Result<Self, String> {
        use symphonia::core::audio::{Channels, Position};
        use symphonia::core::codecs::audio::{
            AudioCodecParameters, AudioDecoderOptions, well_known::CODEC_ID_AAC,
        };

        let (ch, adts_channel_config) = match channels {
            1 => (Channels::Positioned(Position::FRONT_CENTER), 1),
            2 => (
                Channels::Positioned(Position::FRONT_LEFT | Position::FRONT_RIGHT),
                2,
            ),
            6 => (
                Channels::Positioned(
                    Position::FRONT_LEFT
                        | Position::FRONT_RIGHT
                        | Position::FRONT_CENTER
                        | Position::REAR_LEFT
                        | Position::REAR_RIGHT
                        | Position::LFE1,
                ),
                6,
            ),
            8 => (
                Channels::Positioned(
                    Position::FRONT_LEFT
                        | Position::FRONT_RIGHT
                        | Position::FRONT_CENTER
                        | Position::SIDE_LEFT
                        | Position::SIDE_RIGHT
                        | Position::REAR_LEFT
                        | Position::REAR_RIGHT
                        | Position::LFE1,
                ),
                7, // ADTS channel config 7 corresponds to 7.1.
            ),
            _ => {
                return Err(format!(
                    "Unsupported AAC channel count for ADTS framing: {}",
                    channels
                ));
            }
        };

        let mut params = AudioCodecParameters::new();
        params.for_codec(CODEC_ID_AAC).with_sample_rate(sample_rate);
        params.with_channels(ch);

        let decoder = symphonia::default::get_codecs()
            .make_audio_decoder(&params, &AudioDecoderOptions::default())
            .map_err(|e| format!("AAC decoder init failed: {e}"))?;

        Ok(Self {
            decoder,
            sample_rate,
            adts_channel_config,
        })
    }

    /// Decode a raw AAC frame (without ADTS header) to interleaved F32 PCM.
    pub(crate) fn decode(&mut self, raw_aac: &[u8]) -> Result<Vec<f32>, String> {
        use symphonia::core::packet::PacketRef;
        use symphonia::core::units::{Duration, Timestamp};

        let framed = wrap_adts(raw_aac, self.sample_rate, self.adts_channel_config)?;
        let packet = PacketRef::new(0, Timestamp::new(0), Duration::new(1024), &framed);
        let decoded = self
            .decoder
            .decode_ref(&packet)
            .map_err(|e| format!("AAC decode failed: {e}"))?;

        let mut pcm = Vec::new();
        decoded.copy_to_vec_interleaved::<f32>(&mut pcm);
        Ok(pcm)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_encode(data: &[u8]) -> String {
        data.iter().map(|b| format!("{b:02x}")).collect()
    }

    // C-verified test vectors from addADTStoPacket()

    #[test]
    fn c_vector_adts_44100_stereo_107() {
        let h = adts_header(107, 44100, 2).expect("valid adts header");
        assert_eq!(hex_encode(&h), "fff950800d7ffc");
    }

    #[test]
    fn c_vector_adts_48000_stereo_507() {
        let h = adts_header(507, 48000, 2).expect("valid adts header");
        assert_eq!(hex_encode(&h), "fff94c803f7ffc");
    }

    #[test]
    fn c_vector_adts_44100_stereo_1031() {
        let h = adts_header(1031, 44100, 2).expect("valid adts header");
        assert_eq!(hex_encode(&h), "fff9508080fffc");
    }

    #[test]
    fn wrap_adts_prepends_header() {
        let raw = vec![0xDE, 0xAD];
        let wrapped = wrap_adts(&raw, 44100, 2).expect("valid adts wrap");
        assert_eq!(wrapped.len(), 9); // 7 header + 2 payload
        assert_eq!(&wrapped[0..2], &[0xFF, 0xF9]); // sync word
        assert_eq!(&wrapped[7..], &[0xDE, 0xAD]); // payload preserved
    }

    #[test]
    fn adts_wrap_produces_valid_sync() {
        let raw_aac = vec![0xDE, 0xAD, 0xBE, 0xEF];
        let adts = wrap_adts(&raw_aac, 44100, 2).expect("valid adts wrap");
        assert_eq!(adts[0], 0xFF); // sync byte 1
        assert_eq!(adts[1] & 0xF0, 0xF0); // sync byte 2
        assert_eq!(&adts[7..], &raw_aac[..]); // payload preserved
        assert_eq!(adts.len(), 7 + 4); // header + payload
    }

    #[test]
    fn adts_rejects_invalid_sample_rate() {
        let err = adts_header(100, 12345, 2).expect_err("invalid sample rate should fail");
        assert!(err.contains("Unsupported ADTS sample rate"));
    }

    #[test]
    fn adts_rejects_invalid_channel_config() {
        let err = adts_header(100, 44100, 8).expect_err("invalid channel config should fail");
        assert!(err.contains("channel configuration out of range"));
    }

    #[test]
    fn adts_rejects_zero_channel_config() {
        let err = adts_header(100, 44100, 0).expect_err("zero channel config should fail");
        assert!(err.contains("channel configuration out of range"));
    }

    #[test]
    fn adts_rejects_oversized_frame() {
        let err = adts_header(8192, 44100, 2).expect_err("oversized frame should fail");
        assert!(err.contains("exceeds 13-bit limit"));
    }

    #[test]
    fn adts_rejects_too_small_frame() {
        let err = adts_header(6, 44100, 2).expect_err("frame length must include ADTS header");
        assert!(err.contains("must include 7-byte header"));
    }

    #[test]
    fn adts_accepts_boundary_frame_lengths() {
        let min = adts_header(7, 44100, 2).expect("minimum valid ADTS frame should be accepted");
        assert_eq!(min[3] & 0x03, 0);
        assert_eq!(min[4], 0);
        assert_eq!(min[5] >> 5, 7);

        let max =
            adts_header(8191, 44100, 2).expect("maximum 13-bit ADTS frame should be accepted");
        assert_eq!(max[3] & 0x03, 0b11);
        assert_eq!(max[4], 0xFF);
        assert_eq!(max[5] >> 5, 0b111);
    }

    #[test]
    fn decoder_new_rejects_unsupported_channel_counts() {
        for channels in [0u8, 3, 4, 5, 7, 9] {
            match AacDecoder::new(48_000, channels) {
                Ok(_) => panic!("unsupported channel count {channels} unexpectedly succeeded"),
                Err(err) => assert!(
                    err.contains("Unsupported AAC channel count"),
                    "unexpected error for channels={channels}: {err}"
                ),
            }
        }
    }

    #[test]
    fn decoder_new_accepts_71_channel_layout_as_supported_input() {
        match AacDecoder::new(48_000, 8) {
            Ok(decoder) => {
                assert_eq!(decoder.adts_channel_config, 7);
                assert_eq!(decoder.sample_rate, 48_000);
            }
            Err(err) => assert!(
                !err.contains("Unsupported AAC channel count"),
                "7.1 channels should pass channel validation: {err}"
            ),
        }
    }
}

// --- AudioSsrc mapping tests ---

#[cfg(test)]
mod ssrc_tests {
    use super::AudioSsrc;

    #[test]
    fn all_ssrc_values_map_correctly() {
        let cases = vec![
            (0x0000FACE, 44100, 2, false),
            (0x15000000, 48000, 2, false),
            (0x16000000, 44100, 2, true),
            (0x17000000, 48000, 2, true),
            (0x27000000, 48000, 6, true),
            (0x28000000, 48000, 8, true),
        ];
        for (val, sr, ch, is_aac) in cases {
            let ssrc = AudioSsrc::from_u32(val);
            assert_ne!(
                ssrc,
                AudioSsrc::None,
                "SSRC 0x{val:08X} should be recognized"
            );
            assert_eq!(ssrc.sample_rate(), Some(sr), "SSRC 0x{val:08X} sample rate");
            assert_eq!(ssrc.channels(), Some(ch), "SSRC 0x{val:08X} channels");
            assert_eq!(ssrc.is_aac(), is_aac, "SSRC 0x{val:08X} is_aac");
        }
    }

    #[test]
    fn alac_ssrc_values_report_bit_depth() {
        assert!(AudioSsrc::Alac44100S16Stereo.is_alac());
        assert_eq!(AudioSsrc::Alac44100S16Stereo.bit_depth(), Some(16));
        assert!(AudioSsrc::Alac48000S24Stereo.is_alac());
        assert_eq!(AudioSsrc::Alac48000S24Stereo.bit_depth(), Some(24));
        assert!(!AudioSsrc::Aac44100F24Stereo.is_alac());
        assert_eq!(AudioSsrc::Aac44100F24Stereo.bit_depth(), None);
    }

    #[test]
    fn alac_audio_format_values_parse_separately_from_ssrc() {
        use super::super::alac::AlacFormat;

        assert_eq!(
            AlacFormat::from_audio_format(0x0004_0000),
            Some(AlacFormat {
                sample_rate: 44_100,
                bit_depth: 16,
                channels: 2,
            })
        );
        assert_eq!(
            AlacFormat::from_audio_format(0x0020_0000),
            Some(AlacFormat {
                sample_rate: 48_000,
                bit_depth: 24,
                channels: 2,
            })
        );
        assert_eq!(AudioSsrc::from_u32(0x0004_0000), AudioSsrc::None);
    }

    #[test]
    fn unknown_ssrc_returns_none() {
        assert_eq!(AudioSsrc::from_u32(0x12345678), AudioSsrc::None);
        assert_eq!(AudioSsrc::from_u32(0), AudioSsrc::None);
    }

    #[test]
    fn unknown_ssrc_has_no_derived_format() {
        let unknown = AudioSsrc::None;
        assert_eq!(unknown.sample_rate(), None);
        assert_eq!(unknown.channels(), None);
        assert_eq!(unknown.adts_channel_config(), None);
    }

    #[test]
    fn adts_channel_config() {
        assert_eq!(AudioSsrc::Aac44100F24Stereo.adts_channel_config(), Some(2));
        assert_eq!(
            AudioSsrc::Aac48000F24Surround51.adts_channel_config(),
            Some(6)
        );
        assert_eq!(
            AudioSsrc::Aac48000F24Surround71.adts_channel_config(),
            Some(7)
        );
    }
}

// --- ADTS header for all channel/rate configs ---

#[cfg(test)]
mod adts_multi_tests {
    use super::adts_header;

    #[test]
    fn adts_44100_stereo() {
        let h = adts_header(100, 44100, 2).expect("valid adts header");
        assert_eq!(h[0], 0xFF);
        assert_eq!((h[2] >> 2) & 0x0F, 4); // freq_idx=4 (44100)
    }

    #[test]
    fn adts_48000_stereo() {
        let h = adts_header(100, 48000, 2).expect("valid adts header");
        assert_eq!((h[2] >> 2) & 0x0F, 3); // freq_idx=3 (48000)
    }

    #[test]
    fn adts_48000_surround51() {
        let h = adts_header(200, 48000, 6).expect("valid adts header");
        let chan = ((h[2] & 1) << 2) | ((h[3] >> 6) & 3);
        assert_eq!(chan, 6);
    }

    #[test]
    fn adts_48000_surround71() {
        let h = adts_header(200, 48000, 7).expect("valid adts header"); // 7 = ADTS config for 7.1
        let chan = ((h[2] & 1) << 2) | ((h[3] >> 6) & 3);
        assert_eq!(chan, 7);
    }
}
