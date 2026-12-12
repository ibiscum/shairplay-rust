//! Cryptographic primitives for AirPlay authentication and encryption.

pub mod aes;
pub mod constants;
pub mod fairplay;
mod fairplay_garble;
mod fairplay_tables;
pub mod pairing;
pub mod rsa;

#[cfg(feature = "ap2")]
pub mod chacha_transport;
#[cfg(feature = "ap2")]
pub mod pairing_homekit;
#[cfg(feature = "ap2")]
pub mod tlv;
// `video` implies `ap2` in Cargo features; keep both gates here so this
// dependency remains explicit at the module boundary.
#[cfg(all(feature = "ap2", feature = "video"))]
pub mod video_cipher;
#[cfg(all(feature = "ap2", feature = "video"))]
pub mod video_key;

#[cfg(test)]
mod tests {
    #[test]
    fn base_crypto_modules_are_accessible() {
        let aes_key = rand::random::<[u8; 16]>();
        let aes_nonce = rand::random::<[u8; 16]>();
        let mut ctr = super::aes::AesCtr::new(&aes_key, &aes_nonce);
        let mut empty = Vec::new();
        ctr.encrypt(&mut empty);
        assert_eq!(empty.len(), 0);

        assert!(super::pairing::Pairing::generate().is_ok());
        let mut fp = super::fairplay::FairPlay::new();
        let mut req = [0u8; 16];
        req[..4].copy_from_slice(b"FPLY");
        req[4] = 0x03;
        req[14] = 0x00;
        assert!(fp.setup(&req).is_ok());
    }

    #[cfg(feature = "ap2")]
    #[test]
    fn ap2_crypto_modules_are_accessible() {
        let mut tlv = super::tlv::TlvValues::new();
        tlv.add(super::tlv::TlvType::State as u8, &[1]);
        let enc = tlv.encode();
        assert!(super::tlv::TlvValues::decode(&enc).is_ok());

        assert!(super::pairing_homekit::SrpServer::new(None).is_ok());
        assert!(super::chacha_transport::EncryptedChannel::new(
            b"shared-secret",
            "write-salt",
            "write-info",
            "read-salt",
            "read-info"
        )
        .is_ok());
    }

    #[cfg(all(feature = "ap2", feature = "video"))]
    #[test]
    fn video_crypto_modules_are_accessible() {
        let eaes_key = rand::random::<[u8; 16]>();
        let eaes_iv = rand::random::<[u8; 16]>();
        let mut cipher = super::video_cipher::VideoCipher::new(&eaes_key, &eaes_iv);
        let mut payload = [0u8; 7];
        cipher.decrypt(&mut payload);
        assert_eq!(payload.len(), 7);

        let stream_connection_id = rand::random::<[u8; 16]>();
        let stream_shared_secret = rand::random::<[u8; 32]>();
        let key =
            super::video_key::derive_eaes_key(&stream_connection_id, &stream_shared_secret);
        let (stream_key, stream_iv) = super::video_key::derive_stream_key_iv(&key, 7);
        assert_eq!(stream_key.len(), 16);
        assert_eq!(stream_iv.len(), 16);
    }
}
