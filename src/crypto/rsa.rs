//! RSA key handling for the well-known AirPort Express private key.

use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::pkcs1v15::SigningKey;
use rsa::signature::SignatureEncoding;
use rsa::signature::hazmat::PrehashSigner;
use rsa::traits::PublicKeyParts;
use rsa::{Oaep, PrivateKey};
use std::path::Path;

use base64::Engine as _;

use crate::error::CryptoError;

/// Standard-alphabet base64 used by RAOP: unpadded on encode, and padding-indifferent
/// plus trailing-bit-lenient on decode — matching the original RTSP base64 behaviour
/// (accepts both padded and unpadded peer input).
const B64: base64::engine::GeneralPurpose = base64::engine::GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    base64::engine::GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true),
);

pub(crate) const RSA_KEY_PEM_ENV: &str = "SHAIRPLAY_RSA_KEY_PEM";
pub(crate) const RSA_KEY_PATH_ENV: &str = "SHAIRPLAY_RSA_KEY_PATH";

/// RSA key for RAOP authentication. Equivalent to rsakey_t.
pub(crate) struct RsaKey {
    key: PrivateKey,
}

impl RsaKey {
    /// Load an RSA private key from a PEM string. Equivalent to rsakey_init_pem.
    pub(crate) fn from_pem(pem: &str) -> Result<Self, CryptoError> {
        let key = PrivateKey::from_pkcs1_pem(pem)
            .or_else(|_| PrivateKey::from_pkcs8_pem(pem))
            .map_err(|e| CryptoError::RsaKey(e.to_string()))?;
        Ok(Self { key })
    }

    /// Load the RSA key from a PEM string env var or PEM file path.
    ///
    /// Resolution order:
    /// 1) `path_override` argument (if provided)
    /// 2) `SHAIRPLAY_RSA_KEY_PEM` (supports `\\n` escaped newlines)
    /// 3) `SHAIRPLAY_RSA_KEY_PATH`
    pub(crate) fn from_env(path_override: Option<&Path>) -> Result<Self, CryptoError> {
        if let Some(path) = path_override {
            let pem = std::fs::read_to_string(path)
                .map_err(|_| CryptoError::RsaKey("failed to read RSA key file".into()))?;
            return Self::from_pem(&pem);
        }

        if let Ok(pem_raw) = std::env::var(RSA_KEY_PEM_ENV) {
            let pem = pem_raw.replace("\\n", "\n");
            return Self::from_pem(&pem);
        }

        if let Ok(path) = std::env::var(RSA_KEY_PATH_ENV) {
            let pem = std::fs::read_to_string(path)
                .map_err(|_| CryptoError::RsaKey("failed to read RSA key file".into()))?;
            return Self::from_pem(&pem);
        }

        Err(CryptoError::RsaKey(
            "missing RSA key: set SHAIRPLAY_RSA_KEY_PEM or SHAIRPLAY_RSA_KEY_PATH".into(),
        ))
    }

    /// Sign an Apple-Challenge for the `Apple-Response` RAOP auth header.
    /// Equivalent to rsakey_sign.
    ///
    /// The signed payload is `challenge ‖ ip_addr ‖ hw_addr` — the base64-decoded
    /// challenge, then the receiver's IP address, then its hardware (MAC) address,
    /// concatenated in exactly that order and zero-padded to a minimum of 32 bytes.
    /// The client reconstructs the same byte layout to validate the response, so the
    /// field order and padding must match the AirPort/shairport reference exactly.
    /// Signed with PKCS#1 v1.5 (type 1 padding, no hash-OID prefix); returns the
    /// base64-encoded signature.
    pub(crate) fn sign_challenge(
        &self,
        b64_challenge: &str,
        ip_addr: &[u8],
        hw_addr: &[u8],
    ) -> Result<String, CryptoError> {
        if hw_addr.len() != 6 {
            return Err(CryptoError::RsaKey("invalid hw_addr length".into()));
        }
        if ip_addr.len() != 4 && ip_addr.len() != 16 {
            return Err(CryptoError::RsaKey("invalid ip_addr length".into()));
        }

        let challenge = B64
            .decode(b64_challenge)
            .map_err(|_| CryptoError::RsaKey("invalid base64 challenge".into()))?;

        // Build the data to sign: challenge + ip + hwaddr, min 32 bytes
        let mut data = Vec::with_capacity(32);
        data.extend_from_slice(&challenge);
        data.extend_from_slice(ip_addr);
        data.extend_from_slice(hw_addr);
        // Pad with zeros to minimum 32 bytes (matching C behavior)
        if data.len() < 32 {
            data.resize(32, 0);
        }

        // PKCS#1 v1.5 sign without hash OID prefix (matching C's manual padding)
        let signing_key: SigningKey<sha1::Sha1> = SigningKey::new_unprefixed(self.key.clone());
        let signature = signing_key
            .sign_prehash(&data)
            .map_err(|e| CryptoError::RsaKey(e.to_string()))?;

        Ok(B64.encode(signature.to_vec()))
    }

    /// Base64-decode and RSA-OAEP-decrypt (SHA-1) to extract an AES key.
    /// Equivalent to rsakey_decrypt.
    pub(crate) fn decrypt(&self, b64_input: &str) -> Result<Vec<u8>, CryptoError> {
        let ciphertext = B64.decode(b64_input).map_err(|_| CryptoError::RsaDecrypt)?;

        let key_len = self.key.size();
        // Reject ciphertext larger than the modulus: it cannot be a valid RSA
        // block, and copying it into the modulus-sized buffer below would panic.
        if ciphertext.len() > key_len {
            return Err(CryptoError::RsaDecrypt);
        }
        // Pad ciphertext to key length (matching C: memcpy to end of buffer)
        let mut padded = vec![0u8; key_len];
        let offset = key_len.saturating_sub(ciphertext.len());
        padded[offset..offset + ciphertext.len()].copy_from_slice(&ciphertext);

        let padding = Oaep::<sha1::Sha1>::new();
        self.key
            .decrypt(padding, &padded)
            .map_err(|_| CryptoError::RsaDecrypt)
    }

    /// Base64-decode only (no decryption). Equivalent to rsakey_decode.
    pub(crate) fn decode(&self, b64_input: &str) -> Result<Vec<u8>, CryptoError> {
        B64.decode(b64_input)
            .map_err(|_| CryptoError::RsaKey("invalid base64 input".into()))
    }
}

#[cfg(test)]
pub(crate) fn test_rsa_key_arc() -> std::sync::Arc<RsaKey> {
    use std::sync::{Arc, OnceLock};

    static TEST_KEY: OnceLock<Arc<RsaKey>> = OnceLock::new();
    TEST_KEY
        .get_or_init(|| {
            let mut rng = rand::rng();
            let key = PrivateKey::new(&mut rng, 2048).expect("test RSA key generation");
            Arc::new(RsaKey { key })
        })
        .clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::pkcs1::{EncodeRsaPrivateKey, LineEnding};
    use rsa::PublicKey;
    use std::fs;
    use std::path::PathBuf;
    use std::process::Command;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_test_path(prefix: &str, suffix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time before unix epoch")
            .as_nanos();
        std::env::temp_dir().join(format!("{prefix}-{}-{nanos}{suffix}", std::process::id()))
    }

    fn generate_test_pem() -> String {
        let mut rng = rand::rng();
        let key = PrivateKey::new(&mut rng, 2048).expect("test RSA key generation");
        key.to_pkcs1_pem(LineEnding::LF)
            .expect("encode test key to pkcs1 pem")
            .to_string()
    }

    const TEST_DOTENV_PATH_ENV: &str = "SHAIRPLAY_TEST_DOTENV_PATH";

    #[test]
    fn from_env_loads_key_from_path_override() {
        let pem = generate_test_pem();
        let key_path = unique_test_path("shairplay-rsa", ".pem");
        fs::write(&key_path, pem).expect("write key file");

        let loaded = RsaKey::from_env(Some(&key_path));

        let _ = fs::remove_file(&key_path);
        assert!(loaded.is_ok(), "from_env should load key from explicit path");
    }

    #[test]
    fn from_env_loads_key_after_dotenv_file_is_loaded() {
        let pem = generate_test_pem();
        let escaped_pem = pem.replace('\n', "\\n");
        let dotenv_path = unique_test_path("shairplay-rsa", ".env");
        fs::write(
            &dotenv_path,
            format!("{}=\"{}\"\n", RSA_KEY_PEM_ENV, escaped_pem),
        )
        .expect("write dotenv file");

        let current_exe = std::env::current_exe().expect("resolve test binary path");
        let output = Command::new(current_exe)
            .arg("--exact")
            .arg("from_env_loads_key_after_dotenv_file_is_loaded_helper")
            .arg("--ignored")
            .env_remove(RSA_KEY_PEM_ENV)
            .env_remove(RSA_KEY_PATH_ENV)
            .env(TEST_DOTENV_PATH_ENV, &dotenv_path)
            .output()
            .expect("spawn isolated test process");

        let _ = fs::remove_file(&dotenv_path);
        assert!(
            output.status.success(),
            "isolated helper test failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    #[ignore = "helper for isolated dotenv loading check"]
    fn from_env_loads_key_after_dotenv_file_is_loaded_helper() {
        let dotenv_path = std::env::var(TEST_DOTENV_PATH_ENV).expect("dotenv path env var");
        dotenvy::from_filename_override(dotenv_path).expect("load dotenv file");

        let loaded = RsaKey::from_env(None);
        assert!(loaded.is_ok(), "from_env should load key from dotenv env var");
    }

    #[test]
    fn from_env_none_returns_missing_key_error_when_vars_unset() {
        let current_exe = std::env::current_exe().expect("resolve test binary path");
        let output = Command::new(current_exe)
            .arg("--exact")
            .arg("from_env_none_returns_missing_key_error_when_vars_unset_helper")
            .arg("--ignored")
            .env_remove(RSA_KEY_PEM_ENV)
            .env_remove(RSA_KEY_PATH_ENV)
            .output()
            .expect("spawn isolated test process");

        assert!(
            output.status.success(),
            "isolated helper test failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    #[ignore = "helper for isolated env-missing check"]
    fn from_env_none_returns_missing_key_error_when_vars_unset_helper() {
        let result = RsaKey::from_env(None);
        match result {
            Err(CryptoError::RsaKey(message)) => {
                assert!(
                    message.contains("missing RSA key"),
                    "unexpected error message: {message}"
                );
            }
            Ok(_) => panic!("expected missing-key error, got successful key load"),
            Err(other) => panic!("expected CryptoError::RsaKey, got: {other}"),
        }
    }

    #[test]
    fn sign_challenge_rejects_invalid_lengths() {
        let key = test_rsa_key_arc();
        let challenge = B64.encode(b"abc");

        assert!(
            key.sign_challenge(&challenge, &[127, 0, 0], &[0, 1, 2, 3, 4, 5])
                .is_err()
        );
        assert!(
            key.sign_challenge(&challenge, &[127, 0, 0, 1], &[0, 1, 2, 3, 4])
                .is_err()
        );
    }

    #[test]
    fn sign_challenge_accepts_ipv4_and_ipv6_lengths() {
        let key = test_rsa_key_arc();
        let challenge = B64.encode(b"abcd");
        let mac = [0, 1, 2, 3, 4, 5];

        let sig4 = key
            .sign_challenge(&challenge, &[127, 0, 0, 1], &mac)
            .expect("valid IPv4 signing");
        let sig6 = key
            .sign_challenge(&challenge, &[0u8; 16], &mac)
            .expect("valid IPv6 signing");

        assert_eq!(B64.decode(sig4).expect("valid base64").len(), 256);
        assert_eq!(B64.decode(sig6).expect("valid base64").len(), 256);
    }

    #[test]
    fn decrypt_rejects_oversized_ciphertext() {
        let key = test_rsa_key_arc();
        // 1024 base64 chars decode to 768 bytes, far larger than the 256-byte
        // RSA-2048 modulus. Must return Err rather than panic copying into the
        // modulus-sized buffer.
        let oversized = "A".repeat(1024);
        assert!(key.decrypt(&oversized).is_err());
    }

    #[test]
    fn decrypt_roundtrip_oaep_sha1() {
        let key = test_rsa_key_arc();
        let public = PublicKey::from(&key.key);
        let plaintext = b"0123456789abcdef";
        let mut rng = rand::rng();
        let ciphertext = public
            .encrypt(
                &mut rng,
                Oaep::<sha1::Sha1>::new(),
                plaintext,
            )
            .expect("encrypt with airport public key");
        let b64 = B64.encode(ciphertext);

        let decrypted = key.decrypt(&b64).expect("decrypt should succeed");
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn decrypt_rejects_invalid_base64() {
        let key = test_rsa_key_arc();
        assert!(key.decrypt("!!!").is_err());
    }

    #[test]
    fn decrypt_rejects_valid_b64_invalid_ciphertext() {
        let key = test_rsa_key_arc();
        // 16 zero bytes are valid base64-decoded data but not a valid OAEP block.
        let invalid = B64.encode([0u8; 16]);
        assert!(key.decrypt(&invalid).is_err());
    }

    // --- base64 engine parity (was src/util/base64.rs, C base64_encode/decode vectors) ---

    #[test]
    fn b64_encode_is_unpadded_standard() {
        assert_eq!(B64.encode(b"Hello, AirPlay!"), "SGVsbG8sIEFpclBsYXkh");
        assert_eq!(B64.encode(b"AB"), "QUI"); // unpadded (C: use_padding = false)
        assert_eq!(B64.encode(b"ABC"), "QUJD");
        assert_eq!(B64.encode([0xff]), "/w");
        assert_eq!(B64.encode(b""), "");
    }

    #[test]
    fn b64_decode_is_padding_indifferent() {
        assert_eq!(
            B64.decode("SGVsbG8sIEFpclBsYXkh").unwrap(),
            b"Hello, AirPlay!"
        );
        // Accepts both unpadded and padded forms of the same input.
        assert_eq!(B64.decode("QUI").unwrap(), b"AB");
        assert_eq!(B64.decode("QUI=").unwrap(), b"AB");
    }

    #[test]
    fn b64_decode_rejects_invalid() {
        assert!(B64.decode("!!!").is_err());
    }

    /// SHA-1 (FIPS 180-4 "abc") as used for the OAEP label hash and MGF1.
    #[test]
    fn sha1_fips_abc() {
        use sha1::Digest as _;
        let digest = sha1::Sha1::digest(b"abc");
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "a9993e364706816aba3e25717850c26c9cd0d89d");
    }

    // --- RSA known-answer tests (OpenSSL-generated with the same airport.key) ---

    const KAT_CHALLENGE_B64: &str = "AAECAwQFBgcICQoLDA0ODw";
    const KAT_SIGNATURE_B64: &str = "OXD+/WO+hbuelKU8d2/wqWVaNgfYM3sAH7EsteIB0e1A+HYj0NxdjGwVCqD8v4ujCQIGK5MlRQR99dNKbwgCEJYSoCv+MdiSX2xa8QDrSsLzq5fyBcdSH75RcPuMnqW3e9mtuNkR9S0KImOnNitDO7yNVkSnC5Q7RQnC9/mhjKfqKYh+Dw1iwpep1sIyQfGdS419Z5rKkv1+RrVz+LjqhQXv5PdUDgttVZrtvpHIPtxNxZUQx620dWh95Kw71xyJ4m+0TCHthwsPheWc++KJ8Hprx51PUlYhxaqET4c9dajtrauqgt7C/JqcqhpE2ytPcUWEJBBWqP/VNI6feu7utQ";
    /// OAEP(SHA-1, MGF1-SHA-1) ciphertext of bytes 0x10..0x20 (padded Base64).
    const KAT_OAEP_B64: &str = "K+UepOxpNCNNolPusSm7jqDnURX28G//G4Z6mpg+OnLtLXk0ASdcqgaElkxkZR5io6CI90bDqAukzcxJ4UMKbyuz+ht6uQZO5g4qUpkkgwHLzgctRhg/Fz6fbFRzNnYjweA9MNEZ7KK16Ew0/pxKrVjAiWxnol0DD480zyCpvir+ptlPVR8FdKxcXIe1fi9pfap1T+rdUgD42IB5zlcBUFWM+wjRTqkVLiVWeb1JCoEUsk4BZE1eRDQn2MB/5ok+/yid5wyXDMaChq0hJABJg51D7tIbaZeLE8QRBQFh5HinPK8pXxSs+T/PoQtvvyVOVc4Z9EMCB2cdF7yTZ8+32w==";

    /// PKCS#1 v1.5 (type 1, no DigestInfo) signing is deterministic, so the
    /// whole `Apple-Response` must match OpenSSL byte for byte.
    #[test]
    fn sign_challenge_known_answer() {
        let key = RsaKey::from_pem(AIRPORT_KEY).unwrap();
        let sig = key
            .sign_challenge(
                KAT_CHALLENGE_B64,
                &[192, 168, 1, 50],
                &[0x48, 0x5d, 0x60, 0x7c, 0xee, 0x22],
            )
            .unwrap();
        assert_eq!(sig, KAT_SIGNATURE_B64);
        // The padded Base64 form of the challenge is accepted as well.
        let sig2 = key
            .sign_challenge(
                "AAECAwQFBgcICQoLDA0ODw==",
                &[192, 168, 1, 50],
                &[0x48, 0x5d, 0x60, 0x7c, 0xee, 0x22],
            )
            .unwrap();
        assert_eq!(sig2, sig);
        // Payloads under 32 bytes are zero-padded: 00 01 02 + 29 zero bytes signs identically.
        let short = key.sign_challenge("AAEC", &[], &[]).unwrap();
        let explicit = key
            .sign_challenge("AAECAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", &[], &[])
            .unwrap();
        assert_eq!(short, explicit);
        assert_eq!(short.len(), 342); // 256-byte signature, unpadded Base64
        assert!(key.sign_challenge("!!!", &[], &[]).is_err());
    }

    /// RSA-OAEP with SHA-1 (label hash and MGF1) must open an OpenSSL ciphertext,
    /// with padded or unpadded Base64.
    #[test]
    fn decrypt_oaep_sha1_known_answer() {
        let key = RsaKey::from_pem(AIRPORT_KEY).unwrap();
        let expected: Vec<u8> = (0x10u8..0x20).collect();
        assert_eq!(key.decrypt(KAT_OAEP_B64).unwrap(), expected);
        assert_eq!(
            key.decrypt(KAT_OAEP_B64.trim_end_matches('=')).unwrap(),
            expected
        );
        // A flipped ciphertext bit must be rejected, not decrypted to garbage.
        let mut raw = key.decode(KAT_OAEP_B64).unwrap();
        raw[100] ^= 0x01;
        assert!(key.decrypt(&B64.encode(raw)).is_err());
    }

    /// Trailing non-zero bits in the last Base64 symbol are tolerated on decode
    /// (peers send such input), while garbage is still rejected. The URL-safe
    /// alphabet is not part of RAOP and stays rejected.
    #[test]
    fn b64_decode_lenient_trailing_bits_but_standard_alphabet_only() {
        assert_eq!(B64.decode("QUJ").unwrap(), b"AB"); // 'J' carries non-zero trailing bits
        assert_eq!(B64.decode("QUJD").unwrap(), b"ABC");
        assert_eq!(B64.decode("/w").unwrap(), [0xff]);
        assert_eq!(B64.decode("/w==").unwrap(), [0xff]);
        assert!(B64.decode("_w").is_err());
        assert!(B64.decode("-w").is_err());
        assert!(B64.decode("QU=I").is_err());
        // Encode is unpadded standard alphabet with '+' and '/'.
        assert_eq!(B64.encode([0xfb, 0xff, 0xbe]), "+/++");
        assert_eq!(B64.encode([0xfb]), "+w");
    }
}
