//! Authenticated encryption primitives.
//!
//! AEAD ciphers only — ChaCha20-Poly1305 and AES-256-GCM. Keys are
//! derived from passphrases with PBKDF2-HMAC-SHA256. Every ciphertext
//! is `nonce || tag || ciphertext`-layout produced by the AEAD crate
//! (nonce prepended, tag appended) so it is self-describing.

use aes_gcm::aead::generic_array::GenericArray;
use aes_gcm::Aes256Gcm;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key as ChaChaKey, Nonce as ChaChaNonce};
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;

use crate::sigmaencryptionmanager::CipherAlgorithm;
use crate::ComponentError;

/// PBKDF2 iteration count for passphrase KDF.
pub const KDF_ITERATIONS: u32 = 100_000;
/// Salt length in bytes.
pub const SALT_LEN: usize = 16;

/// Errors from the crypto layer.
#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    /// Cipher has no AEAD implementation in this component.
    #[error("unsupported cipher for AEAD: {0:?}")]
    UnsupportedCipher(CipherAlgorithm),
    /// Authentication tag or key mismatch — data rejected.
    #[error("decryption failed (bad key or corrupted data)")]
    DecryptFailed,
    /// Key material must be exactly 32 bytes.
    #[error("key must be 32 bytes, got {0}")]
    BadKeyLen(usize),
    /// Underlying AEAD primitive error.
    #[error("cipher error: {0}")]
    Cipher(String),
}

/// Derive a 32-byte key from a passphrase and salt via PBKDF2-HMAC-SHA256.
pub fn derive_key(passphrase: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(passphrase, salt, KDF_ITERATIONS, &mut key);
    key
}

/// Generate a random salt.
pub fn random_salt() -> [u8; SALT_LEN] {
    let mut s = [0u8; SALT_LEN];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut s);
    s
}

/// Encrypt `plaintext` (with optional `aad`) under `key` (32 bytes).
///
/// Returns `nonce || ciphertext||tag`.
pub fn encrypt(
    cipher: CipherAlgorithm,
    key: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut nonce_bytes = [0u8; 12];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut nonce_bytes);

    let ct = match cipher {
        CipherAlgorithm::ChaCha20 => {
            let c = ChaCha20Poly1305::new(ChaChaKey::from_slice(key));
            c.encrypt(
                ChaChaNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|e| CryptoError::Cipher(e.to_string()))?
        }
        CipherAlgorithm::Aes256 => {
            let c =
                Aes256Gcm::new_from_slice(key).map_err(|e| CryptoError::Cipher(e.to_string()))?;
            c.encrypt(
                GenericArray::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|e| CryptoError::Cipher(e.to_string()))?
        }
        other => return Err(CryptoError::UnsupportedCipher(other)),
    };

    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt a blob produced by [`encrypt`].
pub fn decrypt(
    cipher: CipherAlgorithm,
    key: &[u8; 32],
    aad: &[u8],
    blob: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if blob.len() < 12 {
        return Err(CryptoError::DecryptFailed);
    }
    let (nonce_bytes, ct) = blob.split_at(12);
    match cipher {
        CipherAlgorithm::ChaCha20 => {
            let c = ChaCha20Poly1305::new(ChaChaKey::from_slice(key));
            c.decrypt(
                ChaChaNonce::from_slice(nonce_bytes),
                Payload { msg: ct, aad },
            )
            .map_err(|_| CryptoError::DecryptFailed)
        }
        CipherAlgorithm::Aes256 => {
            let c =
                Aes256Gcm::new_from_slice(key).map_err(|e| CryptoError::Cipher(e.to_string()))?;
            c.decrypt(
                GenericArray::from_slice(nonce_bytes),
                Payload { msg: ct, aad },
            )
            .map_err(|_| CryptoError::DecryptFailed)
        }
        other => Err(CryptoError::UnsupportedCipher(other)),
    }
}

impl From<CryptoError> for ComponentError {
    fn from(e: CryptoError) -> Self {
        ComponentError::Unsupported(match e {
            CryptoError::UnsupportedCipher(_) => "unsupported cipher",
            CryptoError::DecryptFailed => "decryption failed",
            CryptoError::BadKeyLen(_) => "bad key length",
            CryptoError::Cipher(_) => "cipher error",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chacha_roundtrip_aaa() {
        // Arrange
        let key = [7u8; 32];
        let pt = b"top secret payload";
        // Act
        let blob = encrypt(CipherAlgorithm::ChaCha20, &key, b"aad", pt).unwrap();
        // Assert
        assert_ne!(&blob[12..], pt);
        assert_eq!(
            decrypt(CipherAlgorithm::ChaCha20, &key, b"aad", &blob).unwrap(),
            pt
        );
    }

    #[test]
    fn test_aes256_roundtrip_aaa() {
        // Arrange
        let key = [9u8; 32];
        let pt = b"aes payload";
        // Act
        let blob = encrypt(CipherAlgorithm::Aes256, &key, b"", pt).unwrap();
        // Assert
        assert_eq!(
            decrypt(CipherAlgorithm::Aes256, &key, b"", &blob).unwrap(),
            pt
        );
    }

    #[test]
    fn test_wrong_key_and_aad_fail_aaa() {
        // Arrange
        let key = [1u8; 32];
        let blob = encrypt(CipherAlgorithm::ChaCha20, &key, b"aad", b"data").unwrap();
        // Act & Assert
        assert!(decrypt(CipherAlgorithm::ChaCha20, &[2u8; 32], b"aad", &blob).is_err());
        assert!(decrypt(CipherAlgorithm::ChaCha20, &key, b"other", &blob).is_err());
        assert!(decrypt(CipherAlgorithm::ChaCha20, &key, b"aad", &blob[..5]).is_err());
    }

    #[test]
    fn test_unsupported_cipher_rejected_aaa() {
        // Arrange
        let key = [0u8; 32];
        // Act & Assert
        assert!(matches!(
            encrypt(CipherAlgorithm::Twofish, &key, b"", b"x"),
            Err(CryptoError::UnsupportedCipher(CipherAlgorithm::Twofish))
        ));
    }

    #[test]
    fn test_kdf_deterministic_and_distinct_aaa() {
        // Arrange
        let salt = random_salt();
        // Act
        let k1 = derive_key(b"pass", &salt);
        let k2 = derive_key(b"pass", &salt);
        let k3 = derive_key(b"other", &salt);
        // Assert
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
        assert_ne!(salt, [0u8; SALT_LEN]);
    }
}
