//! SLH-DSA (FIPS 205) post-quantum digital signature.
//!
//! ```
//! use boring::slhdsa::{Algorithm, SlhDsaPrivateKey};
//!
//! let (public_key, private_key) = SlhDsaPrivateKey::generate(Algorithm::Sha2128s);
//! let message = b"hello post-quantum world";
//! let signature = private_key.sign(message).unwrap();
//! assert!(public_key.verify(message, &signature).is_ok());
//! ```

use std::fmt;

use crate::cvt;
use crate::error::ErrorStack;
use crate::ffi;

/// Supported SLH-DSA variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// SHA2-128s (NIST security level 1, optimized for small signatures).
    Sha2128s,
    /// SHAKE-256f (NIST security level 5, optimized for fast signing).
    Shake256f,
}

impl Algorithm {
    /// Returns the encoded private key size in bytes.
    #[must_use]
    pub const fn private_key_bytes(&self) -> usize {
        match self {
            Self::Sha2128s => ffi::SLHDSA_SHA2_128S_PRIVATE_KEY_BYTES as usize,
            Self::Shake256f => ffi::SLHDSA_SHAKE_256F_PRIVATE_KEY_BYTES as usize,
        }
    }

    /// Returns the encoded public key size in bytes.
    #[must_use]
    pub const fn public_key_bytes(&self) -> usize {
        match self {
            Self::Sha2128s => ffi::SLHDSA_SHA2_128S_PUBLIC_KEY_BYTES as usize,
            Self::Shake256f => ffi::SLHDSA_SHAKE_256F_PUBLIC_KEY_BYTES as usize,
        }
    }

    /// Returns the signature size in bytes.
    #[must_use]
    pub const fn signature_bytes(&self) -> usize {
        match self {
            Self::Sha2128s => ffi::SLHDSA_SHA2_128S_SIGNATURE_BYTES as usize,
            Self::Shake256f => ffi::SLHDSA_SHAKE_256F_SIGNATURE_BYTES as usize,
        }
    }
}

/// Secret seed used to deterministically generate an SLH-DSA key pair.
#[derive(Clone)]
pub enum SlhDsaPrivateKeySeed {
    /// A 48-byte SLH-DSA-SHA2-128s seed.
    Sha2128s([u8; ffi::SLHDSA_SHA2_128S_SEED_BYTES as usize]),
    /// A 96-byte SLH-DSA-SHAKE-256f seed.
    Shake256f([u8; ffi::SLHDSA_SHAKE_256F_SEED_BYTES as usize]),
}

impl SlhDsaPrivateKeySeed {
    /// Returns the algorithm for this seed.
    pub const fn algorithm(&self) -> Algorithm {
        match self {
            Self::Sha2128s(_) => Algorithm::Sha2128s,
            Self::Shake256f(_) => Algorithm::Shake256f,
        }
    }
}

/// A SLH-DSA public key (any supported algorithm).
#[derive(Clone)]
pub struct SlhDsaPublicKey {
    inner: PublicKeyInner,
}

#[derive(Clone)]
enum PublicKeyInner {
    Sha2128s([u8; ffi::SLHDSA_SHA2_128S_PUBLIC_KEY_BYTES as usize]),
    Shake256f([u8; ffi::SLHDSA_SHAKE_256F_PUBLIC_KEY_BYTES as usize]),
}

/// An SLH-DSA private key (any supported algorithm).
#[derive(Clone)]
pub struct SlhDsaPrivateKey {
    inner: PrivateKeyInner,
}

#[derive(Clone)]
enum PrivateKeyInner {
    Sha2128s([u8; ffi::SLHDSA_SHA2_128S_PRIVATE_KEY_BYTES as usize]),
    Shake256f([u8; ffi::SLHDSA_SHAKE_256F_PRIVATE_KEY_BYTES as usize]),
}

impl PublicKeyInner {
    const fn algorithm(&self) -> Algorithm {
        match self {
            Self::Sha2128s(_) => Algorithm::Sha2128s,
            Self::Shake256f(_) => Algorithm::Shake256f,
        }
    }
}

impl PrivateKeyInner {
    const fn algorithm(&self) -> Algorithm {
        match self {
            Self::Sha2128s(_) => Algorithm::Sha2128s,
            Self::Shake256f(_) => Algorithm::Shake256f,
        }
    }
}

impl SlhDsaPrivateKey {
    /// Generates a random SLH-DSA key pair.
    ///
    /// Returns `(public_key, private_key)`.
    pub fn generate(algorithm: Algorithm) -> (SlhDsaPublicKey, SlhDsaPrivateKey) {
        unsafe {
            ffi::init();
            match algorithm {
                Algorithm::Sha2128s => {
                    let mut pub_bytes = [0u8; ffi::SLHDSA_SHA2_128S_PUBLIC_KEY_BYTES as usize];
                    let mut priv_bytes = [0u8; ffi::SLHDSA_SHA2_128S_PRIVATE_KEY_BYTES as usize];
                    ffi::SLHDSA_SHA2_128S_generate_key(
                        pub_bytes.as_mut_ptr(),
                        priv_bytes.as_mut_ptr(),
                    );
                    (
                        SlhDsaPublicKey {
                            inner: PublicKeyInner::Sha2128s(pub_bytes),
                        },
                        SlhDsaPrivateKey {
                            inner: PrivateKeyInner::Sha2128s(priv_bytes),
                        },
                    )
                }
                Algorithm::Shake256f => {
                    let mut pub_bytes = [0u8; ffi::SLHDSA_SHAKE_256F_PUBLIC_KEY_BYTES as usize];
                    let mut priv_bytes = [0u8; ffi::SLHDSA_SHAKE_256F_PRIVATE_KEY_BYTES as usize];
                    ffi::SLHDSA_SHAKE_256F_generate_key(
                        pub_bytes.as_mut_ptr(),
                        priv_bytes.as_mut_ptr(),
                    );
                    (
                        SlhDsaPublicKey {
                            inner: PublicKeyInner::Shake256f(pub_bytes),
                        },
                        SlhDsaPrivateKey {
                            inner: PrivateKeyInner::Shake256f(priv_bytes),
                        },
                    )
                }
            }
        }
    }

    /// Deterministically generates a private key from a seed.
    pub fn from_seed(seed: &SlhDsaPrivateKeySeed) -> Self {
        unsafe {
            ffi::init();
            match seed {
                SlhDsaPrivateKeySeed::Sha2128s(seed) => {
                    let mut ignored_public_key =
                        [0u8; ffi::SLHDSA_SHA2_128S_PUBLIC_KEY_BYTES as usize];
                    let mut private_key = [0u8; ffi::SLHDSA_SHA2_128S_PRIVATE_KEY_BYTES as usize];
                    ffi::SLHDSA_SHA2_128S_generate_key_from_seed(
                        ignored_public_key.as_mut_ptr(),
                        private_key.as_mut_ptr(),
                        seed.as_ptr(),
                    );
                    Self {
                        inner: PrivateKeyInner::Sha2128s(private_key),
                    }
                }
                SlhDsaPrivateKeySeed::Shake256f(seed) => {
                    let mut ignored_public_key =
                        [0u8; ffi::SLHDSA_SHAKE_256F_PUBLIC_KEY_BYTES as usize];
                    let mut private_key = [0u8; ffi::SLHDSA_SHAKE_256F_PRIVATE_KEY_BYTES as usize];
                    ffi::SLHDSA_SHAKE_256F_generate_key_from_seed(
                        ignored_public_key.as_mut_ptr(),
                        private_key.as_mut_ptr(),
                        seed.as_ptr(),
                    );
                    Self {
                        inner: PrivateKeyInner::Shake256f(private_key),
                    }
                }
            }
        }
    }

    /// Import a serialized private key.
    pub fn from_slice(
        algorithm: Algorithm,
        serialized_private_key: &[u8],
    ) -> Result<Self, ErrorStack> {
        match algorithm {
            Algorithm::Sha2128s => {
                Ok(Self {
                    inner: PrivateKeyInner::Sha2128s(serialized_private_key.try_into().map_err(
                        |_| ErrorStack::internal_error_str("invalid private key length"),
                    )?),
                })
            }
            Algorithm::Shake256f => {
                Ok(Self {
                    inner: PrivateKeyInner::Shake256f(serialized_private_key.try_into().map_err(
                        |_| ErrorStack::internal_error_str("invalid private key length"),
                    )?),
                })
            }
        }
    }

    /// Returns the algorithm for this key.
    pub fn algorithm(&self) -> Algorithm {
        self.inner.algorithm()
    }

    /// Returns the serialized private key bytes.
    ///
    /// These bytes contain secret key material and must be handled securely.
    pub fn as_bytes(&self) -> &[u8] {
        match &self.inner {
            PrivateKeyInner::Sha2128s(key) => key,
            PrivateKeyInner::Shake256f(key) => key,
        }
    }

    /// Returns the public key corresponding to this private key.
    pub fn public_key(&self) -> SlhDsaPublicKey {
        unsafe {
            ffi::init();
            match &self.inner {
                PrivateKeyInner::Sha2128s(key) => {
                    let mut pub_bytes = [0u8; ffi::SLHDSA_SHA2_128S_PUBLIC_KEY_BYTES as usize];
                    ffi::SLHDSA_SHA2_128S_public_from_private(pub_bytes.as_mut_ptr(), key.as_ptr());
                    SlhDsaPublicKey {
                        inner: PublicKeyInner::Sha2128s(pub_bytes),
                    }
                }
                PrivateKeyInner::Shake256f(key) => {
                    let mut pub_bytes = [0u8; ffi::SLHDSA_SHAKE_256F_PUBLIC_KEY_BYTES as usize];
                    ffi::SLHDSA_SHAKE_256F_public_from_private(
                        pub_bytes.as_mut_ptr(),
                        key.as_ptr(),
                    );
                    SlhDsaPublicKey {
                        inner: PublicKeyInner::Shake256f(pub_bytes),
                    }
                }
            }
        }
    }

    /// Signs `msg` and returns the signature bytes.
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, ErrorStack> {
        unsafe {
            ffi::init();
            match &self.inner {
                PrivateKeyInner::Sha2128s(key) => {
                    let mut sig = vec![0u8; ffi::SLHDSA_SHA2_128S_SIGNATURE_BYTES as usize];
                    cvt(ffi::SLHDSA_SHA2_128S_sign(
                        sig.as_mut_ptr(),
                        key.as_ptr(),
                        msg.as_ptr(),
                        msg.len(),
                        core::ptr::null(),
                        0,
                    ))?;
                    Ok(sig)
                }
                PrivateKeyInner::Shake256f(key) => {
                    let mut sig = vec![0u8; ffi::SLHDSA_SHAKE_256F_SIGNATURE_BYTES as usize];
                    cvt(ffi::SLHDSA_SHAKE_256F_sign(
                        sig.as_mut_ptr(),
                        key.as_ptr(),
                        msg.as_ptr(),
                        msg.len(),
                        core::ptr::null(),
                        0,
                    ))?;
                    Ok(sig)
                }
            }
        }
    }
}

impl SlhDsaPublicKey {
    /// Parses a public key from its serialized form.
    pub fn from_slice(
        algorithm: Algorithm,
        serialized_public_key: &[u8],
    ) -> Result<Self, ErrorStack> {
        match algorithm {
            Algorithm::Sha2128s => {
                Ok(Self {
                    inner: PublicKeyInner::Sha2128s(serialized_public_key.try_into().map_err(
                        |_| ErrorStack::internal_error_str("invalid public key length"),
                    )?),
                })
            }
            Algorithm::Shake256f => {
                Ok(Self {
                    inner: PublicKeyInner::Shake256f(serialized_public_key.try_into().map_err(
                        |_| ErrorStack::internal_error_str("invalid public key length"),
                    )?),
                })
            }
        }
    }

    /// Returns the algorithm for this key.
    pub fn algorithm(&self) -> Algorithm {
        self.inner.algorithm()
    }

    /// Returns the serialized public key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        match &self.inner {
            PublicKeyInner::Sha2128s(key) => key,
            PublicKeyInner::Shake256f(key) => key,
        }
    }

    /// Verifies `signature` over `msg` using this public key.
    pub fn verify(&self, msg: &[u8], signature: &[u8]) -> Result<(), ErrorStack> {
        unsafe {
            ffi::init();
            match &self.inner {
                PublicKeyInner::Sha2128s(key) => {
                    cvt(ffi::SLHDSA_SHA2_128S_verify(
                        signature.as_ptr(),
                        signature.len(),
                        key.as_ptr(),
                        msg.as_ptr(),
                        msg.len(),
                        core::ptr::null(),
                        0,
                    ))?;
                }
                PublicKeyInner::Shake256f(key) => {
                    cvt(ffi::SLHDSA_SHAKE_256F_verify(
                        signature.as_ptr(),
                        signature.len(),
                        key.as_ptr(),
                        msg.as_ptr(),
                        msg.len(),
                        core::ptr::null(),
                        0,
                    ))?;
                }
            }
            Ok(())
        }
    }
}

impl fmt::Debug for SlhDsaPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlhDsaPrivateKey")
            .field("algorithm", &self.algorithm())
            .field("key", &"[redacted]")
            .finish()
    }
}

impl Drop for SlhDsaPrivateKey {
    fn drop(&mut self) {
        match &mut self.inner {
            PrivateKeyInner::Sha2128s(key) => cleanse(key),
            PrivateKeyInner::Shake256f(key) => cleanse(key),
        }
    }
}

impl fmt::Debug for SlhDsaPrivateKeySeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlhDsaPrivateKeySeed")
            .field("algorithm", &self.algorithm())
            .field("seed", &"[redacted]")
            .finish()
    }
}

impl Drop for SlhDsaPrivateKeySeed {
    fn drop(&mut self) {
        match self {
            Self::Sha2128s(seed) => cleanse(seed),
            Self::Shake256f(seed) => cleanse(seed),
        }
    }
}

impl fmt::Debug for SlhDsaPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlhDsaPublicKey")
            .field("algorithm", &self.algorithm())
            .finish()
    }
}

fn cleanse(bytes: &mut [u8]) {
    unsafe {
        ffi::OPENSSL_cleanse(bytes.as_mut_ptr().cast(), bytes.len());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! slhdsa_tests {
        ($name:ident, $alg:expr, $seed:expr) => {
            mod $name {
                use super::*;

                #[test]
                fn sign_and_verify() {
                    let (pk, sk) = SlhDsaPrivateKey::generate($alg);
                    let msg = b"test message";
                    let sig1 = sk.sign(msg).unwrap();
                    let sig2 = sk.clone().sign(msg).unwrap();
                    assert_eq!(sig1.len(), $alg.signature_bytes());
                    assert!(pk.verify(msg, &sig1).is_ok());
                    assert!(pk.verify(msg, &sig2).is_ok());
                    assert!(pk.clone().verify(msg, &sig1).is_ok());
                }

                #[test]
                fn bad_signature_fails() {
                    let (pk, sk) = SlhDsaPrivateKey::generate($alg);
                    let msg = b"test message";
                    let mut sig = sk.sign(msg).unwrap();
                    sig[5] ^= 1;
                    assert!(pk.verify(msg, &sig).is_err());
                }

                #[test]
                fn wrong_message_fails() {
                    let (pk, sk) = SlhDsaPrivateKey::generate($alg);
                    let sig = sk.sign(b"correct").unwrap();
                    assert!(pk.verify(b"wrong", &sig).is_err());
                }

                #[test]
                fn public_from_private() {
                    let (pk, sk) = SlhDsaPrivateKey::generate($alg);
                    let derived = sk.public_key();
                    assert_eq!(derived.algorithm(), $alg);
                    assert_eq!(derived.as_bytes(), pk.as_bytes());
                }

                #[test]
                fn deterministic_from_seed() {
                    let seed = $seed;
                    assert_eq!(seed.algorithm(), $alg);
                    let sk1 = SlhDsaPrivateKey::from_seed(&seed);
                    let sk2 = SlhDsaPrivateKey::from_seed(&seed);
                    assert_eq!(sk1.as_bytes(), sk2.as_bytes());
                    assert_eq!(sk1.public_key().as_bytes(), sk2.public_key().as_bytes());
                }

                #[test]
                fn serialized_key_roundtrip() {
                    let (pk, sk) = SlhDsaPrivateKey::generate($alg);
                    let parsed_pk = SlhDsaPublicKey::from_slice($alg, pk.as_bytes()).unwrap();
                    let parsed_sk = SlhDsaPrivateKey::from_slice($alg, sk.as_bytes()).unwrap();
                    assert_eq!(parsed_pk.as_bytes(), pk.as_bytes());
                    assert_eq!(parsed_sk.as_bytes(), sk.as_bytes());
                }

                #[test]
                fn rejects_invalid_key_lengths() {
                    assert!(SlhDsaPublicKey::from_slice($alg, &[]).is_err());
                    assert!(SlhDsaPrivateKey::from_slice($alg, &[]).is_err());
                }

                #[test]
                fn key_sizes() {
                    let (pk, sk) = SlhDsaPrivateKey::generate($alg);
                    assert_eq!(pk.as_bytes().len(), $alg.public_key_bytes());
                    assert_eq!(sk.as_bytes().len(), $alg.private_key_bytes());
                }

                #[test]
                fn debug_redacts_secrets() {
                    let (_, sk) = SlhDsaPrivateKey::generate($alg);
                    let seed = $seed;
                    let key_debug = format!("{:?}", sk);
                    let seed_debug = format!("{:?}", seed);
                    assert!(key_debug.contains("redacted"));
                    assert!(seed_debug.contains("redacted"));
                    assert!(!key_debug.contains(&format!("{:?}", sk.as_bytes())));
                }
            }
        };
    }

    slhdsa_tests!(
        slhdsa_sha2_128s,
        Algorithm::Sha2128s,
        SlhDsaPrivateKeySeed::Sha2128s([0x42; ffi::SLHDSA_SHA2_128S_SEED_BYTES as usize])
    );
    slhdsa_tests!(
        slhdsa_shake_256f,
        Algorithm::Shake256f,
        SlhDsaPrivateKeySeed::Shake256f([0x42; ffi::SLHDSA_SHAKE_256F_SEED_BYTES as usize])
    );
}
