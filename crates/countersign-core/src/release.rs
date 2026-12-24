//! The release: the credential's value encrypted with HPKE (RFC 9180) to
//! the public key that the request carries, with the request's ID as
//! associated data, so it opens only with that request's key.
//!
//! The suite is DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and
//! ChaCha20-Poly1305, in base mode.

use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable as _, Kem as _, OpModeR, OpModeS, Serializable as _};
use secrecy::SecretSlice;

use crate::ids::RequestId;

/// The HPKE `info` of every release.
const INFO: &[u8] = b"countersign/release/v1";

/// The 32 bytes of a request's X25519 public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKey(pub [u8; 32]);

impl PublicKey {
    /// Returns the key that `bytes` hold, or `None` when they are not 32
    /// bytes.
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        <[u8; 32]>::try_from(bytes).ok().map(Self)
    }
}

/// An encrypted release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedRelease {
    /// The HPKE encapsulated key.
    pub encapsulated_key: Vec<u8>,
    /// The encrypted value.
    pub ciphertext: Vec<u8>,
}

/// A release could not be encrypted or opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ReleaseError {
    /// The public key is not a valid X25519 key.
    #[error("the public key is not valid")]
    PublicKey,
    /// The release did not decrypt with this key and request ID.
    #[error("the release did not decrypt with this request's key")]
    Open,
    /// HPKE refused to encrypt.
    #[error("the release could not be encrypted")]
    Seal,
}

/// Encrypts `value` to `public_key` for the request `id`.
///
/// # Errors
///
/// [`ReleaseError::PublicKey`] when the key is not valid, and
/// [`ReleaseError::Seal`] when HPKE refuses.
pub fn seal(
    public_key: &PublicKey,
    id: &RequestId,
    value: &[u8],
) -> Result<SealedRelease, ReleaseError> {
    let key = <X25519HkdfSha256 as hpke::Kem>::PublicKey::from_bytes(&public_key.0)
        .map_err(|_| ReleaseError::PublicKey)?;
    let (encapsulated, ciphertext) = hpke::single_shot_seal::<
        ChaCha20Poly1305,
        HkdfSha256,
        X25519HkdfSha256,
    >(
        &OpModeS::Base, &key, INFO, value, id.as_str().as_bytes()
    )
    .map_err(|_| ReleaseError::Seal)?;
    Ok(SealedRelease {
        encapsulated_key: encapsulated.to_bytes().to_vec(),
        ciphertext,
    })
}

/// Checks that `public_key` can receive a release, by encrypting an empty
/// value to it. A key that HPKE refuses, such as 32 zero bytes or a point
/// of low order, fails.
///
/// # Errors
///
/// [`ReleaseError::PublicKey`] when no release can be encrypted to the key.
pub fn check_key(public_key: &PublicKey) -> Result<(), ReleaseError> {
    let key = <X25519HkdfSha256 as hpke::Kem>::PublicKey::from_bytes(&public_key.0)
        .map_err(|_| ReleaseError::PublicKey)?;
    hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
        &OpModeS::Base,
        &key,
        INFO,
        &[],
        b"countersign/key-check",
    )
    .map(|_| ())
    .map_err(|_| ReleaseError::PublicKey)
}

/// The private key of one request, which only the countersign command that
/// made the request holds, in memory. Its Debug prints a placeholder.
pub struct ReleaseKey {
    private: <X25519HkdfSha256 as hpke::Kem>::PrivateKey,
    public: PublicKey,
}

impl std::fmt::Debug for ReleaseKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReleaseKey")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl ReleaseKey {
    /// Makes a new key pair from the operating system's random bytes.
    #[must_use]
    pub fn generate() -> Self {
        let (private, public) = X25519HkdfSha256::gen_keypair();
        let mut bytes = [0_u8; 32];
        bytes.copy_from_slice(&public.to_bytes());
        Self {
            private,
            public: PublicKey(bytes),
        }
    }

    /// The public key, which the request carries.
    #[must_use]
    pub const fn public_key(&self) -> PublicKey {
        self.public
    }

    /// Opens `release` of the request `id`.
    ///
    /// # Errors
    ///
    /// [`ReleaseError::Open`] when the release was not made for this key
    /// and this request.
    pub fn open(
        &self,
        id: &RequestId,
        release: &SealedRelease,
    ) -> Result<SecretSlice<u8>, ReleaseError> {
        let encapsulated =
            <X25519HkdfSha256 as hpke::Kem>::EncappedKey::from_bytes(&release.encapsulated_key)
                .map_err(|_| ReleaseError::Open)?;
        let value = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
            &OpModeR::Base,
            &self.private,
            &encapsulated,
            INFO,
            &release.ciphertext,
            id.as_str().as_bytes(),
        )
        .map_err(|_| ReleaseError::Open)?;
        Ok(SecretSlice::from(value))
    }
}

#[cfg(test)]
mod tests;
