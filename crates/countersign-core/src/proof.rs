//! The proof that a call came from a requester that holds the requester
//! key, and that an answer came from the server that wrote it. The key
//! never travels: each call and each answer carries an HMAC-SHA256 of its
//! parts under the key.
//!
//! A call's message starts with the label `countersign/v1/call`, and an
//! answer's with `countersign/v1/answer`, so neither passes as the other.
//! Every field is written as its length in 4 bytes, big-endian, followed by
//! its bytes, and a body enters as its SHA-256 digest, so two different
//! sets of fields never give the same message.

use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::{Digest as _, Sha256};

use crate::ids::base64url;

/// The label that starts every call's message.
const CALL: &[u8] = b"countersign/v1/call";
/// The label that starts every answer's message.
const ANSWER: &[u8] = b"countersign/v1/answer";
/// The label of the digest that names a key.
const KEY_ID: &[u8] = b"countersign/v1/key-id";

/// The bytes of a call's random nonce.
pub const NONCE_BYTES: usize = 16;

/// The bytes of a MAC.
pub const MAC_BYTES: usize = 32;

/// The name of a requester key that a call carries in place of the key:
/// the first 16 bytes of the SHA-256 of a label and the key, in unpadded
/// base64url. It names the key and reveals nothing of it.
#[must_use]
pub fn key_id(key: &[u8]) -> String {
    let mut digest = Sha256::new();
    digest.update(KEY_ID);
    digest.update(key);
    let digest = digest.finalize();
    base64url(digest.get(..16).unwrap_or_default())
}

/// The parts of a call that its MAC covers.
#[derive(Debug, Clone, Copy)]
pub struct Call<'a> {
    /// The name of the requester key, from [`key_id`].
    pub requester: &'a str,
    /// The HTTP method, such as `POST`.
    pub method: &'a str,
    /// The path and query of the call, such as `/api/requests`.
    pub path: &'a str,
    /// The call's random nonce.
    pub nonce: &'a [u8; NONCE_BYTES],
    /// When the call was made, in seconds since the Unix epoch.
    pub timestamp: i64,
    /// The call's body.
    pub body: &'a [u8],
}

/// The parts of an answer that its MAC covers.
#[derive(Debug, Clone, Copy)]
pub struct Answer<'a> {
    /// The nonce of the call it answers.
    pub nonce: &'a [u8; NONCE_BYTES],
    /// The HTTP status code.
    pub status: u16,
    /// The answer's body.
    pub body: &'a [u8],
}

/// An HMAC-SHA256 under `key` of `label` and `fields`, each written as its
/// length and its bytes.
fn mac(key: &[u8], label: &[u8], fields: &[&[u8]]) -> Hmac<Sha256> {
    // HMAC takes a key of any length, so this never falls back.
    let mut mac = <Hmac<Sha256>>::new_from_slice(key)
        .unwrap_or_else(|_| <Hmac<Sha256>>::new(&Default::default()));
    for field in std::iter::once(&label).chain(fields) {
        let length = u32::try_from(field.len()).unwrap_or(u32::MAX);
        mac.update(&length.to_be_bytes());
        mac.update(field);
    }
    mac
}

impl Call<'_> {
    fn mac(&self, key: &[u8]) -> Hmac<Sha256> {
        let body: [u8; 32] = Sha256::digest(self.body).into();
        mac(
            key,
            CALL,
            &[
                self.requester.as_bytes(),
                self.method.as_bytes(),
                self.path.as_bytes(),
                self.nonce,
                &self.timestamp.to_be_bytes(),
                &body,
            ],
        )
    }

    /// The call's MAC under `key`.
    #[must_use]
    pub fn sign(&self, key: &[u8]) -> [u8; MAC_BYTES] {
        self.mac(key).finalize().into_bytes().into()
    }

    /// Whether `presented` is the call's MAC under `key`, compared in
    /// constant time.
    #[must_use]
    pub fn verify(&self, key: &[u8], presented: &[u8]) -> bool {
        self.mac(key).verify_slice(presented).is_ok()
    }
}

impl Answer<'_> {
    fn mac(&self, key: &[u8]) -> Hmac<Sha256> {
        let body: [u8; 32] = Sha256::digest(self.body).into();
        mac(
            key,
            ANSWER,
            &[self.nonce, &self.status.to_be_bytes(), &body],
        )
    }

    /// The answer's MAC under `key`.
    #[must_use]
    pub fn sign(&self, key: &[u8]) -> [u8; MAC_BYTES] {
        self.mac(key).finalize().into_bytes().into()
    }

    /// Whether `presented` is the answer's MAC under `key`, compared in
    /// constant time.
    #[must_use]
    pub fn verify(&self, key: &[u8], presented: &[u8]) -> bool {
        self.mac(key).verify_slice(presented).is_ok()
    }
}

#[cfg(test)]
mod tests;
