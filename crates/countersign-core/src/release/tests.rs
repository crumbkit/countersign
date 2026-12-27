#![allow(clippy::disallowed_methods, reason = "BASE-5: test code")]

use secrecy::ExposeSecret as _;

use super::{ReleaseKey, seal};
use crate::ids::RequestId;

#[test]
fn a_release_decrypts_with_the_requests_key() {
    let key = ReleaseKey::generate();
    let id = RequestId::new().unwrap();
    let sealed = seal(&key.public_key(), &id, b"dummy value").unwrap();
    assert_eq!(
        key.open(&id, &sealed).unwrap().expose_secret(),
        b"dummy value"
    );
}

#[test]
fn a_release_does_not_decrypt_with_another_key() {
    let key = ReleaseKey::generate();
    let other = ReleaseKey::generate();
    let id = RequestId::new().unwrap();
    let sealed = seal(&key.public_key(), &id, b"dummy value").unwrap();
    assert!(other.open(&id, &sealed).is_err());
}

#[test]
fn a_release_does_not_decrypt_for_another_request() {
    let key = ReleaseKey::generate();
    let id = RequestId::new().unwrap();
    let sealed = seal(&key.public_key(), &id, b"dummy value").unwrap();
    assert!(key.open(&RequestId::new().unwrap(), &sealed).is_err());
}

#[test]
fn the_ciphertext_does_not_hold_the_value() {
    let key = ReleaseKey::generate();
    let id = RequestId::new().unwrap();
    let sealed = seal(&key.public_key(), &id, b"dummy value").unwrap();
    assert!(!sealed.ciphertext.windows(11).any(|w| w == b"dummy value"));
}

#[test]
fn a_key_of_zero_bytes_or_of_low_order_fails_the_key_check() {
    use super::{PublicKey, check_key};
    let mut low_order = [0_u8; 32];
    low_order[0] = 1;
    assert!(check_key(&PublicKey([0; 32])).is_err(), "32 zero bytes");
    assert!(check_key(&PublicKey(low_order)).is_err(), "the point u=1");
    assert!(check_key(&ReleaseKey::generate().public_key()).is_ok());
}
