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
