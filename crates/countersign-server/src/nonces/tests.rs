use countersign_core::RequesterId;
use jiff::Timestamp;

use super::{Admission, MOST_NONCES_PER_REQUESTER, Nonces};

const NOW: i64 = 1_800_000_000;

fn nonce(index: usize) -> [u8; 16] {
    let mut nonce = [0; 16];
    nonce[..8].copy_from_slice(&index.to_be_bytes());
    nonce
}

fn at(second: i64) -> Timestamp {
    Timestamp::from_second(second).unwrap()
}

fn mac() -> RequesterId {
    RequesterId("mac".to_owned())
}

#[test]
fn a_nonce_is_kept_until_its_timestamp_is_62_seconds_old() {
    let mut nonces = Nonces::default();
    assert_eq!(
        nonces.admit(&mac(), nonce(1), NOW + 60, at(NOW)),
        Admission::Fresh
    );
    assert_eq!(
        nonces.admit(&mac(), nonce(1), NOW + 60, at(NOW + 121)),
        Admission::Repeated,
        "while the 60-second check could still accept the timestamp"
    );
    assert_eq!(
        nonces.admit(&mac(), nonce(1), NOW + 60, at(NOW + 122)),
        Admission::Fresh
    );
}

#[test]
fn a_full_memory_of_one_requester_keeps_nothing_more_for_it_only() {
    let mut nonces = Nonces::default();
    for index in 0..MOST_NONCES_PER_REQUESTER {
        assert_eq!(
            nonces.admit(&mac(), nonce(index), NOW, at(NOW)),
            Admission::Fresh
        );
    }
    assert_eq!(
        nonces.admit(&mac(), nonce(MOST_NONCES_PER_REQUESTER), NOW, at(NOW)),
        Admission::Full
    );
    assert_eq!(
        nonces.admit(&mac(), nonce(0), NOW, at(NOW)),
        Admission::Repeated
    );
    let other = RequesterId("other".to_owned());
    assert_eq!(
        nonces.admit(&other, nonce(MOST_NONCES_PER_REQUESTER), NOW, at(NOW)),
        Admission::Fresh
    );
}
