use jiff::Timestamp;

use super::{Admission, MOST_NONCES, Nonces};

fn nonce(index: usize) -> [u8; 16] {
    let mut nonce = [0; 16];
    nonce[..8].copy_from_slice(&index.to_be_bytes());
    nonce
}

#[test]
fn a_nonce_is_admitted_once_until_it_is_two_minutes_old() {
    let now = Timestamp::from_second(1_800_000_000).unwrap();
    let mut nonces = Nonces::default();
    assert_eq!(nonces.admit(nonce(1), now), Admission::Fresh);
    let almost = Timestamp::from_second(1_800_000_119).unwrap();
    assert_eq!(nonces.admit(nonce(1), almost), Admission::Repeated);
    let after = Timestamp::from_second(1_800_000_120).unwrap();
    assert_eq!(nonces.admit(nonce(1), after), Admission::Fresh);
}

#[test]
fn a_full_memory_keeps_nothing_more() {
    let now = Timestamp::from_second(1_800_000_000).unwrap();
    let mut nonces = Nonces::default();
    for index in 0..MOST_NONCES {
        assert_eq!(nonces.admit(nonce(index), now), Admission::Fresh);
    }
    assert_eq!(nonces.admit(nonce(MOST_NONCES), now), Admission::Full);
    assert_eq!(nonces.admit(nonce(0), now), Admission::Repeated);
}
