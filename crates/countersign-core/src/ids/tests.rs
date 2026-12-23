use super::{Digest, RequestId};

#[test]
fn a_request_id_is_22_characters_and_parses_back() {
    let id = RequestId::new().unwrap();
    assert_eq!(id.as_str().len(), 22);
    assert_eq!(RequestId::parse(id.as_str()), Some(id));
}

#[test]
fn text_that_is_not_an_id_does_not_parse() {
    assert_eq!(RequestId::parse("short"), None);
    assert_eq!(RequestId::parse("aaaaaaaaaaaaaaaaaaaaa/"), None);
    assert_eq!(RequestId::parse("../aaaaaaaaaaaaaaaaaaa"), None);
}

#[test]
fn the_digest_of_the_same_bytes_is_the_same() {
    assert_eq!(Digest::of(b"one"), Digest::of(b"one"));
    assert_ne!(Digest::of(b"one"), Digest::of(b"two"));
    assert_eq!(Digest::of(b"").hex().len(), 64);
}
