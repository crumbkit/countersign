use super::{Digest, RequestId, base64url, from_base64url};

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

#[test]
fn the_digest_of_abc_is_the_published_sha_256_of_abc() {
    assert_eq!(
        Digest::of(b"abc").hex(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn base64url_spells_known_bytes_with_the_url_alphabet_and_no_padding() {
    assert_eq!(base64url(&[0xfb, 0xff, 0xbf]), "-_-_");
    assert_eq!(base64url(b"ab"), "YWI");
    assert_eq!(from_base64url("-_-_"), Some(vec![0xfb, 0xff, 0xbf]));
    assert_eq!(from_base64url("YWI"), Some(b"ab".to_vec()));
}

#[test]
fn base64url_with_padding_or_non_zero_trailing_bits_is_refused() {
    assert_eq!(from_base64url("YWI="), None, "padding");
    assert_eq!(from_base64url("YWJ"), None, "non-zero trailing bits");
    assert_eq!(from_base64url("+/+/"), None, "the standard alphabet");
}
