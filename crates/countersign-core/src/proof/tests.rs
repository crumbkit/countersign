use super::{Answer, Call, NONCE_BYTES, key_id};

const KEY: &[u8] = b"requester-key";
const NONCE: [u8; NONCE_BYTES] = [7; NONCE_BYTES];

fn call<'a>(method: &'a str, path: &'a str) -> Call<'a> {
    Call {
        requester: "mac",
        method,
        path,
        nonce: &NONCE,
        timestamp: 1_800_000_000,
        body: b"",
    }
}

#[test]
fn field_splits_with_the_same_concatenation_give_different_macs() {
    let one = call("GET", "/api/requests").sign(KEY);
    let two = call("GE", "T/api/requests").sign(KEY);
    assert_ne!(one, two);
    let mut moved = call("GET", "/api/requests");
    moved.requester = "macG";
    moved.method = "ET";
    assert_ne!(one, moved.sign(KEY));
}

#[test]
fn a_call_verifies_only_with_its_own_parts_and_key() {
    let signed = call("POST", "/api/requests");
    let mac = signed.sign(KEY);
    assert!(signed.verify(KEY, &mac));
    assert!(!signed.verify(b"other-key", &mac));
    assert!(!call("POST", "/api/requests/x").verify(KEY, &mac));
    let mut later = signed;
    later.timestamp += 1;
    assert!(!later.verify(KEY, &mac));
    let mut other_body = signed;
    other_body.body = b"{}";
    assert!(!other_body.verify(KEY, &mac));
    assert!(!signed.verify(KEY, mac.get(..31).unwrap_or_default()));
}

#[test]
fn a_call_mac_does_not_verify_as_an_answer_mac() {
    let answer = Answer {
        nonce: &NONCE,
        status: 200,
        body: b"",
    };
    let call_mac = call("GET", "/").sign(KEY);
    assert!(!answer.verify(KEY, &call_mac));
    let answer_mac = answer.sign(KEY);
    assert!(answer.verify(KEY, &answer_mac));
    assert!(!call("GET", "/").verify(KEY, &answer_mac));
    let mut refused = answer;
    refused.status = 409;
    assert!(!refused.verify(KEY, &answer_mac));
}

#[test]
fn a_key_id_names_the_key_without_holding_it() {
    let id = key_id(KEY);
    assert_eq!(id.len(), 22);
    assert_eq!(id, key_id(KEY));
    assert_ne!(id, key_id(b"other-key"));
    assert!(!id.contains("requester"));
}
