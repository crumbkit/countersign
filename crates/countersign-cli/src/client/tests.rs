use countersign_contract::RequestStatus;
use reqwest::StatusCode;

use super::{path_part, read};
use crate::failure::CommandError;

#[test]
fn a_refusal_carries_the_servers_code_and_sentence() {
    let body = br#"{"code":"countersign::requests::not_found","detail":"No such request."}"#;
    let refused = read::<RequestStatus>(StatusCode::NOT_FOUND, body);
    assert!(matches!(
        refused,
        Err(CommandError::Refused { server_code, detail })
            if server_code == "countersign::requests::not_found" && detail == "No such request."
    ));
}

#[test]
fn a_refusal_without_a_problem_and_a_malformed_answer_are_unexpected() {
    assert!(matches!(
        read::<RequestStatus>(StatusCode::BAD_GATEWAY, b"<html>"),
        Err(CommandError::Unexpected { .. })
    ));
    assert!(matches!(
        read::<RequestStatus>(StatusCode::OK, b"{}"),
        Err(CommandError::Unexpected { .. })
    ));
}

#[test]
fn an_id_with_a_path_character_never_reaches_the_path() {
    assert_eq!(
        path_part("Hk3x9QmZt2bW7cVnR4pLsA"),
        "Hk3x9QmZt2bW7cVnR4pLsA"
    );
    assert_eq!(path_part("../enrol"), "-");
    assert_eq!(path_part("a/b"), "-");
    assert_eq!(path_part(""), "-");
}
