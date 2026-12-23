use super::{NewRequest, State};

#[test]
fn a_new_request_with_an_unknown_field_is_refused() {
    let body = r#"{"credential":"C","purpose":"p","session":"s","duration_seconds":1,"public_key":"k","value":"x"}"#;
    assert!(serde_json::from_str::<NewRequest>(body).is_err());
}

#[test]
fn states_are_spelled_in_snake_case_and_final_states_are_final() {
    for state in [
        State::Pending,
        State::Approved,
        State::Denied,
        State::Expired,
        State::Withdrawn,
        State::Completed,
    ] {
        let json = serde_json::to_string(&state).unwrap();
        assert_eq!(json, format!("\"{}\"", state.name()));
    }
    assert!(!State::Pending.is_final());
    assert!(!State::Approved.is_final());
    assert!(State::Denied.is_final());
    assert!(State::Completed.is_final());
}
