#![allow(clippy::disallowed_methods, reason = "BASE-5: test code")]

use secrecy::ExposeSecret as _;

use super::{SetupCode, digest};

#[test]
fn a_code_is_four_groups_of_four_letters() {
    let code = SetupCode::new().unwrap();
    let text = code.secret().expose_secret();
    assert_eq!(text.len(), 19);
    assert_eq!(text.split('-').count(), 4);
}

#[test]
fn a_typed_code_matches_in_any_case_and_without_dashes() {
    let code = SetupCode::new().unwrap();
    let typed = code
        .secret()
        .expose_secret()
        .to_lowercase()
        .replace('-', " ");
    assert_eq!(digest(&typed), code.digest());
}

#[test]
fn the_debug_of_a_code_does_not_show_it() {
    let code = SetupCode::new().unwrap();
    let text = code.secret().expose_secret().to_owned();
    assert!(!format!("{code:?}").contains(&text));
}
