//! The passkey verifier against webauthn-rs's software passkey, which
//! stands in for Touch ID.

#![expect(
    clippy::unwrap_used,
    reason = "an integration test fails by panicking, and clippy's test allowances cover only #[test] functions, not their helpers"
)]

use countersign_core::testing::start;
use countersign_core::{StoredPasskey, Verifier, VerifierError};
use countersign_passkey::PasskeyVerifier;
use url::Url;
use webauthn_authenticator_rs::WebauthnAuthenticator as _;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;
use webauthn_rs::prelude::RequestChallengeResponse;
use webauthn_rs_proto::UserVerificationPolicy;

const PORT: u16 = 8471;

fn origin(port: u16) -> Url {
    Url::parse(&format!("http://localhost:{port}")).unwrap()
}

/// Enrols a software passkey that claims user verification, and returns it
/// with the stored passkey.
fn enrolled(verifier: &PasskeyVerifier) -> (SoftPasskey, StoredPasskey) {
    let mut authenticator = SoftPasskey::new(true);
    let (options, state) = verifier.begin_enrolment(&[]).unwrap();
    let options = serde_json::from_value(options).unwrap();
    let response = authenticator
        .do_registration(origin(PORT), options)
        .unwrap();
    let response = serde_json::to_value(response).unwrap();
    let new = verifier.finish_enrolment(&state, &response).unwrap();
    let stored = StoredPasskey {
        name: "passkey for localhost".to_owned(),
        credential_id: new.credential_id,
        data: new.data,
        added: start(),
        last_used: None,
    };
    (authenticator, stored)
}

#[test]
fn a_verified_passkey_approves() {
    let verifier = PasskeyVerifier::for_localhost(PORT).unwrap();
    let (mut authenticator, stored) = enrolled(&verifier);
    let (options, state) = verifier
        .begin_approval(std::slice::from_ref(&stored))
        .unwrap();
    let options = serde_json::from_value(options).unwrap();
    let response = authenticator
        .do_authentication(origin(PORT), options)
        .unwrap();
    let response = serde_json::to_value(response).unwrap();
    let used = verifier
        .finish_approval(&state, &response, std::slice::from_ref(&stored))
        .unwrap();
    assert!(used.user_verified);
    assert_eq!(used.credential_id, stored.credential_id);
}

#[test]
fn an_approval_without_user_verification_is_refused() {
    let verifier = PasskeyVerifier::for_localhost(PORT).unwrap();
    let (mut authenticator, stored) = enrolled(&verifier);
    let (options, state) = verifier
        .begin_approval(std::slice::from_ref(&stored))
        .unwrap();
    // A browser that asks the authenticator for presence only gets an
    // answer whose user-verified flag is off.
    let mut options: RequestChallengeResponse = serde_json::from_value(options).unwrap();
    options.public_key.user_verification = UserVerificationPolicy::Discouraged_DO_NOT_USE;
    let response = authenticator
        .do_authentication(origin(PORT), options)
        .unwrap();
    let response = serde_json::to_value(response).unwrap();
    assert_eq!(
        verifier.finish_approval(&state, &response, &[stored]),
        Err(VerifierError::Rejected)
    );
}

#[test]
fn an_answer_to_another_challenge_is_refused() {
    let verifier = PasskeyVerifier::for_localhost(PORT).unwrap();
    let (mut authenticator, stored) = enrolled(&verifier);
    let (first, _) = verifier
        .begin_approval(std::slice::from_ref(&stored))
        .unwrap();
    let (_, second_state) = verifier
        .begin_approval(std::slice::from_ref(&stored))
        .unwrap();
    let first = serde_json::from_value(first).unwrap();
    let response = authenticator
        .do_authentication(origin(PORT), first)
        .unwrap();
    let response = serde_json::to_value(response).unwrap();
    assert_eq!(
        verifier.finish_approval(&second_state, &response, &[stored]),
        Err(VerifierError::Rejected)
    );
}

#[test]
fn an_answer_from_another_origin_is_refused() {
    let verifier = PasskeyVerifier::for_localhost(PORT).unwrap();
    let (mut authenticator, stored) = enrolled(&verifier);
    let (options, state) = verifier
        .begin_approval(std::slice::from_ref(&stored))
        .unwrap();
    let options = serde_json::from_value(options).unwrap();
    let response = authenticator
        .do_authentication(origin(9999), options)
        .unwrap();
    let response = serde_json::to_value(response).unwrap();
    assert_eq!(
        verifier.finish_approval(&state, &response, &[stored]),
        Err(VerifierError::Rejected)
    );
}

#[test]
fn no_approval_begins_without_a_passkey() {
    let verifier = PasskeyVerifier::for_localhost(PORT).unwrap();
    assert_eq!(
        verifier.begin_approval(&[]).err(),
        Some(VerifierError::NoPasskey)
    );
}

#[test]
fn the_check_state_is_kept_apart_from_the_browser_options() {
    let verifier = PasskeyVerifier::for_localhost(PORT).unwrap();
    let (options, state) = verifier.begin_enrolment(&[]).unwrap();
    assert!(options.get("publicKey").is_some());
    assert_ne!(options, state.0);
}
