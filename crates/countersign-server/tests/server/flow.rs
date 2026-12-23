//! A request from asking to acknowledgement, with the software passkey, and
//! what each failure along the way leaves behind.

use std::io::Write;
use std::sync::{Arc, Mutex};

use countersign_core::testing::{Operation, later};
use countersign_core::{RequestId, Requests as _};
use http::Method;
use url::Url;
use webauthn_authenticator_rs::WebauthnAuthenticator as _;
use webauthn_rs::prelude::RequestChallengeResponse;

use super::harness::{MAC_KEY, ORIGIN, Server, now};

#[tokio::test]
async fn an_approved_request_releases_the_dummy_value_to_the_requests_key_only() {
    let server = Server::new();
    let mut passkey = server.enrol(now()).await;
    let (status, key) = server.ask("s1", now()).await;
    let (pending, _) = server.fetch(&status.id, &key, now()).await;
    assert_eq!(pending.code(), "countersign::releases::not_ready");
    let approved = server.approve(&status.id, &mut passkey, now()).await;
    assert_eq!(approved.status, 200, "{}", approved.body);
    let (first, value) = server.fetch(&status.id, &key, now()).await;
    assert_eq!(
        value.as_deref(),
        Some(server.value.as_str()),
        "the tool's key opens it"
    );
    assert!(
        !first.body.contains(&server.value),
        "the answer holds only ciphertext"
    );
    let other = countersign_core::ReleaseKey::generate();
    let (_, none) = server.fetch(&status.id, &other, now()).await;
    assert_eq!(none, None, "another key does not open it");
}

#[tokio::test]
async fn an_unacknowledged_release_is_sent_again_and_an_acknowledged_one_is_not() {
    let server = Server::new();
    let mut passkey = server.enrol(now()).await;
    let (status, key) = server.ask("s1", now()).await;
    server.approve(&status.id, &mut passkey, now()).await;
    let (first, _) = server.fetch(&status.id, &key, now()).await;
    let (second, value) = server.fetch(&status.id, &key, later(now(), 1)).await;
    assert_eq!(first.body, second.body, "the same ciphertext is sent again");
    assert!(value.is_some());
    let path = format!("/api/requests/{}/acknowledge", status.id);
    let acknowledged = server.tool(Method::POST, &path, MAC_KEY, "", now()).await;
    assert_eq!(acknowledged.json()["state"], "completed");
    let (after, value) = server.fetch(&status.id, &key, now()).await;
    assert_eq!(after.code(), "countersign::requests::wrong_state");
    assert_eq!(value, None);
}

#[tokio::test]
async fn a_release_is_not_sent_after_the_approvals_duration() {
    let server = Server::new();
    let mut passkey = server.enrol(now()).await;
    let (status, key) = server.ask("s1", now()).await;
    server.approve(&status.id, &mut passkey, now()).await;
    let (after, value) = server.fetch(&status.id, &key, later(now(), 120)).await;
    assert_eq!(after.code(), "countersign::requests::wrong_state");
    assert_eq!(value, None);
}

#[tokio::test]
async fn an_approval_without_user_verification_is_refused_and_the_request_waits() {
    let server = Server::new();
    let mut passkey = server.enrol(now()).await;
    let (status, _) = server.ask("s1", now()).await;
    let begun = server
        .browser(
            Method::POST,
            &format!("/r/{}/approve/begin", status.id),
            "{}",
            now(),
        )
        .await;
    let begun = begun.json();
    let mut options: RequestChallengeResponse =
        serde_json::from_value(begun["options"].clone()).unwrap();
    options.public_key.user_verification =
        webauthn_rs_proto::UserVerificationPolicy::Discouraged_DO_NOT_USE;
    let credential = passkey
        .do_authentication(Url::parse(ORIGIN).unwrap(), options)
        .unwrap();
    let body = serde_json::json!({"challenge": begun["challenge"], "credential": credential});
    let answer = server
        .browser(
            Method::POST,
            &format!("/r/{}/approve/finish", status.id),
            &body.to_string(),
            now(),
        )
        .await;
    assert_eq!(answer.code(), "countersign::passkeys::not_verified");
    let read = server
        .tool(
            Method::GET,
            &format!("/api/requests/{}", status.id),
            MAC_KEY,
            "",
            now(),
        )
        .await;
    assert_eq!(read.json()["state"], "pending");
}

#[tokio::test]
async fn a_challenge_for_one_request_does_not_approve_another_and_works_once() {
    let server = Server::new();
    let mut passkey = server.enrol(now()).await;
    let (first, _) = server.ask("s1", now()).await;
    let (second, _) = server.ask("s2", now()).await;
    let begun = server
        .browser(
            Method::POST,
            &format!("/r/{}/approve/begin", first.id),
            "{}",
            now(),
        )
        .await;
    let begun = begun.json();
    let options = serde_json::from_value(begun["options"].clone()).unwrap();
    let credential = passkey
        .do_authentication(Url::parse(ORIGIN).unwrap(), options)
        .unwrap();
    let body =
        serde_json::json!({"challenge": begun["challenge"], "credential": credential}).to_string();
    let other = server
        .browser(
            Method::POST,
            &format!("/r/{}/approve/finish", second.id),
            &body,
            now(),
        )
        .await;
    assert_eq!(other.code(), "countersign::challenges::unknown");
    let own = server
        .browser(
            Method::POST,
            &format!("/r/{}/approve/finish", first.id),
            &body,
            now(),
        )
        .await;
    assert_eq!(own.status, 200, "{}", own.body);
    let again = server
        .browser(
            Method::POST,
            &format!("/r/{}/approve/finish", first.id),
            &body,
            now(),
        )
        .await;
    assert_eq!(
        again.code(),
        "countersign::challenges::unknown",
        "a used challenge is refused"
    );
    let late = server
        .browser(
            Method::POST,
            &format!("/r/{}/approve/begin", second.id),
            "{}",
            now(),
        )
        .await;
    let late = late.json();
    let options = serde_json::from_value(late["options"].clone()).unwrap();
    let credential = passkey
        .do_authentication(Url::parse(ORIGIN).unwrap(), options)
        .unwrap();
    let body =
        serde_json::json!({"challenge": late["challenge"], "credential": credential}).to_string();
    let expired = server
        .browser(
            Method::POST,
            &format!("/r/{}/approve/finish", second.id),
            &body,
            later(now(), 5),
        )
        .await;
    assert_eq!(
        expired.code(),
        "countersign::challenges::unknown",
        "an expired challenge is refused"
    );
}

#[tokio::test]
async fn a_refused_withdrawn_or_expired_request_cannot_be_approved() {
    let server = Server::new();
    let _passkey = server.enrol(now()).await;
    let (refused, _) = server.ask("s1", now()).await;
    let answer = server
        .browser(
            Method::POST,
            &format!("/r/{}/refuse", refused.id),
            "",
            now(),
        )
        .await;
    assert_eq!(answer.status, 303);
    let (withdrawn, _) = server.ask("s2", now()).await;
    let path = format!("/api/requests/{}/withdraw", withdrawn.id);
    assert_eq!(
        server
            .tool(Method::POST, &path, MAC_KEY, "", now())
            .await
            .json()["state"],
        "withdrawn"
    );
    let (expired, _) = server.ask("s3", now()).await;
    for (id, at) in [
        (&refused.id, now()),
        (&withdrawn.id, now()),
        (&expired.id, later(now(), 15)),
    ] {
        let answer = server
            .browser(Method::POST, &format!("/r/{id}/approve/begin"), "{}", at)
            .await;
        assert_eq!(answer.code(), "countersign::requests::wrong_state");
    }
}

#[tokio::test]
async fn a_request_within_30_minutes_of_a_refusal_of_the_same_credential_is_refused() {
    let server = Server::new();
    let (status, _) = server.ask("s1", now()).await;
    server
        .browser(Method::POST, &format!("/r/{}/refuse", status.id), "", now())
        .await;
    let body = serde_json::json!({
        "credential": "COUNTERSIGN_DUMMY", "purpose": "again", "session": "s1",
        "duration_seconds": 60, "public_key": countersign_core::ids::base64url(&[1; 32]),
    })
    .to_string();
    let answer = server
        .tool(
            Method::POST,
            "/api/requests",
            MAC_KEY,
            &body,
            later(now(), 29),
        )
        .await;
    assert_eq!(answer.status, 429);
    assert_eq!(answer.code(), "countersign::requests::blocked");
    let answer = server
        .tool(
            Method::POST,
            "/api/requests",
            MAC_KEY,
            &body,
            later(now(), 30),
        )
        .await;
    assert_eq!(answer.status, 201);
}

#[tokio::test]
async fn a_fourth_pending_request_for_one_session_is_refused() {
    let server = Server::new();
    for _ in 0..3 {
        server.ask("s1", now()).await;
    }
    let body = serde_json::json!({
        "credential": "COUNTERSIGN_DUMMY", "purpose": "fourth", "session": "s1",
        "duration_seconds": 60, "public_key": countersign_core::ids::base64url(&[1; 32]),
    })
    .to_string();
    let answer = server
        .tool(Method::POST, "/api/requests", MAC_KEY, &body, now())
        .await;
    assert_eq!(answer.code(), "countersign::requests::session_full");
}

#[tokio::test]
async fn a_store_failure_before_the_approval_write_leaves_the_request_pending() {
    let server = Server::new();
    let mut passkey = server.enrol(now()).await;
    let (status, _) = server.ask("s1", now()).await;
    server.app.stores().requests.fail_next(Operation::Approve);
    let answer = server.approve(&status.id, &mut passkey, now()).await;
    assert_eq!(answer.status, 503);
    assert_eq!(answer.code(), "countersign::store::unavailable");
    let read = server
        .tool(
            Method::GET,
            &format!("/api/requests/{}", status.id),
            MAC_KEY,
            "",
            now(),
        )
        .await;
    assert_eq!(read.json()["state"], "pending", "the owner approves again");
    let again = server.approve(&status.id, &mut passkey, now()).await;
    assert_eq!(again.status, 200);
}

#[tokio::test]
async fn a_failure_after_the_approval_write_still_releases_to_the_same_key() {
    let server = Server::new();
    let mut passkey = server.enrol(now()).await;
    let (status, key) = server.ask("s1", now()).await;
    // A crash after the approval write and before the release: nothing was
    // sealed yet, and the tool's next fetch performs the action.
    server.approve(&status.id, &mut passkey, now()).await;
    let id = RequestId::parse(&status.id).unwrap();
    let stored = server
        .app
        .stores()
        .requests
        .get(&id, now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.release, None);
    // A crash after the action and before it is recorded.
    server
        .app
        .stores()
        .requests
        .fail_next(Operation::RecordRelease);
    let (failed, none) = server.fetch(&status.id, &key, now()).await;
    assert_eq!(failed.code(), "countersign::store::unavailable");
    assert_eq!(none, None);
    let (_, value) = server.fetch(&status.id, &key, now()).await;
    assert_eq!(
        value.as_deref(),
        Some(server.value.as_str()),
        "the retry seals to the same key"
    );
}

#[tokio::test]
async fn a_store_failure_on_refusing_leaves_the_request_pending() {
    let server = Server::new();
    let (status, _) = server.ask("s1", now()).await;
    server.app.stores().requests.fail_next(Operation::Finish);
    let answer = server
        .browser(Method::POST, &format!("/r/{}/refuse", status.id), "", now())
        .await;
    assert_eq!(answer.code(), "countersign::store::unavailable");
    let read = server
        .tool(
            Method::GET,
            &format!("/api/requests/{}", status.id),
            MAC_KEY,
            "",
            now(),
        )
        .await;
    assert_eq!(read.json()["state"], "pending");
}

/// A writer that keeps every log line in memory.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        countersign_core::lock::recovered(&self.0).extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn no_log_line_answer_page_or_audit_entry_holds_the_value_the_setup_code_or_the_key() {
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let server = Server::new();
        let code = server.app.issue_setup_code(now()).await.unwrap();
        let code = secrecy::ExposeSecret::expose_secret(code.secret()).to_owned();
        let mut bodies = Vec::new();
        let wrong = server
            .browser(Method::POST, "/enrol/begin", r#"{"code":"WRONG"}"#, now())
            .await;
        bodies.push(wrong.body);
        let begun = server
            .browser(
                Method::POST,
                "/enrol/begin",
                &serde_json::json!({"code": code}).to_string(),
                now(),
            )
            .await;
        bodies.push(begun.body.clone());
        let begun = begun.json();
        let mut passkey = webauthn_authenticator_rs::softpasskey::SoftPasskey::new(true);
        let options = serde_json::from_value(begun["options"].clone()).unwrap();
        let credential = passkey
            .do_registration(Url::parse(ORIGIN).unwrap(), options)
            .unwrap();
        let body =
            serde_json::json!({"check": begun["check"], "code": code, "credential": credential});
        bodies.push(
            server
                .browser(Method::POST, "/enrol/finish", &body.to_string(), now())
                .await
                .body,
        );
        let (status, key) = server.ask("s1", now()).await;
        bodies.push(
            server
                .browser(Method::GET, &format!("/r/{}", status.id), "", now())
                .await
                .body,
        );
        bodies.push(server.approve(&status.id, &mut passkey, now()).await.body);
        let (release, value) = server.fetch(&status.id, &key, now()).await;
        assert_eq!(value.as_deref(), Some(server.value.as_str()));
        bodies.push(release.body);
        bodies.push(
            server
                .browser(Method::GET, &format!("/r/{}", status.id), "", now())
                .await
                .body,
        );
        bodies.push(
            server
                .tool(
                    Method::GET,
                    &format!("/api/requests/{}", status.id),
                    MAC_KEY,
                    "",
                    now(),
                )
                .await
                .body,
        );
        bodies.push(
            server
                .tool(Method::GET, "/api/requests/x", "wrong-key", "", now())
                .await
                .body,
        );
        let id = RequestId::parse(&status.id).unwrap();
        let audit = server.app.stores().requests.audit(&id).await.unwrap();
        bodies.push(format!("{audit:?}"));
        bodies.push(format!(
            "{:?}",
            server.app.stores().requests.get(&id, now()).await
        ));
        let logs =
            String::from_utf8(countersign_core::lock::recovered(&captured.0).clone()).unwrap();
        assert!(logs.contains("approved a request"), "the log was captured");
        for (name, secret) in [
            ("the dummy value", server.value.as_str()),
            ("the setup code", code.as_str()),
            ("the requester key", MAC_KEY),
        ] {
            assert!(!logs.contains(secret), "a log line holds {name}");
            for body in &bodies {
                assert!(
                    !body.contains(secret),
                    "an answer, page or audit entry holds {name}"
                );
            }
        }
    });
}
