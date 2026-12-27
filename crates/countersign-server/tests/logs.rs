//! The one test that captures the server's log lines. It runs in a test
//! binary of its own: tracing caches whether a log line is on, so another
//! test's thread that reaches a line first, with no subscriber, would turn
//! it off for this test.

#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "an integration test fails by panicking, and clippy's test allowances cover only #[test] functions, not their helpers"
)]
#![cfg_attr(test, allow(clippy::disallowed_methods, reason = "BASE-5: test code"))]

#[path = "server/harness.rs"]
#[expect(
    dead_code,
    reason = "this binary uses only part of the harness that the server tests share"
)]
mod harness;

use std::io::Write;
use std::sync::{Arc, Mutex};

use countersign_core::{RequestId, Requests as _};
use http::Method;
use url::Url;
use webauthn_authenticator_rs::WebauthnAuthenticator as _;

use harness::{MAC_KEY, ORIGIN, Server, now};

/// A writer that keeps every log line in memory.
#[derive(Clone, Default)]
#[expect(
    clippy::disallowed_types,
    reason = "test code: the capture's lock guards one buffer that each log line extends in one step"
)]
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
