//! The checks that run before every route: `Host`, `Origin`, the requester
//! key, no CORS header, and the stable codes.

use countersign_contract::{MAC_HEADER, NONCE_HEADER, REQUESTER_HEADER, TIMESTAMP_HEADER};
use countersign_server::CODES;
use http::Method;

use super::harness::{MAC_KEY, ORIGIN, OTHER_KEY, Proof, Server, now};

#[tokio::test]
async fn a_request_for_another_host_is_refused() {
    let server = Server::new();
    for host in [
        "127.0.0.1:8471",
        "[::1]:8471",
        "evil.example",
        "localhost:9999",
        "localhost",
    ] {
        let answer = server
            .send(Method::GET, "/enrol", &[("host", host)], "", now())
            .await;
        assert_eq!(answer.status, 421, "Host {host} is refused");
        assert_eq!(answer.code(), "countersign::host::refused");
    }
    let answer = server.send(Method::GET, "/enrol", &[], "", now()).await;
    assert_eq!(answer.status, 421, "a missing Host is refused");
    let twice = [("host", "localhost:8471"), ("host", "evil.example")];
    let answer = server.send(Method::GET, "/enrol", &twice, "", now()).await;
    assert_eq!(answer.status, 421, "two Host headers are refused");
    let answer = server
        .send(
            Method::GET,
            "/enrol",
            &[("host", "localhost:8471")],
            "",
            now(),
        )
        .await;
    assert_eq!(answer.status, 200);
}

#[tokio::test]
async fn the_host_check_follows_the_port() {
    let server = Server::on_port(9123);
    let answer = server
        .send(
            Method::GET,
            "/enrol",
            &[("host", "localhost:8471")],
            "",
            now(),
        )
        .await;
    assert_eq!(answer.status, 421);
    let answer = server
        .send(
            Method::GET,
            "/enrol",
            &[("host", "localhost:9123")],
            "",
            now(),
        )
        .await;
    assert_eq!(answer.status, 200);
    let (status, _) = {
        let origin = [
            ("host", "localhost:9123"),
            ("origin", "http://localhost:8471"),
        ];
        let answer = server
            .send(Method::POST, "/enrol/begin", &origin, "{}", now())
            .await;
        (answer.status, answer)
    };
    assert_eq!(status, 403, "the Origin check follows the port too");
}

/// Each browser route that changes state, on a request that exists.
async fn browser_routes(server: &Server) -> Vec<String> {
    let (status, _) = server.ask("s1", now()).await;
    vec![
        "/enrol/begin".to_owned(),
        "/enrol/finish".to_owned(),
        format!("/r/{}/approve/begin", status.id),
        format!("/r/{}/approve/finish", status.id),
        format!("/r/{}/refuse", status.id),
    ]
}

#[tokio::test]
async fn each_browser_route_that_changes_state_refuses_a_foreign_null_or_missing_origin() {
    let server = Server::new();
    for path in browser_routes(&server).await {
        for origin in [
            Some("https://evil.example"),
            Some("null"),
            Some("http://127.0.0.1:8471"),
            Some("http://localhost:8472"),
            None,
        ] {
            let mut headers = vec![("host", "localhost:8471")];
            if let Some(origin) = origin {
                headers.push(("origin", origin));
            }
            let answer = server
                .send(Method::POST, &path, &headers, "{}", now())
                .await;
            assert_eq!(answer.status, 403, "{path} with Origin {origin:?}");
            assert_eq!(answer.code(), "countersign::origin::refused");
        }
    }
}

#[tokio::test]
async fn each_tool_route_refuses_a_request_that_carries_an_origin() {
    let server = Server::new();
    let (status, _) = server.ask("s1", now()).await;
    let routes = [
        (Method::POST, "/api/requests".to_owned()),
        (Method::GET, format!("/api/requests/{}", status.id)),
        (
            Method::POST,
            format!("/api/requests/{}/withdraw", status.id),
        ),
        (Method::GET, format!("/api/requests/{}/release", status.id)),
        (
            Method::POST,
            format!("/api/requests/{}/acknowledge", status.id),
        ),
    ];
    for (method, path) in routes {
        for origin in [ORIGIN, "https://evil.example", "null"] {
            let proof = Proof::of(&method, &path, MAC_KEY, "{}", now());
            let nonce = countersign_core::ids::base64url(&proof.nonce);
            let timestamp = proof.timestamp.to_string();
            let headers = [
                ("host", "localhost:8471"),
                ("origin", origin),
                (REQUESTER_HEADER, proof.requester.as_str()),
                (NONCE_HEADER, nonce.as_str()),
                (TIMESTAMP_HEADER, timestamp.as_str()),
                (MAC_HEADER, proof.mac.as_str()),
            ];
            let answer = server
                .send(method.clone(), &path, &headers, "{}", now())
                .await;
            assert_eq!(answer.status, 403, "{method} {path} with Origin {origin}");
            assert_eq!(answer.code(), "countersign::origin::refused");
        }
    }
    let read = server
        .tool(
            Method::GET,
            &format!("/api/requests/{}", status.id),
            MAC_KEY,
            "",
            now(),
        )
        .await;
    assert_eq!(
        read.json()["state"],
        "pending",
        "the withdraw above was refused"
    );
}

#[tokio::test]
async fn a_tool_route_without_a_known_key_is_refused() {
    let server = Server::new();
    let answer = server
        .send(
            Method::POST,
            "/api/requests",
            &[
                ("host", "localhost:8471"),
                ("countersign-requester-key", MAC_KEY),
            ],
            "{}",
            now(),
        )
        .await;
    assert_eq!(answer.status, 401, "the key itself is not a proof");
    assert_eq!(answer.code(), "countersign::requesters::refused");
    assert!(
        answer.json()["detail"]
            .as_str()
            .unwrap()
            .contains("older than the server"),
        "{}",
        answer.body
    );
    for key in ["wrong", "mac-requester-key-0123456789abcdeX"] {
        let answer = server
            .tool(Method::POST, "/api/requests", key, "{}", now())
            .await;
        assert_eq!(answer.status, 401, "key {key}");
        assert_eq!(answer.code(), "countersign::requesters::refused");
        assert!(!answer.signed, "no answer is signed for an unknown key");
    }
    let mut proof = Proof::of(&Method::POST, "/api/requests", OTHER_KEY, "{}", now());
    proof.requester = countersign_core::proof::key_id(MAC_KEY.as_bytes());
    let answer = server
        .proved(
            Method::POST,
            "/api/requests",
            OTHER_KEY,
            &proof,
            "{}",
            now(),
        )
        .await;
    assert_eq!(
        answer.status, 401,
        "one requester's name with another's key"
    );
}

#[tokio::test]
async fn no_answer_carries_a_cors_header() {
    let server = Server::new();
    let (status, _) = server.ask("s1", now()).await;
    let page = format!("/r/{}", status.id);
    let state = format!("/api/requests/{}", status.id);
    let answers = [
        server.browser(Method::GET, &page, "", now()).await,
        server.browser(Method::GET, "/enrol", "", now()).await,
        server.browser(Method::OPTIONS, &page, "", now()).await,
        server
            .browser(Method::POST, "/enrol/begin", "{}", now())
            .await,
        server.tool(Method::GET, &state, MAC_KEY, "", now()).await,
        server
            .send(
                Method::OPTIONS,
                "/api/requests",
                &[
                    ("host", "localhost:8471"),
                    ("origin", "https://evil.example"),
                    ("access-control-request-method", "POST"),
                ],
                "",
                now(),
            )
            .await,
        server
            .send(
                Method::GET,
                "/enrol",
                &[("host", "evil.example")],
                "",
                now(),
            )
            .await,
    ];
    for answer in answers {
        for name in answer.headers.keys() {
            assert!(
                !name.as_str().starts_with("access-control-"),
                "{name} is a CORS header"
            );
        }
        assert_eq!(answer.headers["cache-control"], "no-store");
        assert!(answer.headers.contains_key("content-security-policy"));
    }
}

#[tokio::test]
async fn a_requester_cannot_read_withdraw_or_fetch_another_requesters_request() {
    let server = Server::new();
    let (status, _) = server.ask("s1", now()).await;
    for (method, path) in [
        (Method::GET, format!("/api/requests/{}", status.id)),
        (
            Method::POST,
            format!("/api/requests/{}/withdraw", status.id),
        ),
        (Method::GET, format!("/api/requests/{}/release", status.id)),
        (
            Method::POST,
            format!("/api/requests/{}/acknowledge", status.id),
        ),
    ] {
        let answer = server
            .tool(method.clone(), &path, OTHER_KEY, "", now())
            .await;
        assert_eq!(answer.status, 404, "{method} {path}");
        assert_eq!(answer.code(), "countersign::requests::not_found");
    }
}

#[tokio::test]
async fn a_requester_cannot_approve_or_enrol_a_passkey() {
    let server = Server::new();
    let _authenticator = server.enrol(now()).await;
    let (status, _) = server.ask("s1", now()).await;
    // With its key and no Origin, as the countersign command sends.
    for path in [
        format!("/r/{}/approve/finish", status.id),
        "/enrol/begin".to_owned(),
    ] {
        let answer = server.tool(Method::POST, &path, MAC_KEY, "{}", now()).await;
        assert_eq!(answer.status, 403, "{path}");
    }
    // Even a program that forges the Origin needs a passkey to approve.
    let begun = server
        .browser(
            Method::POST,
            &format!("/r/{}/approve/begin", status.id),
            "{}",
            now(),
        )
        .await;
    let forged =
        serde_json::json!({"challenge": begun.json()["challenge"], "credential": {"id": "x"}});
    let answer = server
        .browser(
            Method::POST,
            &format!("/r/{}/approve/finish", status.id),
            &forged.to_string(),
            now(),
        )
        .await;
    assert_eq!(answer.status, 403);
    assert_eq!(answer.code(), "countersign::passkeys::not_verified");
    // And a setup code to enrol, which works only before the first
    // passkey.
    let enrol = serde_json::json!({"code": MAC_KEY});
    let answer = server
        .browser(Method::POST, "/enrol/begin", &enrol.to_string(), now())
        .await;
    assert_eq!(answer.code(), "countersign::passkeys::already_enrolled");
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
async fn a_setup_code_works_once_and_not_after_10_minutes() {
    let server = Server::new();
    let code = server.app.issue_setup_code(now()).await.unwrap();
    let body = serde_json::json!({"code": secrecy::ExposeSecret::expose_secret(code.secret())})
        .to_string();
    let late = countersign_core::testing::later(now(), 10);
    let answer = server
        .browser(Method::POST, "/enrol/begin", &body, late)
        .await;
    assert_eq!(
        answer.code(),
        "countersign::setup_codes::refused",
        "a code 10 minutes old is refused"
    );
    let _authenticator = server.enrol(now()).await;
    let answer = server
        .browser(Method::POST, "/enrol/begin", &body, now())
        .await;
    assert_eq!(
        answer.code(),
        "countersign::passkeys::already_enrolled",
        "no code works once a passkey is enrolled"
    );
}

#[tokio::test]
async fn the_printed_link_uses_localhost() {
    let server = Server::new();
    let (status, _) = server.ask("s1", now()).await;
    assert_eq!(
        status.link,
        format!("http://localhost:8471/r/{}", status.id)
    );
    assert_eq!(server.app.enrol_link(), "http://localhost:8471/enrol");
    let other = Server::on_port(9123);
    assert_eq!(
        other.app.enrol_link(),
        "http://localhost:9123/enrol",
        "the link follows the port"
    );
}

#[test]
fn every_code_is_declared_once_under_countersign() {
    let mut seen = std::collections::HashSet::new();
    for code in CODES {
        assert!(code.starts_with("countersign::"), "{code}");
        assert!(seen.insert(code), "{code} is declared twice");
    }
}

#[tokio::test]
async fn a_request_that_is_not_valid_is_refused() {
    let server = Server::new();
    let key = countersign_core::ids::base64url(&[1; 32]);
    let cases = [
        ("not json", "countersign::requests::invalid"),
        (
            r#"{"credential":"COUNTERSIGN_DUMMY","purpose":"p","session":"s","duration_seconds":28801,"public_key":"KEY"}"#,
            "countersign::requests::invalid",
        ),
        (
            r#"{"credential":"COUNTERSIGN_DUMMY","purpose":"p","session":"s","duration_seconds":0,"public_key":"KEY"}"#,
            "countersign::requests::invalid",
        ),
        (
            r#"{"credential":"COUNTERSIGN_DUMMY","purpose":" ","session":"s","duration_seconds":60,"public_key":"KEY"}"#,
            "countersign::requests::invalid",
        ),
        (
            r#"{"credential":"COUNTERSIGN_DUMMY","purpose":"p","session":"s","duration_seconds":60,"public_key":"short"}"#,
            "countersign::requests::invalid",
        ),
        (
            r#"{"credential":"REAL_SECRET","purpose":"p","session":"s","duration_seconds":60,"public_key":"KEY"}"#,
            "countersign::credentials::unknown",
        ),
    ];
    for (body, code) in cases {
        let body = body.replace("KEY", &key);
        let answer = server
            .tool(Method::POST, "/api/requests", MAC_KEY, &body, now())
            .await;
        assert_eq!(answer.code(), code, "{body}");
    }
}

#[tokio::test]
async fn a_purpose_or_session_with_u202e_u2066_u200b_or_ufeff_is_refused() {
    let server = Server::new();
    let key =
        countersign_core::ids::base64url(&countersign_core::ReleaseKey::generate().public_key().0);
    for (hidden, named) in [
        ('\u{202e}', "U+202E"),
        ('\u{2066}', "U+2066"),
        ('\u{200b}', "U+200B"),
        ('\u{feff}', "U+FEFF"),
        ('\u{00ad}', "U+00AD"),
        ('\u{e0041}', "U+E0041"),
    ] {
        for field in ["purpose", "session"] {
            let mut asked = serde_json::json!({
                "credential": "COUNTERSIGN_DUMMY", "purpose": "Run the dummy test",
                "session": "s1", "duration_seconds": 60, "public_key": key,
            });
            asked[field] = serde_json::Value::String(format!("Run the {hidden}dummy test"));
            let answer = server
                .tool(
                    Method::POST,
                    "/api/requests",
                    MAC_KEY,
                    &asked.to_string(),
                    now(),
                )
                .await;
            assert_eq!(answer.status, 400, "{named} in the {field}");
            assert_eq!(
                answer.code(),
                "countersign::requests::hidden_text",
                "{named} in the {field}"
            );
            assert!(
                answer.json()["detail"].as_str().unwrap().contains(named),
                "the sentence names {named}: {}",
                answer.body
            );
        }
    }
}

#[tokio::test]
async fn a_request_with_an_all_zero_or_low_order_public_key_is_refused() {
    let server = Server::new();
    let mut low_order = [0_u8; 32];
    low_order[0] = 1;
    for public_key in [[0_u8; 32], low_order] {
        let body = serde_json::json!({
            "credential": "COUNTERSIGN_DUMMY", "purpose": "Run the dummy test",
            "session": "s1", "duration_seconds": 60,
            "public_key": countersign_core::ids::base64url(&public_key),
        })
        .to_string();
        let answer = server
            .tool(Method::POST, "/api/requests", MAC_KEY, &body, now())
            .await;
        assert_eq!(answer.status, 400, "{public_key:?}: {}", answer.body);
        assert_eq!(answer.code(), "countersign::requests::invalid");
    }
}

#[tokio::test]
async fn the_enrolment_routes_refuse_a_setup_code_while_a_passkey_is_enrolled() {
    let server = Server::new();
    let _authenticator = server.enrol(now()).await;
    assert!(
        server.app.issue_setup_code(now()).await.is_err(),
        "no new setup code is issued"
    );
    let answer = server
        .browser(
            Method::POST,
            "/enrol/begin",
            r#"{"code":"ANY-CODE"}"#,
            now(),
        )
        .await;
    assert_eq!(answer.status, 409, "{}", answer.body);
    assert_eq!(answer.code(), "countersign::passkeys::already_enrolled");
}

/// Builds the app with `requesters`, each an ID and a key.
fn app_with(requesters: &[(&str, &str)]) -> Result<(), countersign_server::ConfigRefused> {
    use countersign_core::memory::{DummyCredential, MemoryPasskeys, MemoryRequests};
    use countersign_core::{Limits, RequesterId};
    use countersign_server::{App, Backend, Config, Requester};
    let config = Config {
        port: 8471,
        requesters: requesters
            .iter()
            .map(|(id, key)| Requester {
                id: RequesterId((*id).to_owned()),
                label: (*id).to_owned(),
                key: secrecy::SecretString::from(*key),
            })
            .collect(),
        time_zone: jiff::tz::TimeZone::UTC,
        limits: Limits::SLICE_1,
    };
    let backend = Backend {
        requests: MemoryRequests::new(Limits::SLICE_1),
        passkeys: MemoryPasskeys::new(),
        verifier: countersign_passkey::PasskeyVerifier::for_localhost(8471).unwrap(),
        action: DummyCredential::new().unwrap(),
        credentials: vec![DummyCredential::NAME.to_owned()],
    };
    App::new(config, backend).map(drop)
}

#[test]
fn a_configuration_in_which_two_requesters_share_a_key_is_refused() {
    assert_eq!(
        app_with(&[("mac", MAC_KEY), ("other", MAC_KEY)]),
        Err(countersign_server::ConfigRefused::SharedKey {
            first: "mac".to_owned(),
            second: "other".to_owned(),
        })
    );
}

#[test]
fn a_configuration_in_which_two_requesters_share_an_id_is_refused() {
    assert_eq!(
        app_with(&[("mac", MAC_KEY), ("mac", OTHER_KEY)]),
        Err(countersign_server::ConfigRefused::SharedId {
            id: "mac".to_owned(),
        })
    );
}

#[test]
fn a_configuration_whose_requesters_differ_in_id_and_key_is_accepted() {
    assert_eq!(app_with(&[("mac", MAC_KEY), ("other", OTHER_KEY)]), Ok(()));
}
