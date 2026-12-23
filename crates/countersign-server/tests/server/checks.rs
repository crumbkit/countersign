//! The checks that run before every route: `Host`, `Origin`, the requester
//! key, no CORS header, and the stable codes.

use countersign_contract::REQUESTER_KEY_HEADER;
use countersign_server::CODES;
use http::Method;

use super::harness::{MAC_KEY, ORIGIN, OTHER_KEY, Server, now};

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
            let headers = [
                ("host", "localhost:8471"),
                ("origin", origin),
                (REQUESTER_KEY_HEADER, MAC_KEY),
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
    for key in [
        None,
        Some("wrong"),
        Some("mac-requester-key-0123456789abcdeX"),
    ] {
        let mut headers = vec![("host", "localhost:8471")];
        if let Some(key) = key {
            headers.push((REQUESTER_KEY_HEADER, key));
        }
        let answer = server
            .send(Method::POST, "/api/requests", &headers, "{}", now())
            .await;
        assert_eq!(answer.status, 401, "key {key:?}");
        assert_eq!(answer.code(), "countersign::requesters::refused");
    }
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
    // And a setup code to enrol: the one code was used above.
    let enrol = serde_json::json!({"code": MAC_KEY});
    let answer = server
        .browser(Method::POST, "/enrol/begin", &enrol.to_string(), now())
        .await;
    assert_eq!(answer.code(), "countersign::setup_codes::refused");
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
        "countersign::setup_codes::refused",
        "a replaced code is refused"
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
