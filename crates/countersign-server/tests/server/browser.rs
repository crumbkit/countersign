//! The page's Refuse control sends the `Origin` that a browser sends, and
//! the server accepts it.
//!
//! The other tests set this server's `Origin` by hand. A browser decides the
//! header itself, by the Fetch standard's step "append a request `Origin`
//! header": a POST that is not in cors mode, such as a plain form
//! submission, carries `Origin: null` when the page's referrer policy is
//! `no-referrer`. This test reads the referrer policy that the page states,
//! in its header and its `<meta>` tag, and the way its Refuse control
//! submits, works out the `Origin` from them, and sends Refuse with it. No
//! real browser runs here.

use countersign_core::testing::later;
use http::Method;

use super::harness::{ORIGIN, Server, now};

/// How the page sends a request, as the Fetch standard names a request's
/// mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// A form submission, which navigates the page.
    Navigate,
    /// A fetch() call from the page's script.
    Cors,
}

/// The `Origin` header a browser sends with a POST from this server's page
/// to this server, by the Fetch standard. Every policy but `no-referrer`
/// keeps the real origin for a same-origin POST over http; the
/// `strict-origin` policies send `null` only from https to http.
fn origin_sent(mode: Mode, policy: &str) -> &'static str {
    match (mode, policy) {
        (Mode::Navigate, "no-referrer") => "null",
        _ => ORIGIN,
    }
}

/// The referrer policy of a page: its `<meta name="referrer">` tag when it
/// has one, which replaces the header's policy, otherwise the last policy
/// the header names.
fn referrer_policy(header: Option<&str>, page: &str) -> String {
    let meta = page
        .split("<meta name=\"referrer\" content=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next());
    let header = header.and_then(|header| header.rsplit(',').next());
    meta.or(header).unwrap_or_default().trim().to_owned()
}

/// How the page submits its Refuse control for request `id`.
fn refuse_mode(page: &str, id: &str) -> Mode {
    let form = format!("<form method=\"post\" action=\"/r/{id}/refuse\">");
    if page.contains(&form) {
        Mode::Navigate
    } else {
        assert!(
            page.contains(&format!("data-refuse=\"{id}\"")),
            "the page has no Refuse control for {id}:\n{page}"
        );
        Mode::Cors
    }
}

#[tokio::test]
async fn the_refuse_control_sends_an_origin_that_the_server_accepts() {
    let server = Server::new();
    let (status, _) = server.ask("s1", now()).await;
    let page = server
        .send(
            Method::GET,
            &format!("/r/{}", status.id),
            &[("host", "localhost:8471")],
            "",
            later(now(), 1),
        )
        .await;
    assert_eq!(page.status, 200);
    let header = page
        .headers
        .get("referrer-policy")
        .and_then(|value| value.to_str().ok());
    let policy = referrer_policy(header, &page.body);
    assert_eq!(
        header.map(str::trim),
        Some(policy.as_str()),
        "the header and the <meta> tag state one policy"
    );
    let origin = origin_sent(refuse_mode(&page.body, &status.id), &policy);
    let refused = server
        .send(
            Method::POST,
            &format!("/r/{}/refuse", status.id),
            &[("host", "localhost:8471"), ("origin", origin)],
            "",
            later(now(), 2),
        )
        .await;
    assert_eq!(
        refused.status, 303,
        "Refuse sent with Origin {origin} under referrer policy {policy}: {}",
        refused.body
    );
    let shown = server
        .browser(
            Method::GET,
            &format!("/r/{}", status.id),
            "",
            later(now(), 2),
        )
        .await;
    assert!(
        shown.body.contains("You refused this request"),
        "{}",
        shown.body
    );
}

#[tokio::test]
async fn a_refuse_with_a_null_origin_is_still_refused() {
    let server = Server::new();
    let (status, _) = server.ask("s1", now()).await;
    let answer = server
        .send(
            Method::POST,
            &format!("/r/{}/refuse", status.id),
            &[("host", "localhost:8471"), ("origin", "null")],
            "",
            now(),
        )
        .await;
    assert_eq!(answer.status, 403);
    assert_eq!(answer.code(), "countersign::origin::refused");
}
