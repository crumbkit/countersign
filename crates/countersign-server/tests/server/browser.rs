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
//!
//! The page also holds, in templates, the screens its script shows when the
//! server refuses an approval. A test reads the template for the code that
//! the server answers.

use countersign_core::testing::{Operation, later};
use http::Method;

use super::harness::{MAC_KEY, ORIGIN, Server, now, template, template_for};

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

#[tokio::test]
async fn an_approval_written_before_the_store_failed_shows_not_known_yet_and_only_reload() {
    let server = Server::new();
    let mut passkey = server.enrol(now()).await;
    let (status, _) = server.ask("s1", now()).await;
    let path = format!("/r/{}", status.id);
    let pending = server.browser(Method::GET, &path, "", now()).await.body;
    server
        .app
        .stores()
        .requests
        .fail_after_write_and_next_read(Operation::Approve);
    let answer = server.approve(&status.id, &mut passkey, now()).await;
    assert_eq!(
        answer.code(),
        "countersign::store::unknown",
        "{}",
        answer.body
    );
    let shown = template(&pending, &format!("finish:{}", answer.code()));
    for part in [
        "<div class=\"banner warn\"><b>Whether your approval was recorded is not known yet.</b>",
        "The server reported an error while saving your approval, but the save may have worked. Reload this page to see the answer.",
        "<span class=\"m\" data-when data-zone=\"UTC\"></span>",
        "Unlock 1 secret for an agent on this Mac?",
        "<p>Run the dummy test</p>",
        "Session, in the agent's words</dt><dd><span class=\"m\">s1</span>",
        "<span>COUNTERSIGN_DUMMY</span>",
        "Up to 2 hours, or until the agent says it has finished",
        "<button class=\"btn\" type=\"button\" data-reload>Reload</button>",
    ] {
        assert!(shown.contains(part), "screen 6b lacks {part:?}:\n{shown}");
    }
    assert_eq!(
        shown.matches("<button").count(),
        1,
        "Reload is the only button"
    );
    assert!(!shown.contains("Refuse"), "screen 6b has no Refuse");
    let reloaded = server.browser(Method::GET, &path, "", now()).await.body;
    assert!(
        reloaded.contains("<h3>Approved</h3>"),
        "a reload shows the saved approval:\n{reloaded}"
    );
}

#[tokio::test]
async fn a_refusal_for_a_withdrawn_request_reloads_the_page_and_shows_the_withdrawal() {
    let server = Server::new();
    let (status, _) = server.ask("s1", now()).await;
    let path = format!("/r/{}", status.id);
    let pending = server.browser(Method::GET, &path, "", now()).await.body;
    let withdraw = format!("/api/requests/{}/withdraw", status.id);
    server
        .tool(Method::POST, &withdraw, MAC_KEY, "", now())
        .await;
    let begun = server
        .browser(Method::POST, &format!("{path}/approve/begin"), "{}", now())
        .await;
    assert_eq!(begun.code(), "countersign::requests::wrong_state");
    assert!(
        template_for(&pending, "any").is_none(),
        "no template answers every refusal"
    );
    for token in [
        format!("begin:{}", begun.code()),
        begun.code(),
        "countersign::requests::not_found".to_owned(),
        "countersign::challenges::unknown".to_owned(),
        "finish:countersign::challenges::unknown".to_owned(),
    ] {
        assert!(
            template_for(&pending, &token).is_none(),
            "no template answers {token}, so the page shows neither screen 6 nor 6b for it"
        );
    }
    let reloaded = server.browser(Method::GET, &path, "", now()).await.body;
    assert!(
        reloaded.contains("The agent withdrew this request"),
        "{reloaded}"
    );
}

#[tokio::test]
async fn only_a_refusal_that_leaves_the_request_pending_shows_screen_6_or_6b() {
    let server = Server::new();
    let (status, _) = server.ask("s1", now()).await;
    let pending = server
        .browser(Method::GET, &format!("/r/{}", status.id), "", now())
        .await
        .body;
    let tokens: Vec<&str> = pending
        .split("<template data-for=\"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .collect();
    assert_eq!(
        tokens,
        [
            "countersign::store::unavailable countersign::passkeys::not_verified begin:countersign::store::unknown",
            "finish:countersign::store::unknown",
        ],
        "screen 6 answers a store that refused to save or a passkey check that did not pass, and an unknown result of starting an approval; 6b answers only an unknown result of finishing one"
    );
    let screen_6 = template(&pending, "begin:countersign::store::unknown");
    assert!(screen_6.contains(
        "<span data-reason=\"countersign::store::unavailable begin:countersign::store::unknown\" hidden>The server could not save"
    ));
}
