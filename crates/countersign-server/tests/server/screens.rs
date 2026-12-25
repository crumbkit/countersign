//! Each screen of the approval page holds its signed mockup screen's
//! headings, facts and buttons, shows names and never a value, and screen
//! 3 has no "End access now" button. The mockup's Face ID reads Touch ID,
//! because slice 1 approves on the Mac.

use countersign_core::testing::later;
use http::Method;

use super::harness::{MAC_KEY, Server, now, template};

fn assert_holds(page: &str, screen: &str, parts: &[&str]) {
    for part in parts {
        assert!(
            page.contains(part),
            "screen {screen} lacks {part:?}:\n{page}"
        );
    }
}

fn assert_safe(server: &Server, page: &str) {
    assert!(
        !page.contains(&server.value),
        "a page shows the dummy value"
    );
    assert!(!page.contains(MAC_KEY), "a page shows the requester key");
    assert!(
        !page.contains("End access now"),
        "a page has an End access now button"
    );
    assert!(!page.contains("<script>"), "a page has an inline script");
}

async fn page(server: &Server, id: &str, query: &str, at: jiff::Timestamp) -> String {
    let answer = server
        .browser(Method::GET, &format!("/r/{id}{query}"), "", at)
        .await;
    assert_eq!(answer.status, 200);
    assert_eq!(answer.headers["content-type"], "text/html; charset=utf-8");
    answer.body
}

#[tokio::test]
async fn screen_1_shows_a_pending_request_with_its_claimed_purpose() {
    let server = Server::new();
    let (status, _) = server.ask("s1", now()).await;
    let shown = page(&server, &status.id, "", later(now(), 1)).await;
    assert_holds(
        &shown,
        "1",
        &[
            "<span class=\"who\">Approval request</span><span>Expires in 14 min</span>",
            "Unlock 1 secret for an agent on this Mac?",
            "Why, in the agent's words",
            "Claimed, not proven",
            "<p>Run the dummy test</p>",
            "Asked by</dt><dd>An agent on this Mac <span class=\"tag proven\">Proven</span>",
            "<span>COUNTERSIGN_DUMMY</span>",
            "Up to 2 hours, or until the agent says it has finished",
            "The page shows each secret's name only.",
            "Approve with Touch ID",
            ">Refuse</button>",
        ],
    );
    assert_safe(&server, &shown);
}

#[tokio::test]
async fn the_line_under_refuse_says_no_agent_on_this_mac_can_ask_for_this_secret_again() {
    let server = Server::new();
    let (status, _) = server.ask("s1", now()).await;
    let shown = page(&server, &status.id, "", now()).await;
    let line = "<p class=\"fine\">Refusing releases nothing. No agent on this Mac can ask for this secret again for 30 minutes.</p>";
    assert_eq!(
        shown.matches(line).count(),
        2,
        "screens 1 and 6 each have the line under Refuse:\n{shown}"
    );
    assert!(!shown.contains("The agent cannot ask"));
}

#[tokio::test]
async fn the_pending_page_shows_the_claimed_session_escaped_and_marked_claimed() {
    let server = Server::new();
    let body = serde_json::json!({
        "credential": "COUNTERSIGN_DUMMY", "purpose": "Run the dummy test", "session": "<b>night-run</b>",
        "duration_seconds": 60 * 60, "public_key": countersign_core::ids::base64url(&[1; 32]),
    })
    .to_string();
    let answer = server
        .tool(Method::POST, "/api/requests", MAC_KEY, &body, now())
        .await;
    let id = answer.json()["id"].as_str().unwrap().to_owned();
    let shown = page(&server, &id, "", now()).await;
    let fact = "<div><dt>Session, in the agent's words</dt><dd><span class=\"m\">&lt;b&gt;night-run&lt;/b&gt;</span> <span class=\"tag claimed\">Claimed</span></dd></div>";
    let asked = "<div><dt>Asked by</dt><dd>An agent on this Mac <span class=\"tag proven\">Proven</span></dd></div>";
    let screen_1 = shown.split("<template").next().unwrap();
    assert!(
        screen_1.contains(&format!("{asked}\n{fact}")),
        "screen 1 shows the session below Asked by:\n{shown}"
    );
    assert!(
        template(&shown, "countersign::passkeys::not_verified")
            .contains(&format!("{asked}\n{fact}"))
    );
    assert!(!shown.contains("<b>night-run"), "the session is escaped");
}

#[tokio::test]
async fn screen_3_shows_an_approval_and_when_access_ends_without_end_access_now() {
    let server = Server::new();
    let mut passkey = server.enrol(now()).await;
    let (status, key) = server.ask("s1", now()).await;
    server
        .approve(&status.id, &mut passkey, later(now(), 3))
        .await;
    let before = page(&server, &status.id, "", later(now(), 3)).await;
    assert_holds(&before, "3", &["can now fetch the secret"]);
    server.fetch(&status.id, &key, later(now(), 3)).await;
    let shown = page(&server, &status.id, "", later(now(), 4)).await;
    assert_holds(
        &shown,
        "3",
        &[
            "<span>Approved</span>",
            "<h3>Approved</h3>",
            "The agent on this Mac has the secret.",
            "You approved at 08:03 with your passkey for localhost.",
            "Why, in the agent's words</dt><dd>Run the dummy test</dd>",
            "Access ends</dt><dd>10:03, or earlier when the agent says it has finished",
            "You can close this page.",
        ],
    );
    assert!(!shown.contains("<button"), "screen 3 has no button");
    assert_safe(&server, &shown);
    let ended = page(&server, &status.id, "", later(now(), 200)).await;
    assert_holds(&ended, "3, ended", &["Access ended", "Ended at 10:03"]);
}

#[tokio::test]
async fn screen_4_shows_a_refusal_and_when_the_agent_can_ask_again() {
    let server = Server::new();
    let (status, _) = server.ask("s1", now()).await;
    server
        .browser(
            Method::POST,
            &format!("/r/{}/refuse", status.id),
            "",
            later(now(), 4),
        )
        .await;
    let shown = page(&server, &status.id, "", later(now(), 4)).await;
    assert_holds(
        &shown,
        "4",
        &[
            "<span>Refused</span>",
            "You refused this request",
            "Nothing was released.",
            "The agent on this Mac was told at 08:04 that you refused.",
            "Secrets it asked for",
            "It can ask for these again</dt><dd>From 08:34, in 30 minutes",
            "A refusal is final: this link stays refused.",
        ],
    );
    assert!(!shown.contains("<button"));
    assert_safe(&server, &shown);
}

#[tokio::test]
async fn screen_5_shows_an_expired_request_and_a_withdrawn_one() {
    let server = Server::new();
    let (status, _) = server.ask("s1", now()).await;
    let shown = page(&server, &status.id, "", later(now(), 16)).await;
    assert_holds(
        &shown,
        "5",
        &[
            "<span>Expired</span>",
            "This request expired",
            "Nothing was released.",
            "No one answered within 15 minutes, so the request ended at 08:15.",
            "Asked by</dt><dd>An agent on this Mac</dd>",
            "If the work still needs them, the agent has to ask again, and you get a new link.",
        ],
    );
    assert!(!shown.contains("<button"));
    assert_safe(&server, &shown);
    let (withdrawn, _) = server.ask("s2", now()).await;
    let path = format!("/api/requests/{}/withdraw", withdrawn.id);
    server
        .tool(Method::POST, &path, MAC_KEY, "", later(now(), 2))
        .await;
    let shown = page(&server, &withdrawn.id, "", later(now(), 2)).await;
    assert_holds(
        &shown,
        "5, withdrawn",
        &[
            "The agent withdrew this request",
            "The agent withdrew it at 08:02.",
        ],
    );
}

#[tokio::test]
async fn screen_3_says_the_log_records_each_time_the_server_sends_the_secret() {
    let server = Server::new();
    let mut passkey = server.enrol(now()).await;
    let (status, _) = server.ask("s1", now()).await;
    server.approve(&status.id, &mut passkey, now()).await;
    let shown = page(&server, &status.id, "", now()).await;
    assert!(
        shown.contains("<p class=\"sub\">You can close this page. The log records each time the server sends the secret to the agent.</p>"),
        "{shown}"
    );
    assert!(!shown.contains("Each use of the secret"));
}

#[tokio::test]
async fn screen_6_shows_the_purpose_the_session_and_the_duration_under_its_banner() {
    let server = Server::new();
    let (status, _) = server.ask("s1", now()).await;
    let shown = page(&server, &status.id, "", later(now(), 6)).await;
    assert_holds(&shown, "6", &["<span>Expires in 9 min</span>"]);
    let screen = template(&shown, "countersign::store::unavailable");
    assert_holds(
        screen,
        "6",
        &[
            "<div class=\"banner bad\"><b>Your approval was not recorded. Nothing was released.</b>",
            "<span data-reason=\"countersign::store::unavailable begin:countersign::store::unknown\" hidden>The server could not save your approval, so it refused it to be safe. The request is still waiting.</span>",
            "<span data-reason=\"countersign::passkeys::not_verified\" hidden>The passkey check did not pass, so the server refused your approval. The request is still waiting.</span>",
            "<span class=\"m\" data-when data-zone=\"UTC\"></span></div>",
            "<h3>Unlock 1 secret for an agent on this Mac?</h3>",
            "Claimed, not proven",
            "<p>Run the dummy test</p>",
            "Asked by</dt><dd>An agent on this Mac <span class=\"tag proven\">Proven</span>",
            "Session, in the agent's words</dt><dd><span class=\"m\">s1</span> <span class=\"tag claimed\">Claimed</span>",
            "<span>COUNTERSIGN_DUMMY</span>",
            "Up to 2 hours, or until the agent says it has finished",
            "Try again with Touch ID",
            ">Refuse</button>",
        ],
    );
    let banner = screen.find("banner bad").unwrap();
    let heading = screen.find("<h3>").unwrap();
    assert!(banner < heading, "the banner stands above the request");
    assert_safe(&server, &shown);
}

#[tokio::test]
async fn a_pending_page_with_any_failed_code_in_its_address_shows_the_pending_screen() {
    let server = Server::new();
    let (status, _) = server.ask("s1", now()).await;
    let plain = page(&server, &status.id, "", now()).await;
    for query in [
        "?failed=countersign%3A%3Astore%3A%3Aunavailable",
        "?failed=countersign::store::unknown",
        "?failed=countersign%3A%3Apasskeys%3A%3Anot_verified",
        "?failed=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
    ] {
        let shown = page(&server, &status.id, query, now()).await;
        assert_eq!(shown, plain, "the address {query} changes the page");
    }
    let script = server
        .browser(Method::GET, "/assets/countersign.js", "", now())
        .await
        .body;
    assert!(
        !script.contains("?failed="),
        "the script shows a refused approval without changing the address"
    );
}

#[tokio::test]
async fn a_purpose_with_markup_is_shown_as_text() {
    let server = Server::new();
    let body = serde_json::json!({
        "credential": "COUNTERSIGN_DUMMY", "purpose": "<img src=x onerror=alert(1)>", "session": "s1",
        "duration_seconds": 90 * 60, "public_key": countersign_core::ids::base64url(&[1; 32]),
    })
    .to_string();
    let answer = server
        .tool(Method::POST, "/api/requests", MAC_KEY, &body, now())
        .await;
    let id = answer.json()["id"].as_str().unwrap().to_owned();
    let shown = page(&server, &id, "", now()).await;
    assert!(shown.contains("&lt;img src=x onerror=alert(1)&gt;"));
    assert!(!shown.contains("<img"));
    assert!(shown.contains("Up to 1 hour 30 minutes"));
}

#[tokio::test]
async fn an_unknown_link_says_that_a_restart_forgets_requests_and_what_to_do_next() {
    let server = Server::new();
    let answer = server
        .browser(Method::GET, "/r/AAAAAAAAAAAAAAAAAAAAAA", "", now())
        .await;
    assert_eq!(answer.status, 404);
    assert_holds(
        &answer.body,
        "unknown link",
        &[
            "No request has this link",
            "a link from before a restart no longer works.",
            "<p class=\"sub\">Ask the agent to send a new request.</p>",
        ],
    );
}

#[tokio::test]
async fn the_enrolment_page_spaces_its_note_apart_from_the_passkey_button() {
    let server = Server::new();
    let shown = server.browser(Method::GET, "/enrol", "", now()).await.body;
    assert!(
        shown.contains("<p class=\"fine note\">The passkey is saved"),
        "{shown}"
    );
    let style = server
        .browser(Method::GET, "/assets/countersign.css", "", now())
        .await
        .body;
    assert!(
        style.contains(".fine.note { margin-top: 8px }"),
        "the note under the button has its own space"
    );
}

#[tokio::test]
async fn the_page_loads_only_its_own_script_and_style() {
    let server = Server::new();
    let shown = server.browser(Method::GET, "/enrol", "", now()).await.body;
    assert!(shown.contains("<script src=\"/assets/countersign.js\" defer></script>"));
    assert!(shown.contains("href=\"/assets/countersign.css\""));
    assert!(
        !shown.contains("http://") && !shown.contains("https://"),
        "the page names no other site"
    );
    let script = server
        .browser(Method::GET, "/assets/countersign.js", "", now())
        .await;
    assert_eq!(
        script.headers["content-type"],
        "text/javascript; charset=utf-8"
    );
    for storage in [
        "localStorage",
        "sessionStorage",
        "document.cookie",
        "indexedDB",
    ] {
        assert!(!script.body.contains(storage), "the script uses {storage}");
    }
}
