//! Each screen of the approval page holds its signed mockup screen's
//! headings, facts and buttons, shows names and never a value, and screen
//! 3 has no "End access now" button. The mockup's Face ID reads Touch ID,
//! because slice 1 approves on the Mac.

use countersign_core::testing::later;
use http::Method;

use super::harness::{MAC_KEY, Server, now};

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
            "Refusing releases nothing. The agent cannot ask for this secret again for 30 minutes.",
        ],
    );
    assert_safe(&server, &shown);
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
async fn screen_6_shows_an_approval_that_was_not_recorded() {
    let server = Server::new();
    let (status, _) = server.ask("s1", now()).await;
    let shown = page(
        &server,
        &status.id,
        "?failed=countersign%3A%3Astore%3A%3Aunavailable",
        later(now(), 6),
    )
    .await;
    assert_holds(
        &shown,
        "6",
        &[
            "Expires in 9 min",
            "Your approval was not recorded",
            "Nothing was released.",
            "The server could not save your approval, so it refused it to be safe. The request is still waiting.",
            "Error</dt><dd class=\"m\">store::unavailable · 08:06</dd>",
            "Try again with Touch ID",
            ">Refuse</button>",
        ],
    );
    assert_safe(&server, &shown);
    let made_up = page(
        &server,
        &status.id,
        "?failed=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
        now(),
    )
    .await;
    assert!(
        made_up.contains("Unlock 1 secret"),
        "an undeclared code shows screen 1"
    );
    assert!(!made_up.contains("alert(1)"));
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
