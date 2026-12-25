//! What the approval page does with each code that approving can be
//! refused with.
//!
//! The page's script answers a refusal from approve/begin or
//! approve/finish in one of four ways: screen 6, screen 6b, loading the
//! page again, or the server's sentence under the Approve button. The page
//! states the first three in its HTML: a template's `data-for` lists the
//! codes of its screen, and the Approve button's `data-reloads-on` lists
//! the codes that load the page again. Any other code shows the server's
//! sentence. This test reads those lists, as the script does, and checks
//! every code the server has against one table.

use countersign_server::CODES;
use http::Method;

use super::harness::{Server, now, template_for};

/// What the page does with a refused approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shows {
    /// Screen 6: the approval was not recorded and the request still
    /// waits.
    Screen6,
    /// Screen 6b: whether the approval was recorded is not known yet.
    Screen6b,
    /// The page is loaded again and shows the request's state.
    Reload,
    /// The server's sentence under the Approve button, which works again.
    Message,
}

use Shows::{Message, Reload, Screen6, Screen6b};

/// Every code that approve/begin or approve/finish can answer, and what
/// the page shows for it at each step.
const FROM_APPROVING: &[(&str, Shows, Shows)] = &[
    ("countersign::host::refused", Message, Message),
    ("countersign::origin::refused", Message, Message),
    ("countersign::requests::too_large", Message, Message),
    ("countersign::requests::invalid", Message, Message),
    ("countersign::requests::not_found", Reload, Reload),
    ("countersign::requests::wrong_state", Reload, Reload),
    ("countersign::releases::not_ready", Message, Message),
    ("countersign::challenges::unknown", Message, Message),
    ("countersign::passkeys::none", Message, Message),
    ("countersign::passkeys::not_verified", Screen6, Screen6),
    ("countersign::store::unavailable", Screen6, Screen6),
    ("countersign::store::unknown", Screen6, Screen6b),
];

/// The codes that neither approval route answers. Should one ever reach
/// the page, it shows the server's sentence, as for any code the page does
/// not list.
const NOT_FROM_APPROVING: &[&str] = &[
    "countersign::requesters::refused",
    "countersign::requests::too_many_calls",
    "countersign::routes::not_found",
    "countersign::credentials::unknown",
    "countersign::requests::session_full",
    "countersign::requests::requester_full",
    "countersign::requests::blocked",
    "countersign::requests::hidden_text",
    "countersign::setup_codes::refused",
    "countersign::passkeys::already_enrolled",
];

/// The codes in the `data-reloads-on` of every Approve button of `page`,
/// which must all list the same codes.
fn reloads_on(page: &str) -> Vec<&str> {
    let lists: Vec<&str> = page
        .split("data-approve=")
        .skip(1)
        .map(|rest| {
            let tag = rest.split('>').next().unwrap();
            let found = tag.split_once("data-reloads-on=\"");
            assert!(found.is_some(), "an Approve button lists no reloads: {tag}");
            found.unwrap().1.split('"').next().unwrap()
        })
        .collect();
    assert_eq!(
        lists.len(),
        2,
        "screens 1 and 6 each have an Approve button"
    );
    assert_eq!(
        lists[0], lists[1],
        "both Approve buttons reload on the same codes"
    );
    lists[0].split(' ').collect()
}

/// What the script of `page` shows for `code` from `step`.
fn shows(page: &str, code: &str, step: &str) -> Shows {
    let screen = template_for(page, code).or_else(|| template_for(page, &format!("{step}:{code}")));
    match screen {
        Some(screen) if screen.contains("<div class=\"banner bad\">") => Screen6,
        Some(screen) => {
            assert!(
                screen.contains("<div class=\"banner warn\">"),
                "a template of no known screen answers {code}:\n{screen}"
            );
            Screen6b
        }
        None if reloads_on(page).contains(&code) => Reload,
        None => Message,
    }
}

#[tokio::test]
async fn every_refusal_of_an_approval_shows_screen_6_screen_6b_a_reload_or_the_servers_sentence() {
    let server = Server::new();
    let (status, _) = server.ask("s1", now()).await;
    let pending = server
        .browser(Method::GET, &format!("/r/{}", status.id), "", now())
        .await
        .body;
    let mut tabled: Vec<&str> = FROM_APPROVING
        .iter()
        .map(|(code, ..)| *code)
        .chain(NOT_FROM_APPROVING.iter().copied())
        .collect();
    let mut codes = CODES.to_vec();
    tabled.sort_unstable();
    codes.sort_unstable();
    assert_eq!(
        tabled, codes,
        "the table names each code the server has exactly once"
    );
    let unlisted = NOT_FROM_APPROVING
        .iter()
        .map(|code| (*code, Message, Message));
    for (code, begin, finish) in FROM_APPROVING.iter().copied().chain(unlisted) {
        assert_eq!(
            (
                shows(&pending, code, "begin"),
                shows(&pending, code, "finish")
            ),
            (begin, finish),
            "what the page shows for {code} from approve/begin and approve/finish"
        );
    }
}
