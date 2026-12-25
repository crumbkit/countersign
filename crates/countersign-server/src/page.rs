//! The approval page: mockup screens 1 (pending), 3 (approved), 4
//! (refused), 5 (expired) and 6 (error), and the enrolment page.
//!
//! Each screen shows names, the purpose and times, and never a value. Every
//! piece of text that a requester wrote is escaped. Screen 3 has no "End
//! access now" button, because revoking belongs to a later slice.

use std::fmt::Write as _;

use bytes::Bytes;
use countersign_core::{Request, State};
use http::{Response, StatusCode};
use http_body_util::Full;
use jiff::Timestamp;
use jiff::tz::TimeZone;

use crate::config::Config;
use crate::problem;

/// What every screen reads besides the request.
pub(crate) struct Context<'a> {
    config: &'a Config,
    now: Timestamp,
}

impl<'a> Context<'a> {
    pub(crate) const fn new(config: &'a Config, now: Timestamp) -> Self {
        Self { config, now }
    }

    fn zone(&self) -> &TimeZone {
        &self.config.time_zone
    }

    /// `time` as the page shows it: hours and minutes in the configured
    /// time zone.
    fn clock(&self, time: Timestamp) -> String {
        time.to_zoned_datetime(self.zone().clone())
            .strftime("%H:%M")
            .to_string()
    }

    /// The minutes from now to `time`, rounded up.
    fn minutes_until(&self, time: Timestamp) -> i64 {
        let seconds = time.duration_since(self.now).as_secs();
        (seconds.max(0) + 59) / 60
    }

    fn label(&self, request: &Request) -> String {
        self.config
            .requesters
            .iter()
            .find(|requester| requester.id == request.asked.requester)
            .map_or_else(
                || "an unknown requester".to_owned(),
                |requester| requester.label.clone(),
            )
    }
}

/// The words for the secrets of a request, which depend on how many it
/// holds.
pub(crate) struct Secrets {
    /// The number and the noun, such as "1 secret" or "2 secrets".
    counted: String,
    /// "the secret" or "the secrets".
    the: &'static str,
    /// "this secret" or "these secrets".
    these: &'static str,
}

impl Secrets {
    /// The words for `count` secrets.
    pub(crate) fn of(_count: usize) -> Self {
        Self {
            counted: String::new(),
            the: "",
            these: "",
        }
    }
}

/// Escapes `text` for HTML text and attribute values.
pub(crate) fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            other => escaped.push(other),
        }
    }
    escaped
}

/// An HTML answer.
pub(crate) fn html(status: StatusCode, page: &str) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(page.to_owned())));
    *response.status_mut() = status;
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("text/html; charset=utf-8"),
    );
    response
}

/// The whole document around one screen.
fn document(title: &str, bar_who: &str, bar_state: &str, body: &str) -> String {
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<meta name=\"referrer\" content=\"same-origin\">\n<title>{title}</title>\n<link rel=\"stylesheet\" href=\"/assets/countersign.css\">\n<script src=\"/assets/countersign.js\" defer></script>\n</head>\n<body>\n<main class=\"phone\">\n<div class=\"bar\"><span class=\"who\">{bar_who}</span><span>{bar_state}</span></div>\n<div class=\"body\">\n{body}</div>\n</main>\n</body>\n</html>\n",
        title = escape(title),
        bar_who = escape(bar_who),
        bar_state = escape(bar_state),
    )
}

fn names(request: &Request) -> String {
    format!(
        "<dd class=\"names\"><span>{}</span></dd>",
        escape(&request.asked.credential)
    )
}

fn duration_words(request: &Request) -> String {
    let minutes = request.asked.duration.as_mins();
    let (hours, rest) = (minutes / 60, minutes % 60);
    let plural = |count: i64, word: &str| {
        if count == 1 {
            format!("1 {word}")
        } else {
            format!("{count} {word}s")
        }
    };
    match (hours, rest) {
        (0, minutes) => plural(minutes, "minute"),
        (hours, 0) => plural(hours, "hour"),
        (hours, minutes) => format!("{} {}", plural(hours, "hour"), plural(minutes, "minute")),
    }
}

/// The buttons of screens 1 and 6, and the line under them.
fn decide(context: &Context<'_>, request: &Request, approve: &str) -> String {
    let block = context.config.limits.refusal_block.as_mins();
    format!(
        "<div class=\"end\">\n<button class=\"btn\" type=\"button\" data-approve=\"{id}\">{approve}</button>\n<form method=\"post\" action=\"/r/{id}/refuse\"><button class=\"ghost\" type=\"submit\">Refuse</button></form>\n<p class=\"fine\" data-status hidden></p>\n<p class=\"fine\">Refusing releases nothing. The agent cannot ask for this secret again for {block} minutes.</p>\n</div>\n",
        id = request.id,
    )
}

/// Screen 1: a pending request.
fn pending(context: &Context<'_>, request: &Request) -> String {
    let label = escape(&context.label(request));
    let mut body = format!(
        "<h3>Unlock 1 secret for an agent on {label}?</h3>\n<div class=\"box claim\"><div class=\"head\"><span class=\"lab\">Why, in the agent's words</span><span class=\"tag claimed\">Claimed, not proven</span></div>\n<p>{purpose}</p></div>\n<dl class=\"facts\">\n<div><dt>Asked by</dt><dd>An agent on {label} <span class=\"tag proven\">Proven</span></dd></div>\n<div><dt>Secrets</dt>{names}</div>\n<div><dt>For how long</dt><dd>Up to {duration}, or until the agent says it has finished</dd></div>\n</dl>\n<p class=\"sub\">The page shows each secret's name only. The agent receives the value, encrypted so that only it can read it.</p>\n",
        purpose = escape(&request.asked.purpose),
        names = names(request),
        duration = duration_words(request),
    );
    body.push_str(&decide(context, request, "Approve with Touch ID"));
    body
}

/// Screen 6: an approval that the server refused, while the request still
/// waits.
fn failed(context: &Context<'_>, request: &Request, code: &str) -> String {
    let label = escape(&context.label(request));
    let reason = if code == problem::UNAVAILABLE.code {
        "The server could not save your approval, so it refused it to be safe. The request is still waiting."
    } else {
        "The passkey check did not pass, so the server refused your approval. The request is still waiting."
    };
    let mut body = format!(
        "<h3>Your approval was not recorded</h3>\n<div class=\"banner bad\"><b>Nothing was released.</b><span>{reason}</span></div>\n<dl class=\"facts\">\n<div><dt>Asked by</dt><dd>An agent on {label}</dd></div>\n<div><dt>Secrets</dt>{names}</div>\n<div><dt>Error</dt><dd class=\"m\">{code} · {time}</dd></div>\n</dl>\n",
        names = names(request),
        code = escape(code.trim_start_matches("countersign::")),
        time = context.clock(context.now),
    );
    body.push_str(&decide(context, request, "Try again with Touch ID"));
    body
}

/// Screen 3: an approved request, and one whose release the agent
/// acknowledged or whose access ended.
fn approved(context: &Context<'_>, request: &Request) -> String {
    let label = escape(&context.label(request));
    let has = if request.release.is_some() || request.state == State::Completed {
        format!("The agent on {label} has the secret.")
    } else {
        format!("The agent on {label} can now fetch the secret.")
    };
    let when = request
        .decided
        .map(|time| context.clock(time))
        .unwrap_or_default();
    let passkey = escape(request.passkey.as_deref().unwrap_or("your passkey"));
    let ends = request
        .ends
        .map(|time| context.clock(time))
        .unwrap_or_default();
    let access = if request.state == State::Expired {
        format!("Ended at {ends}")
    } else {
        format!("{ends}, or earlier when the agent says it has finished")
    };
    format!(
        "<h3>Approved</h3>\n<div class=\"banner ok\"><b>{has}</b><span>You approved at {when} with {passkey}.</span></div>\n<dl class=\"facts\">\n<div><dt>Secrets</dt>{names}</div>\n<div><dt>Why, in the agent's words</dt><dd>{purpose}</dd></div>\n<div><dt>Access ends</dt><dd>{access}</dd></div>\n</dl>\n<p class=\"sub\">You can close this page. Each use of the secret is recorded in the log.</p>\n",
        names = names(request),
        purpose = escape(&request.asked.purpose),
    )
}

/// Screen 4: a refused request.
fn refused(context: &Context<'_>, request: &Request) -> String {
    let label = escape(&context.label(request));
    let decided = request.decided.unwrap_or(context.now);
    let again = decided
        .saturating_add(context.config.limits.refusal_block)
        .unwrap_or(decided);
    let wait = if again > context.now {
        format!(
            "From {}, in {} minutes",
            context.clock(again),
            context.minutes_until(again)
        )
    } else {
        "Now".to_owned()
    };
    format!(
        "<h3>You refused this request</h3>\n<div class=\"banner bad\"><b>Nothing was released.</b><span>The agent on {label} was told at {time} that you refused.</span></div>\n<dl class=\"facts\">\n<div><dt>Secrets it asked for</dt>{names}</div>\n<div><dt>It can ask for these again</dt><dd>{wait}</dd></div>\n</dl>\n<p class=\"sub\">You can close this page. A refusal is final: this link stays refused.</p>\n",
        time = context.clock(decided),
        names = names(request),
    )
}

/// Screen 5: a request that expired while pending, or that its agent
/// withdrew.
fn ended(context: &Context<'_>, request: &Request) -> String {
    let label = escape(&context.label(request));
    let (heading, line) = if request.state == State::Withdrawn {
        let when = context.clock(request.decided.unwrap_or(context.now));
        (
            "The agent withdrew this request",
            format!("The agent withdrew it at {when}."),
        )
    } else {
        let minutes = context.config.limits.pending_life.as_mins();
        let when = context.clock(request.expires);
        (
            "This request expired",
            format!("No one answered within {minutes} minutes, so the request ended at {when}."),
        )
    };
    format!(
        "<h3>{heading}</h3>\n<div class=\"banner warn\"><b>Nothing was released.</b><span>{line}</span></div>\n<dl class=\"facts\">\n<div><dt>Asked by</dt><dd>An agent on {label}</dd></div>\n<div><dt>Secrets it asked for</dt>{names}</div>\n</dl>\n<p class=\"sub\">If the work still needs them, the agent has to ask again, and you get a new link.</p>\n",
        names = names(request),
    )
}

/// The approval page of `request` at the context's time, or screen 6 when
/// `failed` names the code of an approval the server refused.
pub(crate) fn request(
    context: &Context<'_>,
    request: &Request,
    failed_code: Option<&str>,
) -> String {
    let expires = format!("Expires in {} min", context.minutes_until(request.expires));
    let (state, body) = match (request.state, failed_code) {
        (State::Pending, Some(code)) => (expires, failed(context, request, code)),
        (State::Pending, None) => (expires, pending(context, request)),
        (State::Approved | State::Completed, _) => {
            ("Approved".to_owned(), approved(context, request))
        }
        (State::Expired, _) if request.decided.is_some() => {
            ("Access ended".to_owned(), approved(context, request))
        }
        (State::Denied, _) => ("Refused".to_owned(), refused(context, request)),
        (State::Withdrawn, _) => ("Withdrawn".to_owned(), ended(context, request)),
        (State::Expired, _) => ("Expired".to_owned(), ended(context, request)),
    };
    document("Approval request", "Approval request", &state, &body)
}

/// The page of an unknown link.
pub(crate) fn not_found() -> String {
    document(
        "Approval request",
        "Approval request",
        "Not found",
        "<h3>No request has this link</h3>\n<div class=\"banner warn\"><b>Nothing was released.</b><span>The server forgets every request when it stops, so a link from before a restart no longer works.</span></div>\n<p class=\"sub\">Ask the agent to send a new request.</p>\n",
    )
}

/// The enrolment page, where the owner enters the setup code and creates
/// the passkey for `localhost`.
pub(crate) fn enrol() -> String {
    let mut body = String::new();
    let _ = write!(
        body,
        "<h3>Create the passkey that approves requests</h3>\n<p class=\"sub\">Enter the setup code that the server printed when it started. It works once, for 10 minutes.</p>\n<form class=\"facts\" data-enrol>\n<div><label for=\"code\"><dt>Setup code</dt></label><input id=\"code\" name=\"code\" class=\"m\" autocomplete=\"one-time-code\" autocapitalize=\"characters\" spellcheck=\"false\" required></div>\n<div class=\"end\"><button class=\"btn\" type=\"submit\">Create a passkey with Touch ID</button>\n<p class=\"fine\" data-status hidden></p>\n<p class=\"fine note\">The passkey is saved for the site localhost in your Passwords app, on every device that shares your iCloud Keychain, until you delete it there.</p></div>\n</form>\n"
    );
    document("Create a passkey", "Countersign", "Setup", &body)
}

#[cfg(test)]
mod tests;
