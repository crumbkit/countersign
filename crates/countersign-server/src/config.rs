//! What an embedder tells the server: its port, its requesters and the time
//! zone of the page's times.

use countersign_core::{Limits, RequesterId};
use jiff::tz::TimeZone;
use secrecy::SecretString;

/// An enrolled requester: a program that may ask, with the key that signs
/// its calls.
#[derive(Debug)]
pub struct Requester {
    /// The requester's ID.
    pub id: RequesterId,
    /// Where the requester runs, as the page shows it: "An agent on `label`".
    pub label: String,
    /// The key that signs its calls and the server's answers to them. It
    /// never travels: a call names it by `countersign_core::proof::key_id`.
    pub key: SecretString,
}

/// The server's configuration.
#[derive(Debug)]
pub struct Config {
    /// The port of `http://localhost:<port>`, which the `Host` and `Origin`
    /// checks and every link use.
    pub port: u16,
    /// The enrolled requesters.
    pub requesters: Vec<Requester>,
    /// The time zone of the times the page shows.
    pub time_zone: TimeZone,
    /// The limits the stores apply, which the page states.
    pub limits: Limits,
}

impl Config {
    /// The origin every browser route expects: `http://localhost:<port>`.
    #[must_use]
    pub(crate) fn origin(&self) -> String {
        format!("http://localhost:{}", self.port)
    }

    /// The one `Host` that every route accepts: `localhost:<port>`.
    #[must_use]
    pub(crate) fn host(&self) -> String {
        format!("localhost:{}", self.port)
    }
}
