//! The checks that run before a route: the `Host` header, the `Origin`
//! header and the proof that a tool call carries.
//!
//! The `Host` check stops DNS rebinding only. A page on another site can
//! still make a browser send a POST to localhost, so every browser route
//! that changes state also needs this server's `Origin`, and every tool
//! route refuses a request that carries any `Origin`, because the
//! countersign command sends none and a browser always sends one on a
//! cross-site POST.

use bytes::Bytes;
use countersign_contract::{MAC_HEADER, NONCE_HEADER, REQUESTER_HEADER, TIMESTAMP_HEADER};
use countersign_core::ids::from_base64url;
use countersign_core::proof::{Call, NONCE_BYTES};
use http::HeaderMap;
use http::header::{HOST, ORIGIN};
use jiff::Timestamp;
use secrecy::ExposeSecret as _;

use crate::config::{Config, Requester};

/// Whether the request has exactly one `Host` header, and it is
/// `localhost:<port>`.
pub(crate) fn host_allowed(headers: &HeaderMap, config: &Config) -> bool {
    let mut hosts = headers.get_all(HOST).iter();
    match (hosts.next(), hosts.next()) {
        (Some(host), None) => host
            .to_str()
            .is_ok_and(|host| host.eq_ignore_ascii_case(&config.host())),
        _ => false,
    }
}

/// The `Origin` header of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Origin {
    /// No `Origin` header.
    Missing,
    /// Exactly one `Origin`, and it is this server's page.
    Ours,
    /// Any other `Origin`, `null` included.
    Other,
}

/// Reads the `Origin` header.
pub(crate) fn origin(headers: &HeaderMap, config: &Config) -> Origin {
    let mut origins = headers.get_all(ORIGIN).iter();
    match (origins.next(), origins.next()) {
        (None, _) => Origin::Missing,
        (Some(origin), None) if origin.as_bytes() == config.origin().as_bytes() => Origin::Ours,
        (Some(_), _) => Origin::Other,
    }
}

/// How far a call's timestamp may be from the server's clock, in seconds.
const MOST_SKEW_SECONDS: u64 = 60;

/// A tool call whose MAC the server checked: its requester and its nonce.
#[derive(Debug)]
pub(crate) struct Proved<'c> {
    /// The requester whose key signed the call.
    pub(crate) requester: &'c Requester,
    /// The call's nonce, which the answer's MAC covers.
    pub(crate) nonce: [u8; NONCE_BYTES],
    /// When the call says it was made, in seconds since the Unix epoch.
    pub(crate) timestamp: i64,
}

/// The one value of the header `name`, as text.
fn one<'h>(headers: &'h HeaderMap, name: &str) -> Option<&'h str> {
    let mut values = headers.get_all(name).iter();
    match (values.next(), values.next()) {
        (Some(value), None) => value.to_str().ok(),
        _ => None,
    }
}

/// The requester that signed `request`, when its MAC is right under that
/// requester's key and its timestamp is within 60 seconds of `now`. It
/// keeps nothing, so a call that fails the check uses up no nonce.
/// `key_ids` holds the name of each requester's key, in the order of
/// `config.requesters`.
pub(crate) fn proved<'c>(
    request: &http::Request<Bytes>,
    config: &'c Config,
    key_ids: &[String],
    now: Timestamp,
) -> Option<Proved<'c>> {
    let headers = request.headers();
    let named = one(headers, REQUESTER_HEADER)?;
    let nonce: [u8; NONCE_BYTES] = from_base64url(one(headers, NONCE_HEADER)?)?
        .try_into()
        .ok()?;
    let timestamp: i64 = one(headers, TIMESTAMP_HEADER)?.parse().ok()?;
    if now.as_second().abs_diff(timestamp) > MOST_SKEW_SECONDS {
        return None;
    }
    let mac = from_base64url(one(headers, MAC_HEADER)?)?;
    let requester = key_ids
        .iter()
        .position(|id| id == named)
        .and_then(|index| config.requesters.get(index))?;
    let call = Call {
        requester: named,
        method: request.method().as_str(),
        path: request
            .uri()
            .path_and_query()
            .map_or("/", |path| path.as_str()),
        nonce: &nonce,
        timestamp,
        body: request.body(),
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "BASE-24: guard.rs reads each requester key to check a call's MAC in constant time"
    )]
    let key = requester.key.expose_secret().as_bytes();
    call.verify(key, &mac).then_some(Proved {
        requester,
        nonce,
        timestamp,
    })
}
