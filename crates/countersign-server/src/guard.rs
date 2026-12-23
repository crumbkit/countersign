//! The checks that run before a route: the `Host` header, the `Origin`
//! header and the requester key.
//!
//! The `Host` check stops DNS rebinding only. A page on another site can
//! still make a browser send a POST to localhost, so every browser route
//! that changes state also needs this server's `Origin`, and every tool
//! route refuses a request that carries any `Origin`, because the
//! countersign command sends none and a browser always sends one on a
//! cross-site POST.

use http::HeaderMap;
use http::header::{HOST, ORIGIN};
use secrecy::ExposeSecret as _;
use subtle::ConstantTimeEq as _;

use crate::config::{Config, Requester};
use countersign_contract::REQUESTER_KEY_HEADER;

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

/// The requester whose key the request carries, compared in constant time.
pub(crate) fn requester<'c>(headers: &HeaderMap, config: &'c Config) -> Option<&'c Requester> {
    let mut keys = headers.get_all(REQUESTER_KEY_HEADER).iter();
    let presented = match (keys.next(), keys.next()) {
        (Some(key), None) => key.as_bytes(),
        _ => return None,
    };
    config.requesters.iter().find(|requester| {
        let key = requester.key.expose_secret().as_bytes();
        key.len() == presented.len() && bool::from(key.ct_eq(presented))
    })
}
