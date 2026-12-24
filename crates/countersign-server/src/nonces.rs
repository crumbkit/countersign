//! The nonces of proved tool calls that the server has seen lately, so a
//! replayed call is refused.
//!
//! The server accepts a call while its timestamp is within 60 seconds of
//! the server's clock, so it keeps each nonce until the call's own
//! timestamp plus 62 seconds has passed: by then no clock reading that the
//! 60-second check accepts could bring the call back. Each requester has
//! its own memory of at most 4,096 nonces, under 200 KiB. While a
//! requester's memory is full, the server refuses that requester's further
//! calls with `countersign::requests::too_many_calls` until its oldest
//! nonces expire. Other requesters are not affected.
//!
//! A nonce lives at most about 122 seconds, and about 62 when the command
//! and the server share a clock. A waiting command reads once a second, so
//! one command holds about 62 nonces, and one requester reaches 4,096 only
//! with more than 60 commands waiting at once.

use std::collections::HashMap;

use countersign_core::RequesterId;
use countersign_core::proof::NONCE_BYTES;
use jiff::Timestamp;

/// The most nonces the memory holds for one requester.
pub(crate) const MOST_NONCES_PER_REQUESTER: usize = 4096;

/// How long after a call's own timestamp the memory keeps its nonce, in
/// seconds: the 60 seconds that the timestamp check allows, and a margin
/// of 2 seconds for its rounding to whole seconds.
const KEEP_AFTER_TIMESTAMP_SECONDS: i64 = 62;

/// What the memory said of a nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Admission {
    /// The nonce was new, and the memory keeps it now.
    Fresh,
    /// The memory already holds the nonce: the call is a replay.
    Repeated,
    /// The requester's memory is full, so it kept nothing.
    Full,
}

/// The nonces each requester sent lately, with when each is forgotten.
#[derive(Debug, Default)]
pub(crate) struct Nonces {
    seen: HashMap<RequesterId, HashMap<[u8; NONCE_BYTES], Timestamp>>,
}

impl Nonces {
    /// Forgets the requester's expired nonces, then keeps `nonce`, sent
    /// with `timestamp` in seconds, when it is new and the requester's
    /// memory has room.
    pub(crate) fn admit(
        &mut self,
        requester: &RequesterId,
        nonce: [u8; NONCE_BYTES],
        timestamp: i64,
        now: Timestamp,
    ) -> Admission {
        let seen = self.seen.entry(requester.clone()).or_default();
        seen.retain(|_, forget| *forget > now);
        if seen.contains_key(&nonce) {
            return Admission::Repeated;
        }
        if seen.len() >= MOST_NONCES_PER_REQUESTER {
            return Admission::Full;
        }
        let forget = Timestamp::from_second(timestamp.saturating_add(KEEP_AFTER_TIMESTAMP_SECONDS))
            .unwrap_or(Timestamp::MAX)
            .max(now);
        seen.insert(nonce, forget);
        Admission::Fresh
    }
}

#[cfg(test)]
mod tests;
