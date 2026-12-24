//! The nonces of proved tool calls that the server has seen lately, so a
//! replayed call is refused.
//!
//! A call is accepted only within 60 seconds of the server's clock, so a
//! nonce needs keeping for at most 2 minutes after it arrives. The memory
//! holds at most 4,096 nonces, under 200 KiB. While it is full, the server
//! refuses further calls with `countersign::requests::too_many_calls` until
//! the oldest nonces are 2 minutes old.

use std::collections::HashMap;

use countersign_core::proof::NONCE_BYTES;
use jiff::{SignedDuration, Timestamp};

/// The most nonces the memory holds.
pub(crate) const MOST_NONCES: usize = 4096;

/// How long the memory keeps a nonce after it arrives.
const NONCE_LIFE: SignedDuration = SignedDuration::from_mins(2);

/// What the memory said of a nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Admission {
    /// The nonce was new, and the memory keeps it now.
    Fresh,
    /// The memory already holds the nonce: the call is a replay.
    Repeated,
    /// The memory is full, so it kept nothing.
    Full,
}

/// The nonces seen in the last 2 minutes, with when each is forgotten.
#[derive(Debug, Default)]
pub(crate) struct Nonces {
    seen: HashMap<[u8; NONCE_BYTES], Timestamp>,
}

impl Nonces {
    /// Forgets the nonces older than 2 minutes, then keeps `nonce` when it
    /// is new and there is room.
    pub(crate) fn admit(&mut self, nonce: [u8; NONCE_BYTES], now: Timestamp) -> Admission {
        self.seen.retain(|_, forget| *forget > now);
        if self.seen.contains_key(&nonce) {
            return Admission::Repeated;
        }
        if self.seen.len() >= MOST_NONCES {
            return Admission::Full;
        }
        let forget = now.saturating_add(NONCE_LIFE).unwrap_or(now);
        self.seen.insert(nonce, forget);
        Admission::Fresh
    }
}

#[cfg(test)]
mod tests;
