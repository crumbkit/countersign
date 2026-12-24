//! A request, the events that end it, and its audit entries.

use jiff::{SignedDuration, Timestamp};

use crate::ids::{Digest, RequestId, RequesterId};
use crate::release::{PublicKey, SealedRelease};
use countersign_contract::State;

/// A request that a store has not yet accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewRequest {
    /// The exact bytes that the requester sent, which the digest covers.
    pub bytes: Vec<u8>,
    /// The enrolled requester that sent it.
    pub requester: RequesterId,
    /// The agent session it claims to come from.
    pub session: String,
    /// The credential's name.
    pub credential: String,
    /// Why the agent asks, in its own words.
    pub purpose: String,
    /// How long the approval lasts once given.
    pub duration: SignedDuration,
    /// The key that a release is encrypted to.
    pub public_key: PublicKey,
}

/// A stored request.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Request {
    /// The request's unguessable ID.
    pub id: RequestId,
    /// The SHA-256 digest of the bytes the requester sent.
    pub digest: Digest,
    /// What the requester asked for.
    pub asked: NewRequest,
    /// The state the store holds. [`Request::at`] gives the state at a time.
    pub state: State,
    /// When the store accepted it.
    pub created: Timestamp,
    /// When it expires while pending.
    pub expires: Timestamp,
    /// When the owner approved or refused it, or the requester withdrew it.
    pub decided: Option<Timestamp>,
    /// When an approval's access ends.
    pub ends: Option<Timestamp>,
    /// The name of the passkey that approved it.
    pub passkey: Option<String>,
    /// The encrypted release, kept for sending again until acknowledged.
    pub release: Option<SealedRelease>,
}

impl Request {
    /// Returns a pending request made from `asked` at `now`, which expires
    /// `life` later.
    #[must_use]
    pub fn pending(id: RequestId, asked: NewRequest, now: Timestamp, life: SignedDuration) -> Self {
        Self {
            id,
            digest: Digest::of(&asked.bytes),
            asked,
            state: State::Pending,
            created: now,
            expires: now.saturating_add(life).unwrap_or(now),
            decided: None,
            ends: None,
            passkey: None,
            release: None,
        }
    }

    /// The request's state at `now`: a pending request past its expiry,
    /// and an approved one past its end, are expired.
    #[must_use]
    pub fn state_at(&self, now: Timestamp) -> State {
        match self.state {
            State::Pending if now >= self.expires => State::Expired,
            State::Approved if self.ends.is_some_and(|ends| now >= ends) => State::Expired,
            State::Pending
            | State::Approved
            | State::Denied
            | State::Expired
            | State::Withdrawn
            | State::Completed => self.state,
        }
    }

    /// The request as it stands at `now`, with [`Request::state_at`] as
    /// its state.
    #[must_use]
    pub fn at(mut self, now: Timestamp) -> Self {
        self.state = self.state_at(now);
        self
    }
}

/// An event that ends a request without a passkey.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The owner refused it while it was pending.
    Denied,
    /// The requester withdrew it while it was pending.
    Withdrawn,
    /// The requester acknowledged its release.
    Completed,
}

impl End {
    /// The state that the event moves a request to.
    #[must_use]
    pub const fn state(self) -> State {
        match self {
            Self::Denied => State::Denied,
            Self::Withdrawn => State::Withdrawn,
            Self::Completed => State::Completed,
        }
    }
}

/// What an audit entry records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditEvent {
    /// The request moved to the entry's state.
    Moved,
    /// The request's release was sent for the first time.
    Released,
    /// The request's kept release was sent again.
    ReleasedAgain,
}

/// One transition or release of a request, written in the same step as
/// it. It holds no value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    /// The request.
    pub request: RequestId,
    /// The digest of its bytes.
    pub digest: Digest,
    /// What happened.
    pub event: AuditEvent,
    /// The state the request moved to, or the state it was in when its
    /// release was sent.
    pub to: State,
    /// When.
    pub at: Timestamp,
    /// The passkey that approved it, for an approval.
    pub passkey: Option<String>,
}
