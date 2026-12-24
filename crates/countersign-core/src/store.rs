//! The traits of countersign's stores and action, and the refusals they
//! return. Any store error refuses the operation.

use std::future::Future;

use jiff::Timestamp;

use crate::approval::{CheckState, VerifiedApproval};
use crate::ids::{ChallengeId, Digest, RequestId};
use crate::release::SealedRelease;
use crate::request::{AuditEntry, End, NewRequest, Request};
use countersign_contract::State;

/// A store could not be read or written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// The store did not answer, or refused the write, and wrote nothing.
    #[error("the store is unavailable")]
    Unavailable,
    /// The store failed in a way that may have written the operation, such
    /// as a lost answer after the write. The caller reads again to learn
    /// what was kept.
    #[error("the store may or may not have written the operation")]
    Unknown,
}

/// Why a store refused a new request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CreateRefused {
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The session already has as many pending requests as it may.
    #[error("the session already has the most pending requests it may have")]
    SessionFull,
    /// The requester already has as many pending requests as it may.
    #[error("the requester already has the most pending requests it may have")]
    RequesterFull,
    /// The owner refused the same credential for this requester lately,
    /// whatever session asked.
    #[error("the owner refused this credential for this requester; ask again from {until}")]
    Blocked {
        /// When the block ends.
        until: Timestamp,
    },
}

/// Why a store refused a transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TransitionRefused {
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// No request has the ID.
    #[error("no request has this ID")]
    NotFound,
    /// The request's state does not allow the transition.
    #[error("the request is {}", .0.name())]
    WrongState(State),
    /// The challenge is unknown, used or expired.
    #[error("the challenge is unknown, used or expired")]
    ChallengeUnknown,
    /// The challenge belongs to another request, or to other bytes.
    #[error("the challenge belongs to another request")]
    ChallengeOtherRequest,
    /// The request has no release to acknowledge.
    #[error("the request has no release yet")]
    NoRelease,
}

/// A passkey challenge that belongs to one request's digest. Its check
/// state stays in the store and never goes to the browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    /// The challenge's ID, which the browser sends back.
    pub id: ChallengeId,
    /// The request it belongs to.
    pub request: RequestId,
    /// The digest of that request's bytes.
    pub digest: Digest,
    /// The verifier's half-finished check.
    pub state: CheckState,
    /// When it expires.
    pub expires: Timestamp,
}

/// The requests and their passkey challenges.
pub trait Requests: Send + Sync {
    /// Stores a new pending request, unless a limit or a refusal block
    /// refuses it.
    fn create(
        &self,
        request: NewRequest,
        now: Timestamp,
    ) -> impl Future<Output = Result<Request, CreateRefused>> + Send;

    /// Returns the request with `id` as it stands at `now`.
    fn get(
        &self,
        id: &RequestId,
        now: Timestamp,
    ) -> impl Future<Output = Result<Option<Request>, StoreError>> + Send;

    /// Stores a challenge for a pending request.
    fn add_challenge(
        &self,
        challenge: Challenge,
        now: Timestamp,
    ) -> impl Future<Output = Result<(), TransitionRefused>> + Send;

    /// Returns the challenge with `id` while it is unused and unexpired.
    fn challenge(
        &self,
        id: &ChallengeId,
        now: Timestamp,
    ) -> impl Future<Output = Result<Option<Challenge>, StoreError>> + Send;

    /// Consumes the challenge, moves the request from pending to approved
    /// and writes the audit entry, in one step.
    fn approve(
        &self,
        approval: VerifiedApproval,
        now: Timestamp,
    ) -> impl Future<Output = Result<Request, TransitionRefused>> + Send;

    /// Ends the request: a refusal or a withdrawal of a pending request, or
    /// the acknowledgement of an approved request's release.
    fn finish(
        &self,
        id: &RequestId,
        end: End,
        now: Timestamp,
    ) -> impl Future<Output = Result<Request, TransitionRefused>> + Send;

    /// Keeps the release of an approved request and returns the release
    /// that the store keeps: the first one recorded. Each call writes an
    /// audit entry in the same step: released for the first, released
    /// again for every later one.
    fn record_release(
        &self,
        id: &RequestId,
        release: SealedRelease,
        now: Timestamp,
    ) -> impl Future<Output = Result<SealedRelease, TransitionRefused>> + Send;

    /// Returns the audit entries of the request, oldest first.
    fn audit(
        &self,
        id: &RequestId,
    ) -> impl Future<Output = Result<Vec<AuditEntry>, StoreError>> + Send;
}

/// An enrolled passkey's public part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPasskey {
    /// The name the page shows.
    pub name: String,
    /// The credential ID.
    pub credential_id: Vec<u8>,
    /// The verifier's record of the passkey: its public key and counter.
    pub data: serde_json::Value,
    /// When it was enrolled.
    pub added: Timestamp,
    /// When it last approved a request.
    pub last_used: Option<Timestamp>,
}

/// An enrolment that has begun and waits for the browser's passkey.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolmentCheck {
    /// The check's ID, which the browser sends back.
    pub id: ChallengeId,
    /// The digest of the setup code that began it.
    pub code: Digest,
    /// The verifier's half-finished registration.
    pub state: CheckState,
    /// When it expires.
    pub expires: Timestamp,
}

/// Why a store refused an enrolment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EnrolRefused {
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The setup code is wrong, used or expired.
    #[error("the setup code is wrong, used or expired")]
    SetupCode,
    /// The enrolment check is unknown, used, expired or began with another code.
    #[error("the enrolment check is unknown, used or expired")]
    Check,
    /// A passkey is already enrolled, so no setup code works.
    #[error("a passkey is already enrolled")]
    AlreadyEnrolled,
}

/// The enrolled passkeys, the setup code and the enrolment checks.
pub trait Passkeys: Send + Sync {
    /// Returns the enrolled passkeys.
    fn list(&self) -> impl Future<Output = Result<Vec<StoredPasskey>, StoreError>> + Send;

    /// Sets the one setup code, by its digest, until `expires`, unless a
    /// passkey is already enrolled.
    fn set_setup_code(
        &self,
        code: Digest,
        expires: Timestamp,
    ) -> impl Future<Output = Result<(), EnrolRefused>> + Send;

    /// Returns whether `code` is the unused, unexpired setup code.
    fn setup_code_valid(
        &self,
        code: &Digest,
        now: Timestamp,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Stores an enrolment check.
    fn add_check(
        &self,
        check: EnrolmentCheck,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Returns the enrolment check with `id` while it is unused and unexpired.
    fn check(
        &self,
        id: &ChallengeId,
        now: Timestamp,
    ) -> impl Future<Output = Result<Option<EnrolmentCheck>, StoreError>> + Send;

    /// Uses the setup code and the check, and stores `passkey`, in one
    /// step. It refuses while a passkey is already enrolled.
    fn enrol(
        &self,
        check: &ChallengeId,
        code: &Digest,
        passkey: StoredPasskey,
        now: Timestamp,
    ) -> impl Future<Output = Result<(), EnrolRefused>> + Send;

    /// Records that the passkey approved a request, with its new record.
    fn record_use(
        &self,
        credential_id: &[u8],
        data: serde_json::Value,
        now: Timestamp,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// The action could not be performed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ActionError {
    /// The server holds no credential of the requested name.
    #[error("the server holds no credential of this name")]
    UnknownCredential,
    /// The release could not be encrypted.
    #[error("the release could not be encrypted")]
    Seal,
}

/// What an approval releases. It is idempotent, so a retry after a crash
/// performs it again.
pub trait Action: Send + Sync {
    /// Performs the action for an approved request, and returns its
    /// release.
    fn perform(
        &self,
        request: &Request,
    ) -> impl Future<Output = Result<SealedRelease, ActionError>> + Send;
}
