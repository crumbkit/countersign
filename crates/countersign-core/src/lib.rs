//! countersign's core: the states a request moves through, the traits of
//! its stores, its passkey verifier and its action, the in-memory stores,
//! and, behind the `testing` feature, the contract suites that every store
//! passes.
//!
//! Every read takes `now`, so a request read after its time is expired even
//! when no cleanup ran. Every transition is a conditional write on the
//! current state, and its audit entry is part of the same write. A
//! [`VerifiedApproval`] comes only from [`approval::check`], so nothing can
//! approve a request without a checked passkey.
#![cfg_attr(test, allow(clippy::disallowed_methods, reason = "BASE-5: test code"))]

pub mod approval;
pub mod clock;
pub mod ids;
pub mod limits;
pub mod lock;
pub mod memory;
pub mod proof;
pub mod release;
pub mod request;
pub mod setup;
pub mod store;
#[cfg(feature = "testing")]
pub mod testing;

pub use approval::{CheckState, PasskeyUse, VerifiedApproval, Verifier, VerifierError};
pub use countersign_contract::State;
pub use ids::{ChallengeId, Digest, RandomError, RequestId, RequesterId};
pub use limits::Limits;
pub use release::{PublicKey, ReleaseKey, SealedRelease};
pub use request::{AuditEntry, AuditEvent, End, NewRequest, Request};
pub use setup::SetupCode;
pub use store::{
    Action, ActionError, Challenge, CreateRefused, EnrolRefused, EnrolmentCheck, Passkeys,
    Requests, StoreError, StoredPasskey, TransitionRefused,
};
