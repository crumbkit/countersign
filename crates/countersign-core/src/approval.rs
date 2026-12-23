//! The passkey verifier's trait, and [`check`], the only way to a
//! [`VerifiedApproval`].

use crate::ids::{ChallengeId, Digest, RequestId};
use crate::request::Request;
use crate::store::{Challenge, StoredPasskey};

/// A verifier's half-finished check, which stays in the server's store and
/// never goes to the browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckState(pub serde_json::Value);

/// The verifier refused a passkey response, or could not start a check.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum VerifierError {
    /// The response did not verify: a wrong signature, origin, challenge or
    /// credential.
    #[error("the passkey response did not verify")]
    Rejected,
    /// No passkey is enrolled, so no approval can begin.
    #[error("no passkey is enrolled")]
    NoPasskey,
    /// The verifier could not build a challenge or read its state.
    #[error("the verifier failed")]
    Failed,
}

/// A passkey's verified use, as the verifier reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyUse {
    /// The credential that signed.
    pub credential_id: Vec<u8>,
    /// Whether the authenticator verified the person, with Touch ID, Face
    /// ID or the device passcode.
    pub user_verified: bool,
    /// The passkey's new record, such as its signature counter.
    pub data: serde_json::Value,
}

/// A new passkey from an enrolment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewPasskey {
    /// The credential ID.
    pub credential_id: Vec<u8>,
    /// The verifier's record of the passkey.
    pub data: serde_json::Value,
}

/// A passkey verifier.
pub trait Verifier: Send + Sync {
    /// Begins an approval check that any of `passkeys` can answer. Returns
    /// the options for the browser and the state to keep.
    ///
    /// # Errors
    ///
    /// [`VerifierError::NoPasskey`] when `passkeys` is empty.
    fn begin_approval(
        &self,
        passkeys: &[StoredPasskey],
    ) -> Result<(serde_json::Value, CheckState), VerifierError>;

    /// Checks the browser's answer to an approval check.
    ///
    /// # Errors
    ///
    /// [`VerifierError::Rejected`] when the answer does not verify.
    fn finish_approval(
        &self,
        state: &CheckState,
        response: &serde_json::Value,
        passkeys: &[StoredPasskey],
    ) -> Result<PasskeyUse, VerifierError>;

    /// Begins an enrolment. Returns the options for the browser and the
    /// state to keep.
    ///
    /// # Errors
    ///
    /// [`VerifierError::Failed`] when it cannot build the options.
    fn begin_enrolment(
        &self,
        existing: &[StoredPasskey],
    ) -> Result<(serde_json::Value, CheckState), VerifierError>;

    /// Checks the browser's new passkey.
    ///
    /// # Errors
    ///
    /// [`VerifierError::Rejected`] when the answer does not verify.
    fn finish_enrolment(
        &self,
        state: &CheckState,
        response: &serde_json::Value,
    ) -> Result<NewPasskey, VerifierError>;
}

/// An approval that a passkey verified, with user verification, for one
/// challenge of one request's digest. Only [`check`] makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedApproval {
    challenge: ChallengeId,
    request: RequestId,
    digest: Digest,
    passkey: String,
}

impl VerifiedApproval {
    /// The challenge it answers.
    #[must_use]
    pub const fn challenge(&self) -> &ChallengeId {
        &self.challenge
    }

    /// The request it approves.
    #[must_use]
    pub const fn request(&self) -> &RequestId {
        &self.request
    }

    /// The digest of the request's bytes that the challenge belongs to.
    #[must_use]
    pub const fn digest(&self) -> &Digest {
        &self.digest
    }

    /// The name of the passkey that approved.
    #[must_use]
    pub fn passkey(&self) -> &str {
        &self.passkey
    }
}

/// Why an approval was refused before it reached the store.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ApprovalRefused {
    /// The verifier refused the answer.
    #[error(transparent)]
    Verifier(#[from] VerifierError),
    /// The authenticator did not verify the person.
    #[error("the passkey did not verify the person")]
    NotVerified,
    /// The challenge belongs to another request, or to other bytes.
    #[error("the challenge belongs to another request")]
    OtherRequest,
    /// No enrolled passkey has the credential that signed.
    #[error("no enrolled passkey signed the answer")]
    UnknownPasskey,
}

/// Checks `response` to `challenge` for `request` with `verifier`, and
/// returns the approval and the passkey's use.
///
/// # Errors
///
/// [`ApprovalRefused`] when the challenge belongs to another request or
/// other bytes, when the verifier refuses the answer, when the
/// authenticator did not verify the person, or when no enrolled passkey
/// signed.
pub fn check<V: Verifier + ?Sized>(
    verifier: &V,
    challenge: &Challenge,
    request: &Request,
    passkeys: &[StoredPasskey],
    response: &serde_json::Value,
) -> Result<(VerifiedApproval, PasskeyUse), ApprovalRefused> {
    if challenge.request != request.id || challenge.digest != request.digest {
        return Err(ApprovalRefused::OtherRequest);
    }
    let used = verifier.finish_approval(&challenge.state, response, passkeys)?;
    if !used.user_verified {
        return Err(ApprovalRefused::NotVerified);
    }
    let passkey = passkeys
        .iter()
        .find(|passkey| passkey.credential_id == used.credential_id)
        .ok_or(ApprovalRefused::UnknownPasskey)?;
    let approval = VerifiedApproval {
        challenge: challenge.id.clone(),
        request: request.id.clone(),
        digest: request.digest,
        passkey: passkey.name.clone(),
    };
    Ok((approval, used))
}
