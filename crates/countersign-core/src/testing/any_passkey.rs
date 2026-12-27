//! A verifier that needs no passkey, for the tests of the stores and the
//! server.

use std::sync::atomic::{AtomicBool, Ordering};

use crate::approval::{CheckState, NewPasskey, PasskeyUse, Verifier, VerifierError};
use crate::store::StoredPasskey;

/// A verifier that accepts any answer as coming from
/// [`passkey`](super::passkey), with user verification unless it was made
/// with [`AnyPasskey::without_user`].
#[derive(Debug, Default)]
#[expect(
    clippy::disallowed_types,
    reason = "LIB-8: each verifier owns its flags, which are not global state"
)]
pub struct AnyPasskey {
    unverified: AtomicBool,
    refuses: AtomicBool,
}

impl AnyPasskey {
    /// A verifier whose passkey does not verify the person.
    #[must_use]
    #[expect(
        clippy::disallowed_types,
        reason = "LIB-8: each verifier owns its flags, which are not global state"
    )]
    pub fn without_user() -> Self {
        Self {
            unverified: AtomicBool::new(true),
            refuses: AtomicBool::new(false),
        }
    }

    /// From now on, refuses every answer, as a broken verifier would.
    pub fn refuse_all(&self) {
        self.refuses.store(true, Ordering::SeqCst);
    }
}

impl Verifier for AnyPasskey {
    fn begin_approval(
        &self,
        passkeys: &[StoredPasskey],
    ) -> Result<(serde_json::Value, CheckState), VerifierError> {
        if passkeys.is_empty() {
            return Err(VerifierError::NoPasskey);
        }
        Ok((
            serde_json::json!({"publicKey": {"challenge": "test"}}),
            CheckState(serde_json::json!({"test": true})),
        ))
    }

    fn finish_approval(
        &self,
        _state: &CheckState,
        _response: &serde_json::Value,
        _passkeys: &[StoredPasskey],
    ) -> Result<PasskeyUse, VerifierError> {
        if self.refuses.load(Ordering::SeqCst) {
            return Err(VerifierError::Rejected);
        }
        Ok(PasskeyUse {
            credential_id: vec![1, 2, 3],
            user_verified: !self.unverified.load(Ordering::SeqCst),
            data: serde_json::json!({"counter": 1}),
        })
    }

    fn begin_enrolment(
        &self,
        _existing: &[StoredPasskey],
    ) -> Result<(serde_json::Value, CheckState), VerifierError> {
        Ok((
            serde_json::json!({"publicKey": {"challenge": "test"}}),
            CheckState(serde_json::json!({"test": true})),
        ))
    }

    fn finish_enrolment(
        &self,
        _state: &CheckState,
        _response: &serde_json::Value,
    ) -> Result<NewPasskey, VerifierError> {
        if self.refuses.load(Ordering::SeqCst) {
            return Err(VerifierError::Rejected);
        }
        Ok(NewPasskey {
            credential_id: vec![1, 2, 3],
            data: serde_json::json!({"counter": 0}),
        })
    }
}
