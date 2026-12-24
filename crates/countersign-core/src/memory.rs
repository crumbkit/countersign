//! The in-memory stores of slice 1, and the dummy credential that an
//! approval releases. Everything ends when the server stops.
//!
//! Each store keeps its data under one lock. Every operation checks first
//! and then writes in one step, so a write is a conditional write on the
//! current state, and its audit entry is part of it.

use std::collections::HashMap;
use std::sync::Mutex;

use jiff::Timestamp;
use secrecy::{ExposeSecret as _, SecretString};
use subtle::ConstantTimeEq as _;

use crate::approval::VerifiedApproval;
use crate::ids::{ChallengeId, Digest, RandomError, RequestId, RequesterId, base64url, random};
use crate::limits::Limits;
use crate::lock;
use crate::release::{self, SealedRelease};
use crate::request::{AuditEntry, AuditEvent, End, NewRequest, Request};
use crate::store::{
    Action, ActionError, Challenge, CreateRefused, EnrolRefused, EnrolmentCheck, Passkeys,
    Requests, StoreError, StoredPasskey, TransitionRefused,
};
use countersign_contract::State;

/// The requests, their challenges and their audit entries, in memory.
#[derive(Debug)]
pub struct MemoryRequests {
    limits: Limits,
    data: Mutex<RequestData>,
}

/// What [`MemoryRequests`] keeps under its lock.
#[derive(Debug, Default)]
struct RequestData {
    requests: HashMap<RequestId, Request>,
    challenges: HashMap<ChallengeId, Challenge>,
    audit: Vec<AuditEntry>,
    blocks: Vec<Block>,
}

/// A refusal's block on one credential for every session of one
/// requester.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Block {
    requester: RequesterId,
    credential: String,
    until: Timestamp,
}

impl RequestData {
    fn audit(&mut self, request: &Request, event: AuditEvent, now: Timestamp) {
        self.audit.push(AuditEntry {
            request: request.id.clone(),
            digest: request.digest,
            event,
            to: request.state,
            at: now,
            passkey: request.passkey.clone(),
        });
    }

    /// The request with `id` as it stands at `now`.
    fn current(&self, id: &RequestId, now: Timestamp) -> Result<Request, TransitionRefused> {
        self.requests
            .get(id)
            .cloned()
            .map(|request| request.at(now))
            .ok_or(TransitionRefused::NotFound)
    }
}

impl MemoryRequests {
    /// An empty store that applies `limits`.
    #[must_use]
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            data: Mutex::new(RequestData::default()),
        }
    }
}

impl Requests for MemoryRequests {
    async fn create(&self, request: NewRequest, now: Timestamp) -> Result<Request, CreateRefused> {
        let id = RequestId::new().map_err(|_| StoreError::Unavailable)?;
        let mut data = lock::recovered(&self.data);
        data.blocks.retain(|block| block.until > now);
        if let Some(block) = data.blocks.iter().find(|block| {
            block.requester == request.requester && block.credential == request.credential
        }) {
            return Err(CreateRefused::Blocked { until: block.until });
        }
        let pending: Vec<&Request> = data
            .requests
            .values()
            .filter(|stored| {
                stored.asked.requester == request.requester
                    && stored.state_at(now) == State::Pending
            })
            .collect();
        if pending.len() >= self.limits.pending_per_requester {
            return Err(CreateRefused::RequesterFull);
        }
        let same_session = pending
            .iter()
            .filter(|stored| stored.asked.session == request.session)
            .count();
        if same_session >= self.limits.pending_per_session {
            return Err(CreateRefused::SessionFull);
        }
        let stored = Request::pending(id, request, now, self.limits.pending_life);
        data.audit(&stored, AuditEvent::Moved, now);
        data.requests.insert(stored.id.clone(), stored.clone());
        Ok(stored)
    }

    async fn get(&self, id: &RequestId, now: Timestamp) -> Result<Option<Request>, StoreError> {
        let data = lock::recovered(&self.data);
        Ok(data
            .requests
            .get(id)
            .cloned()
            .map(|request| request.at(now)))
    }

    async fn add_challenge(
        &self,
        challenge: Challenge,
        now: Timestamp,
    ) -> Result<(), TransitionRefused> {
        let mut data = lock::recovered(&self.data);
        let request = data.current(&challenge.request, now)?;
        if request.state != State::Pending {
            return Err(TransitionRefused::WrongState(request.state));
        }
        if request.digest != challenge.digest {
            return Err(TransitionRefused::ChallengeOtherRequest);
        }
        data.challenges.retain(|_, kept| kept.expires > now);
        data.challenges.insert(challenge.id.clone(), challenge);
        Ok(())
    }

    async fn challenge(
        &self,
        id: &ChallengeId,
        now: Timestamp,
    ) -> Result<Option<Challenge>, StoreError> {
        let data = lock::recovered(&self.data);
        Ok(data
            .challenges
            .get(id)
            .filter(|challenge| challenge.expires > now)
            .cloned())
    }

    async fn approve(
        &self,
        approval: VerifiedApproval,
        now: Timestamp,
    ) -> Result<Request, TransitionRefused> {
        let mut data = lock::recovered(&self.data);
        let challenge = data
            .challenges
            .get(approval.challenge())
            .filter(|challenge| challenge.expires > now)
            .cloned()
            .ok_or(TransitionRefused::ChallengeUnknown)?;
        if challenge.request != *approval.request() || challenge.digest != *approval.digest() {
            return Err(TransitionRefused::ChallengeOtherRequest);
        }
        let mut request = data.current(approval.request(), now)?;
        if request.digest != challenge.digest {
            return Err(TransitionRefused::ChallengeOtherRequest);
        }
        if request.state != State::Pending {
            return Err(TransitionRefused::WrongState(request.state));
        }
        request.state = State::Approved;
        request.decided = Some(now);
        request.ends = Some(now.saturating_add(request.asked.duration).unwrap_or(now));
        request.passkey = Some(approval.passkey().to_owned());
        data.challenges.remove(approval.challenge());
        data.audit(&request, AuditEvent::Moved, now);
        data.requests.insert(request.id.clone(), request.clone());
        Ok(request)
    }

    async fn finish(
        &self,
        id: &RequestId,
        end: End,
        now: Timestamp,
    ) -> Result<Request, TransitionRefused> {
        let mut data = lock::recovered(&self.data);
        let mut request = data.current(id, now)?;
        match (end, request.state) {
            (End::Denied | End::Withdrawn, State::Pending) => {}
            (End::Completed, State::Approved) if request.release.is_none() => {
                return Err(TransitionRefused::NoRelease);
            }
            (End::Completed, State::Approved) => {}
            (End::Denied | End::Withdrawn | End::Completed, state) => {
                return Err(TransitionRefused::WrongState(state));
            }
        }
        request.state = end.state();
        if end != End::Completed {
            request.decided = Some(now);
        }
        if end == End::Denied {
            data.blocks.push(Block {
                requester: request.asked.requester.clone(),
                credential: request.asked.credential.clone(),
                until: now.saturating_add(self.limits.refusal_block).unwrap_or(now),
            });
        }
        data.audit(&request, AuditEvent::Moved, now);
        data.requests.insert(request.id.clone(), request.clone());
        Ok(request)
    }

    async fn record_release(
        &self,
        id: &RequestId,
        release: SealedRelease,
        now: Timestamp,
    ) -> Result<SealedRelease, TransitionRefused> {
        let mut data = lock::recovered(&self.data);
        let mut request = data.current(id, now)?;
        if request.state != State::Approved {
            return Err(TransitionRefused::WrongState(request.state));
        }
        if let Some(kept) = request.release.clone() {
            data.audit(&request, AuditEvent::ReleasedAgain, now);
            return Ok(kept);
        }
        request.release = Some(release.clone());
        data.audit(&request, AuditEvent::Released, now);
        data.requests.insert(request.id.clone(), request);
        Ok(release)
    }

    async fn audit(&self, id: &RequestId) -> Result<Vec<AuditEntry>, StoreError> {
        let data = lock::recovered(&self.data);
        Ok(data
            .audit
            .iter()
            .filter(|entry| entry.request == *id)
            .cloned()
            .collect())
    }
}

/// The enrolled passkey, the setup code and the enrolment checks, in
/// memory.
#[derive(Debug, Default)]
pub struct MemoryPasskeys {
    data: Mutex<PasskeyData>,
}

/// What [`MemoryPasskeys`] keeps under its lock.
#[derive(Debug, Default)]
struct PasskeyData {
    passkeys: Vec<StoredPasskey>,
    setup_code: Option<(Digest, Timestamp)>,
    checks: HashMap<ChallengeId, EnrolmentCheck>,
}

impl PasskeyData {
    fn code_valid(&self, code: &Digest, now: Timestamp) -> bool {
        self.setup_code.is_some_and(|(kept, expires)| {
            bool::from(kept.bytes().ct_eq(code.bytes())) && now < expires
        })
    }
}

impl MemoryPasskeys {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl Passkeys for MemoryPasskeys {
    async fn list(&self) -> Result<Vec<StoredPasskey>, StoreError> {
        Ok(lock::recovered(&self.data).passkeys.clone())
    }

    async fn set_setup_code(&self, code: Digest, expires: Timestamp) -> Result<(), EnrolRefused> {
        let mut data = lock::recovered(&self.data);
        if !data.passkeys.is_empty() {
            return Err(EnrolRefused::AlreadyEnrolled);
        }
        data.setup_code = Some((code, expires));
        Ok(())
    }

    async fn setup_code_valid(&self, code: &Digest, now: Timestamp) -> Result<bool, StoreError> {
        Ok(lock::recovered(&self.data).code_valid(code, now))
    }

    async fn add_check(&self, check: EnrolmentCheck) -> Result<(), StoreError> {
        lock::recovered(&self.data)
            .checks
            .insert(check.id.clone(), check);
        Ok(())
    }

    async fn check(
        &self,
        id: &ChallengeId,
        now: Timestamp,
    ) -> Result<Option<EnrolmentCheck>, StoreError> {
        let data = lock::recovered(&self.data);
        Ok(data
            .checks
            .get(id)
            .filter(|check| check.expires > now)
            .cloned())
    }

    async fn enrol(
        &self,
        check: &ChallengeId,
        code: &Digest,
        passkey: StoredPasskey,
        now: Timestamp,
    ) -> Result<(), EnrolRefused> {
        let mut data = lock::recovered(&self.data);
        if !data.passkeys.is_empty() {
            return Err(EnrolRefused::AlreadyEnrolled);
        }
        if !data.code_valid(code, now) {
            return Err(EnrolRefused::SetupCode);
        }
        let belongs = data
            .checks
            .get(check)
            .is_some_and(|kept| kept.expires > now && kept.code == *code);
        if !belongs {
            return Err(EnrolRefused::Check);
        }
        data.setup_code = None;
        data.checks.clear();
        data.passkeys = vec![passkey];
        Ok(())
    }

    async fn record_use(
        &self,
        credential_id: &[u8],
        record: serde_json::Value,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let mut data = lock::recovered(&self.data);
        if let Some(passkey) = data
            .passkeys
            .iter_mut()
            .find(|passkey| passkey.credential_id == credential_id)
        {
            passkey.data = record;
            passkey.last_used = Some(now);
        }
        Ok(())
    }
}

/// The dummy credential of slice 1: 32 random bytes made when the server
/// starts, which an approval releases, encrypted to the request's key. Its
/// Debug prints a placeholder.
#[derive(Debug)]
pub struct DummyCredential {
    name: String,
    value: SecretString,
}

impl DummyCredential {
    /// The name every request for the dummy credential gives.
    pub const NAME: &str = "COUNTERSIGN_DUMMY";

    /// Makes the dummy credential's value.
    ///
    /// # Errors
    ///
    /// [`RandomError`] when the operating system gives no random bytes.
    pub fn new() -> Result<Self, RandomError> {
        Ok(Self {
            name: Self::NAME.to_owned(),
            value: SecretString::from(base64url(&random::<32>()?)),
        })
    }

    /// The credential's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The value, for a test that checks where it went.
    #[cfg(feature = "testing")]
    #[must_use]
    pub const fn value(&self) -> &SecretString {
        &self.value
    }
}

impl Action for DummyCredential {
    async fn perform(&self, request: &Request) -> Result<SealedRelease, ActionError> {
        if request.asked.credential != self.name {
            return Err(ActionError::UnknownCredential);
        }
        release::seal(
            &request.asked.public_key,
            &request.id,
            self.value.expose_secret().as_bytes(),
        )
        .map_err(|_| ActionError::Seal)
    }
}

#[cfg(test)]
mod tests;
