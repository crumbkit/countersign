//! The contract suites that every store passes, a store wrapper that fails
//! at a chosen operation, and a verifier that needs no passkey. Only tests
//! turn on the `testing` feature.
//!
//! A store's tests call [`requests_contract`] and [`passkeys_contract`]
//! with a function that makes an empty store. Each suite panics, naming
//! the case, at the first case the store fails.

#![expect(
    clippy::panic,
    reason = "a contract suite fails the calling test by panicking with the case's name"
)]

use std::future::Future;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use jiff::{SignedDuration, Timestamp};

use crate::approval::{
    self, ApprovalRefused, CheckState, NewPasskey, PasskeyUse, VerifiedApproval, Verifier,
    VerifierError,
};
use crate::ids::{ChallengeId, Digest, RequestId, RequesterId};
use crate::lock;
use crate::release::{PublicKey, SealedRelease};
use crate::request::{AuditEntry, AuditEvent, End, NewRequest, Request};
use crate::store::{
    Challenge, CreateRefused, EnrolRefused, EnrolmentCheck, Passkeys, Requests, StoreError,
    StoredPasskey, TransitionRefused,
};
use countersign_contract::State;

/// The time the suites start at.
#[must_use]
pub fn start() -> Timestamp {
    Timestamp::from_second(1_800_000_000).unwrap_or(Timestamp::UNIX_EPOCH)
}

/// Returns `time` moved on by `minutes`.
#[must_use]
pub fn later(time: Timestamp, minutes: i64) -> Timestamp {
    time.saturating_add(SignedDuration::from_mins(minutes))
        .unwrap_or(time)
}

/// A new request from `requester` in `session` for `credential`.
#[must_use]
pub fn asked(requester: &str, session: &str, credential: &str) -> NewRequest {
    NewRequest {
        bytes: format!("{requester} {session} {credential}").into_bytes(),
        requester: RequesterId(requester.to_owned()),
        session: session.to_owned(),
        credential: credential.to_owned(),
        purpose: "Run the dummy test".to_owned(),
        duration: SignedDuration::from_hours(2),
        public_key: PublicKey([9; 32]),
    }
}

/// The one passkey that [`AnyPasskey`] answers for.
#[must_use]
pub fn passkey(now: Timestamp) -> StoredPasskey {
    StoredPasskey {
        name: "test passkey".to_owned(),
        credential_id: vec![1, 2, 3],
        data: serde_json::json!({"counter": 0}),
        added: now,
        last_used: None,
    }
}

/// A verifier that accepts any answer as coming from [`passkey`], with
/// user verification unless it was made with [`AnyPasskey::without_user`].
#[derive(Debug, Default)]
pub struct AnyPasskey {
    unverified: AtomicBool,
    refuses: AtomicBool,
}

impl AnyPasskey {
    /// A verifier whose passkey does not verify the person.
    #[must_use]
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

/// A challenge for `request` that lasts five minutes from `now`.
///
/// # Panics
///
/// When the operating system gives no random bytes.
#[must_use]
pub fn challenge_for(request: &Request, now: Timestamp) -> Challenge {
    Challenge {
        id: ChallengeId::new().unwrap_or_else(|_| panic!("no random bytes")),
        request: request.id.clone(),
        digest: request.digest,
        state: CheckState(serde_json::json!({"test": true})),
        expires: later(now, 5),
    }
}

/// Stores a challenge for `request` and returns an approval of it that
/// [`AnyPasskey`] verified.
///
/// # Panics
///
/// When the store refuses the challenge or the check refuses the approval.
pub async fn approval_of<R: Requests>(
    store: &R,
    request: &Request,
    now: Timestamp,
) -> VerifiedApproval {
    let challenge = challenge_for(request, now);
    store
        .add_challenge(challenge.clone(), now)
        .await
        .unwrap_or_else(|refused| panic!("the store refused a challenge: {refused}"));
    let (approval, _) = approval::check(
        &AnyPasskey::default(),
        &challenge,
        request,
        &[passkey(now)],
        &serde_json::json!({}),
    )
    .unwrap_or_else(|refused| panic!("the check refused an approval: {refused}"));
    approval
}

async fn created<R: Requests>(store: &R, asked: NewRequest, now: Timestamp) -> Request {
    store
        .create(asked, now)
        .await
        .unwrap_or_else(|refused| panic!("the store refused a request: {refused}"))
}

async fn state_of<R: Requests>(store: &R, id: &RequestId, now: Timestamp) -> State {
    store
        .get(id, now)
        .await
        .ok()
        .flatten()
        .map_or(State::Expired, |request| request.state)
}

/// Runs every case of the requests contract on stores that `make` makes,
/// each empty and with [`Limits::SLICE_1`](crate::limits::Limits::SLICE_1).
///
/// # Panics
///
/// At the first case the store fails, naming it.
pub async fn requests_contract<R, F>(make: F)
where
    R: Requests,
    F: Fn() -> R,
{
    a_created_request_is_pending_and_reads_back(&make()).await;
    a_pending_request_read_after_15_minutes_is_expired(&make()).await;
    an_approval_moves_a_pending_request_to_approved(&make()).await;
    a_used_challenge_is_refused(&make()).await;
    an_expired_challenge_is_refused(&make()).await;
    a_challenge_for_one_request_does_not_approve_another(&make()).await;
    a_final_request_cannot_be_approved(&make()).await;
    a_fourth_pending_request_for_one_session_is_refused(&make()).await;
    the_twenty_first_pending_request_of_one_requester_is_refused(&make()).await;
    a_requester_with_twenty_pending_requests_does_not_block_another(&make()).await;
    a_refusal_blocks_the_same_credential_for_every_session_for_30_minutes(&make()).await;
    the_first_release_is_kept_and_acknowledged(&make()).await;
    every_transition_has_its_audit_entry(&make()).await;
    every_release_and_resend_has_its_audit_entry(&make()).await;
}

async fn a_created_request_is_pending_and_reads_back<R: Requests>(store: &R) {
    let now = start();
    let request = created(store, asked("mac", "s1", "COUNTERSIGN_DUMMY"), now).await;
    assert_eq!(request.state, State::Pending, "a new request is pending");
    assert_eq!(request.digest, Digest::of(&request.asked.bytes));
    let read = store.get(&request.id, now).await;
    assert_eq!(read, Ok(Some(request)), "a request reads back as stored");
    let unknown = RequestId::new().unwrap_or_else(|_| panic!("no random bytes"));
    assert_eq!(
        store.get(&unknown, now).await,
        Ok(None),
        "an unknown ID reads as none"
    );
}

async fn a_pending_request_read_after_15_minutes_is_expired<R: Requests>(store: &R) {
    let now = start();
    let request = created(store, asked("mac", "s1", "COUNTERSIGN_DUMMY"), now).await;
    assert_eq!(
        state_of(store, &request.id, later(now, 14)).await,
        State::Pending
    );
    assert_eq!(
        state_of(store, &request.id, later(now, 15)).await,
        State::Expired,
        "a pending request read after 15 minutes is expired"
    );
}

async fn an_approval_moves_a_pending_request_to_approved<R: Requests>(store: &R) {
    let now = start();
    let request = created(store, asked("mac", "s1", "COUNTERSIGN_DUMMY"), now).await;
    let approval = approval_of(store, &request, now).await;
    let approved = store.approve(approval, later(now, 1)).await;
    let approved = approved.unwrap_or_else(|refused| panic!("the approval was refused: {refused}"));
    assert_eq!(approved.state, State::Approved);
    assert_eq!(
        approved.ends,
        Some(later(now, 121)),
        "access ends after the duration"
    );
    assert_eq!(
        state_of(store, &request.id, later(now, 121)).await,
        State::Expired,
        "an approval read after its duration is expired"
    );
}

async fn a_used_challenge_is_refused<R: Requests>(store: &R) {
    let now = start();
    let request = created(store, asked("mac", "s1", "COUNTERSIGN_DUMMY"), now).await;
    let approval = approval_of(store, &request, now).await;
    assert!(store.approve(approval.clone(), now).await.is_ok());
    assert_eq!(
        store.approve(approval.clone(), now).await,
        Err(TransitionRefused::ChallengeUnknown),
        "a used challenge is refused"
    );
    assert_eq!(store.challenge(approval.challenge(), now).await, Ok(None));
}

async fn an_expired_challenge_is_refused<R: Requests>(store: &R) {
    let now = start();
    let request = created(store, asked("mac", "s1", "COUNTERSIGN_DUMMY"), now).await;
    let approval = approval_of(store, &request, now).await;
    assert_eq!(
        store.challenge(approval.challenge(), later(now, 5)).await,
        Ok(None)
    );
    assert_eq!(
        store.approve(approval, later(now, 5)).await,
        Err(TransitionRefused::ChallengeUnknown),
        "a challenge five minutes old is refused"
    );
    assert_eq!(
        state_of(store, &request.id, later(now, 5)).await,
        State::Pending
    );
}

async fn a_challenge_for_one_request_does_not_approve_another<R: Requests>(store: &R) {
    let now = start();
    let first = created(store, asked("mac", "s1", "COUNTERSIGN_DUMMY"), now).await;
    let second = created(store, asked("mac", "s2", "COUNTERSIGN_DUMMY"), now).await;
    let challenge = challenge_for(&first, now);
    assert!(store.add_challenge(challenge.clone(), now).await.is_ok());
    let refused = approval::check(
        &AnyPasskey::default(),
        &challenge,
        &second,
        &[passkey(now)],
        &serde_json::json!({}),
    );
    assert_eq!(
        refused.err(),
        Some(ApprovalRefused::OtherRequest),
        "the check refuses a challenge for another request"
    );
    assert_eq!(state_of(store, &second.id, now).await, State::Pending);
}

async fn a_final_request_cannot_be_approved<R: Requests>(store: &R) {
    let now = start();
    for end in [End::Denied, End::Withdrawn] {
        let credential = format!("{end:?}");
        let request = created(store, asked("mac", "s1", &credential), now).await;
        let approval = approval_of(store, &request, now).await;
        assert!(store.finish(&request.id, end, now).await.is_ok());
        assert_eq!(
            store.approve(approval, now).await,
            Err(TransitionRefused::WrongState(end.state())),
            "a {} request cannot be approved",
            end.state().name()
        );
    }
    let request = created(store, asked("mac", "late", "LATE"), now).await;
    let approval = approval_of(store, &request, later(now, 14)).await;
    assert_eq!(
        store.approve(approval, later(now, 15)).await,
        Err(TransitionRefused::WrongState(State::Expired)),
        "an expired request cannot be approved"
    );
}

async fn a_fourth_pending_request_for_one_session_is_refused<R: Requests>(store: &R) {
    let now = start();
    for _ in 0..3 {
        created(store, asked("mac", "s1", "COUNTERSIGN_DUMMY"), now).await;
    }
    assert_eq!(
        store
            .create(asked("mac", "s1", "COUNTERSIGN_DUMMY"), now)
            .await
            .err(),
        Some(CreateRefused::SessionFull),
        "a fourth pending request for one session is refused"
    );
    assert!(
        store
            .create(asked("mac", "s2", "COUNTERSIGN_DUMMY"), now)
            .await
            .is_ok()
    );
    assert!(
        store
            .create(asked("mac", "s1", "COUNTERSIGN_DUMMY"), later(now, 15))
            .await
            .is_ok(),
        "expired requests do not count"
    );
}

async fn the_twenty_first_pending_request_of_one_requester_is_refused<R: Requests>(store: &R) {
    let now = start();
    for index in 0..20 {
        let session = format!("s{index}");
        created(store, asked("mac", &session, "COUNTERSIGN_DUMMY"), now).await;
    }
    assert_eq!(
        store
            .create(asked("mac", "s99", "COUNTERSIGN_DUMMY"), now)
            .await
            .err(),
        Some(CreateRefused::RequesterFull),
        "the twenty-first pending request of one requester is refused"
    );
}

async fn a_requester_with_twenty_pending_requests_does_not_block_another<R: Requests>(store: &R) {
    let now = start();
    for index in 0..20 {
        let session = format!("s{index}");
        created(store, asked("mac", &session, "COUNTERSIGN_DUMMY"), now).await;
    }
    assert!(
        store
            .create(asked("github", "s1", "COUNTERSIGN_DUMMY"), now)
            .await
            .is_ok(),
        "a requester with twenty pending requests does not block another"
    );
}

async fn a_refusal_blocks_the_same_credential_for_every_session_for_30_minutes<R: Requests>(
    store: &R,
) {
    let now = start();
    let request = created(store, asked("mac", "s1", "COUNTERSIGN_DUMMY"), now).await;
    assert!(store.finish(&request.id, End::Denied, now).await.is_ok());
    let until = later(now, 30);
    for session in ["s1", "s2"] {
        assert_eq!(
            store
                .create(asked("mac", session, "COUNTERSIGN_DUMMY"), later(now, 29))
                .await
                .err(),
            Some(CreateRefused::Blocked { until }),
            "a request from session {session} within 30 minutes of a refusal is refused"
        );
    }
    assert!(store.create(asked("mac", "s1", "OTHER"), now).await.is_ok());
    assert!(
        store
            .create(asked("github", "s1", "COUNTERSIGN_DUMMY"), now)
            .await
            .is_ok(),
        "a refusal blocks only the requester it was made for"
    );
    assert!(
        store
            .create(asked("mac", "s2", "COUNTERSIGN_DUMMY"), until)
            .await
            .is_ok()
    );
}

async fn the_first_release_is_kept_and_acknowledged<R: Requests>(store: &R) {
    let now = start();
    let request = created(store, asked("mac", "s1", "COUNTERSIGN_DUMMY"), now).await;
    let first = SealedRelease {
        encapsulated_key: vec![1],
        ciphertext: vec![2],
    };
    assert_eq!(
        store.record_release(&request.id, first.clone(), now).await,
        Err(TransitionRefused::WrongState(State::Pending)),
        "a pending request has no release"
    );
    assert_eq!(
        store.finish(&request.id, End::Completed, now).await.err(),
        Some(TransitionRefused::WrongState(State::Pending))
    );
    let approval = approval_of(store, &request, now).await;
    assert!(store.approve(approval, now).await.is_ok());
    assert_eq!(
        store.finish(&request.id, End::Completed, now).await.err(),
        Some(TransitionRefused::NoRelease),
        "nothing is acknowledged before a release"
    );
    assert_eq!(
        store.record_release(&request.id, first.clone(), now).await,
        Ok(first.clone())
    );
    let second = SealedRelease {
        encapsulated_key: vec![3],
        ciphertext: vec![4],
    };
    assert_eq!(
        store.record_release(&request.id, second, now).await,
        Ok(first),
        "the first release is kept and sent again"
    );
    let done = store.finish(&request.id, End::Completed, now).await;
    assert_eq!(done.map(|request| request.state), Ok(State::Completed));
    assert_eq!(state_of(store, &request.id, now).await, State::Completed);
}

async fn every_transition_has_its_audit_entry<R: Requests>(store: &R) {
    let now = start();
    let request = created(store, asked("mac", "s1", "COUNTERSIGN_DUMMY"), now).await;
    let approval = approval_of(store, &request, now).await;
    assert!(store.approve(approval, now).await.is_ok());
    let entries = store.audit(&request.id).await.unwrap_or_default();
    let states: Vec<State> = entries.iter().map(|entry| entry.to).collect();
    assert_eq!(states, vec![State::Pending, State::Approved]);
    let last = entries.last().cloned();
    assert_eq!(
        last,
        Some(AuditEntry {
            request: request.id.clone(),
            digest: request.digest,
            event: AuditEvent::Moved,
            to: State::Approved,
            at: now,
            passkey: Some("test passkey".to_owned()),
        })
    );
}

async fn every_release_and_resend_has_its_audit_entry<R: Requests>(store: &R) {
    let now = start();
    let request = created(store, asked("mac", "s1", "COUNTERSIGN_DUMMY"), now).await;
    let approval = approval_of(store, &request, now).await;
    assert!(store.approve(approval, now).await.is_ok());
    let release = SealedRelease {
        encapsulated_key: vec![1],
        ciphertext: vec![2],
    };
    for _ in 0..3 {
        assert!(
            store
                .record_release(&request.id, release.clone(), later(now, 1))
                .await
                .is_ok()
        );
    }
    let events: Vec<(AuditEvent, State)> = store
        .audit(&request.id)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|entry| (entry.event, entry.to))
        .collect();
    assert_eq!(
        events,
        vec![
            (AuditEvent::Moved, State::Pending),
            (AuditEvent::Moved, State::Approved),
            (AuditEvent::Released, State::Approved),
            (AuditEvent::ReleasedAgain, State::Approved),
            (AuditEvent::ReleasedAgain, State::Approved),
        ],
        "the first release and each resend have their audit entry"
    );
}

/// Runs the cases that need two tasks at once: two approvals of one request
/// produce one transition. `make` makes an empty store.
///
/// # Panics
///
/// When both approvals succeed, or neither does.
#[expect(
    clippy::disallowed_methods,
    reason = "SVC-1: the suite joins both tasks it spawns before the next round"
)]
pub async fn simultaneous_approvals<R, F>(make: F)
where
    R: Requests + 'static,
    F: Fn() -> R,
{
    for _ in 0..50 {
        let store = std::sync::Arc::new(make());
        let now = start();
        let request = created(store.as_ref(), asked("mac", "s1", "COUNTERSIGN_DUMMY"), now).await;
        let one = approval_of(store.as_ref(), &request, now).await;
        let two = approval_of(store.as_ref(), &request, now).await;
        let (left, right) = (store.clone(), store.clone());
        let (first, second) = tokio::join!(
            tokio::spawn(async move { left.approve(one, now).await }),
            tokio::spawn(async move { right.approve(two, now).await }),
        );
        let wins = [first, second]
            .into_iter()
            .filter(|result| matches!(result, Ok(Ok(_))))
            .count();
        assert_eq!(wins, 1, "two simultaneous approvals produce one transition");
        let entries = store.audit(&request.id).await.unwrap_or_default();
        assert_eq!(entries.len(), 2, "one approval is audited");
    }
}

/// Runs every case of the passkeys contract on stores that `make` makes.
///
/// # Panics
///
/// At the first case the store fails, naming it.
pub async fn passkeys_contract<P, F>(make: F)
where
    P: Passkeys,
    F: Fn() -> P,
{
    a_setup_code_works_once(&make()).await;
    a_setup_code_does_not_work_after_10_minutes(&make()).await;
    a_setup_code_is_refused_while_a_passkey_is_enrolled(&make()).await;
}

fn check_for(code: Digest, now: Timestamp) -> EnrolmentCheck {
    EnrolmentCheck {
        id: ChallengeId::new().unwrap_or_else(|_| panic!("no random bytes")),
        code,
        state: CheckState(serde_json::json!({})),
        expires: later(now, 5),
    }
}

async fn a_setup_code_works_once<P: Passkeys>(store: &P) {
    let now = start();
    let code = Digest::of(b"CODE");
    assert!(store.set_setup_code(code, later(now, 10)).await.is_ok());
    assert_eq!(store.setup_code_valid(&code, now).await, Ok(true));
    assert_eq!(
        store.setup_code_valid(&Digest::of(b"WRONG"), now).await,
        Ok(false)
    );
    let first = check_for(code, now);
    let second = check_for(code, now);
    assert!(store.add_check(first.clone()).await.is_ok());
    assert!(store.add_check(second.clone()).await.is_ok());
    assert_eq!(
        store.enrol(&first.id, &code, passkey(now), now).await,
        Ok(())
    );
    assert_eq!(
        store.enrol(&second.id, &code, passkey(now), now).await,
        Err(EnrolRefused::AlreadyEnrolled),
        "a setup code works once"
    );
    assert_eq!(store.setup_code_valid(&code, now).await, Ok(false));
    assert_eq!(store.list().await.map(|list| list.len()), Ok(1));
}

async fn a_setup_code_does_not_work_after_10_minutes<P: Passkeys>(store: &P) {
    let now = start();
    let code = Digest::of(b"CODE");
    assert!(store.set_setup_code(code, later(now, 10)).await.is_ok());
    let check = check_for(code, later(now, 6));
    assert!(store.add_check(check.clone()).await.is_ok());
    assert_eq!(
        store
            .enrol(&check.id, &code, passkey(now), later(now, 10))
            .await,
        Err(EnrolRefused::SetupCode),
        "a setup code does not work after 10 minutes"
    );
    assert_eq!(store.list().await.map(|list| list.len()), Ok(0));
}

async fn a_setup_code_is_refused_while_a_passkey_is_enrolled<P: Passkeys>(store: &P) {
    let now = start();
    let code = Digest::of(b"CODE");
    assert!(store.set_setup_code(code, later(now, 10)).await.is_ok());
    let check = check_for(code, now);
    assert!(store.add_check(check.clone()).await.is_ok());
    let wrong = check_for(Digest::of(b"OTHER"), now);
    assert!(store.add_check(wrong.clone()).await.is_ok());
    assert_eq!(
        store.enrol(&wrong.id, &code, passkey(now), now).await,
        Err(EnrolRefused::Check),
        "a check that began with another code is refused"
    );
    assert_eq!(
        store.enrol(&check.id, &code, passkey(now), now).await,
        Ok(())
    );
    let again = Digest::of(b"AGAIN");
    assert_eq!(
        store.set_setup_code(again, later(now, 10)).await,
        Err(EnrolRefused::AlreadyEnrolled),
        "a setup code is refused while a passkey is enrolled"
    );
    let check = check_for(again, now);
    assert!(store.add_check(check.clone()).await.is_ok());
    let mut newer = passkey(now);
    newer.credential_id = vec![7];
    assert_eq!(
        store.enrol(&check.id, &again, newer, now).await,
        Err(EnrolRefused::AlreadyEnrolled),
        "an enrolment is refused while a passkey is enrolled"
    );
    let ids: Vec<Vec<u8>> = store
        .list()
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|passkey| passkey.credential_id)
        .collect();
    assert_eq!(ids, vec![vec![1, 2, 3]], "the enrolled passkey stays");
    assert!(
        store
            .record_use(&[1, 2, 3], serde_json::json!({"counter": 5}), now)
            .await
            .is_ok()
    );
    let used = store.list().await.unwrap_or_default();
    assert_eq!(used.first().and_then(|p| p.last_used), Some(now));
}

/// The operations of [`Faulty`] that a test can make fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    /// [`Requests::approve`].
    Approve,
    /// [`Requests::record_release`].
    RecordRelease,
    /// [`Requests::finish`].
    Finish,
}

/// When a chosen call of [`Faulty`] fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// Before the write, with [`StoreError::Unavailable`].
    Before(Operation),
    /// After the write, with [`StoreError::Unknown`].
    After(Operation),
    /// In place of the write, with [`StoreError::Unknown`].
    Lost(Operation),
}

/// A store that fails the next call of one chosen operation, as a crash at
/// that point would, and passes every other call to the store it wraps.
/// The call fails before the write, with [`StoreError::Unavailable`]; after
/// it, with [`StoreError::Unknown`]; or in place of it, with
/// [`StoreError::Unknown`], as a store that lost the write would.
#[derive(Debug)]
pub struct Faulty<R> {
    inner: R,
    fail: Mutex<Option<Fault>>,
}

impl<R> Faulty<R> {
    /// Wraps `inner`, failing nothing yet.
    pub const fn new(inner: R) -> Self {
        Self {
            inner,
            fail: Mutex::new(None),
        }
    }

    /// Fails the next call of `operation` before it writes anything.
    pub fn fail_next(&self, operation: Operation) {
        *lock::recovered(&self.fail) = Some(Fault::Before(operation));
    }

    /// Lets the next call of `operation` write, then fails it with
    /// [`StoreError::Unknown`], as a lost answer would.
    pub fn fail_after_write(&self, operation: Operation) {
        *lock::recovered(&self.fail) = Some(Fault::After(operation));
    }

    /// Fails the next call of `operation` with [`StoreError::Unknown`]
    /// without writing anything, as a lost write would.
    pub fn fail_unknown_without_write(&self, operation: Operation) {
        *lock::recovered(&self.fail) = Some(Fault::Lost(operation));
    }

    fn take(&self, fault: Fault) -> bool {
        let mut fail = lock::recovered(&self.fail);
        if *fail == Some(fault) {
            *fail = None;
            return true;
        }
        false
    }

    /// Runs `write` unless the next call of `operation` fails before it,
    /// and reports [`StoreError::Unknown`] after it when it fails after.
    async fn around<T>(
        &self,
        operation: Operation,
        write: impl Future<Output = Result<T, TransitionRefused>>,
    ) -> Result<T, TransitionRefused> {
        if self.take(Fault::Before(operation)) {
            return Err(StoreError::Unavailable.into());
        }
        if self.take(Fault::Lost(operation)) {
            return Err(StoreError::Unknown.into());
        }
        let written = write.await;
        if self.take(Fault::After(operation)) {
            return Err(StoreError::Unknown.into());
        }
        written
    }
}

impl<R: Requests> Requests for Faulty<R> {
    fn create(
        &self,
        request: NewRequest,
        now: Timestamp,
    ) -> impl Future<Output = Result<Request, CreateRefused>> + Send {
        self.inner.create(request, now)
    }

    fn get(
        &self,
        id: &RequestId,
        now: Timestamp,
    ) -> impl Future<Output = Result<Option<Request>, StoreError>> + Send {
        self.inner.get(id, now)
    }

    fn add_challenge(
        &self,
        challenge: Challenge,
        now: Timestamp,
    ) -> impl Future<Output = Result<(), TransitionRefused>> + Send {
        self.inner.add_challenge(challenge, now)
    }

    fn challenge(
        &self,
        id: &ChallengeId,
        now: Timestamp,
    ) -> impl Future<Output = Result<Option<Challenge>, StoreError>> + Send {
        self.inner.challenge(id, now)
    }

    async fn approve(
        &self,
        approval: VerifiedApproval,
        now: Timestamp,
    ) -> Result<Request, TransitionRefused> {
        self.around(Operation::Approve, self.inner.approve(approval, now))
            .await
    }

    async fn finish(
        &self,
        id: &RequestId,
        end: End,
        now: Timestamp,
    ) -> Result<Request, TransitionRefused> {
        self.around(Operation::Finish, self.inner.finish(id, end, now))
            .await
    }

    async fn record_release(
        &self,
        id: &RequestId,
        release: SealedRelease,
        now: Timestamp,
    ) -> Result<SealedRelease, TransitionRefused> {
        self.around(
            Operation::RecordRelease,
            self.inner.record_release(id, release, now),
        )
        .await
    }

    fn audit(
        &self,
        id: &RequestId,
    ) -> impl Future<Output = Result<Vec<AuditEntry>, StoreError>> + Send {
        self.inner.audit(id)
    }
}
