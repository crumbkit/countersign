//! A store wrapper that fails the next call of one chosen operation, as a
//! crash at that point would.
#![expect(
    clippy::disallowed_types,
    reason = "BASE-50: this test-support module holds the wrapper's lock, and lock.rs takes it"
)]

use std::future::Future;
use std::sync::Mutex;

use jiff::Timestamp;

use crate::approval::VerifiedApproval;
use crate::ids::{ChallengeId, RequestId};
use crate::lock;
use crate::release::SealedRelease;
use crate::request::{AuditEntry, End, NewRequest, Request};
use crate::store::{Challenge, CreateRefused, Requests, StoreError, TransitionRefused};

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
    /// After the write, with [`StoreError::Unknown`], and the next
    /// [`Requests::get`] fails too.
    AfterAndRead(Operation),
    /// The next [`Requests::get`], with [`StoreError::Unknown`].
    Read,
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

    /// Lets the next call of `operation` write, then fails it and the
    /// next read of a request with [`StoreError::Unknown`], as a store
    /// that answers nothing for a moment would. The read after that one
    /// sees the write.
    pub fn fail_after_write_and_next_read(&self, operation: Operation) {
        *lock::recovered(&self.fail) = Some(Fault::AfterAndRead(operation));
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
        if self.take(Fault::AfterAndRead(operation)) {
            *lock::recovered(&self.fail) = Some(Fault::Read);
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
        let fails = self.take(Fault::Read);
        let read = self.inner.get(id, now);
        async move {
            if fails {
                return Err(StoreError::Unknown);
            }
            read.await
        }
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
