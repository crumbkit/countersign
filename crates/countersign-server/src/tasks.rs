//! The one module that spawns tasks (SVC-1). [`Tasks`] owns the task of
//! each connection, and [`Listeners::serve`](crate::Listeners::serve) waits
//! for them, or aborts them after the drain time, before it returns.

use std::future::Future;
use std::time::Duration;

use tokio::task::JoinSet;

/// The server's connection tasks.
#[derive(Debug, Default)]
pub(crate) struct Tasks {
    set: JoinSet<()>,
}

impl Tasks {
    /// Starts `task` and keeps it until it ends or is aborted.
    pub(crate) fn spawn(&mut self, task: impl Future<Output = ()> + Send + 'static) {
        self.set.spawn(task);
    }

    /// Forgets the tasks that have ended.
    pub(crate) fn reap(&mut self) {
        while self.set.try_join_next().is_some() {}
    }

    /// Waits for every task to end, for at most `limit`, then aborts the
    /// rest and waits for them to end.
    pub(crate) async fn finish(mut self, limit: Duration) {
        let all = async { while self.set.join_next().await.is_some() {} };
        if tokio::time::timeout(limit, all).await.is_err() {
            self.set.abort_all();
            while self.set.join_next().await.is_some() {}
        }
    }
}
