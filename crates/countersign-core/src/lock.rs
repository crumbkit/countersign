//! The one module of countersign that takes a `std::sync` lock (BASE-50).
//!
//! The in-memory stores make every change under one lock as a single step
//! after all their checks pass, so a panic cannot leave their data half
//! changed, and [`recovered`] recovers a poisoned lock.

use std::sync::{Mutex, MutexGuard, PoisonError};

/// Takes `mutex`, and recovers it when a panic poisoned it. Only a caller
/// whose writes under the lock are each one step calls this.
#[expect(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "BASE-50: this module owns every lock; the stores write in one step after their checks"
)]
pub fn recovered<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
