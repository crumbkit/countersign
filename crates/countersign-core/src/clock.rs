//! The one module of countersign that sleeps (BASE-11).
//!
//! crumbkit_clock owns the clock (BASE-5), so every crate that reads the
//! time reads it with `crumbkit_clock::timestamp`. Code that a test must
//! move through time takes `now` as an argument and leaves the reading to
//! its caller.

use std::time::Duration;

/// Waits for `duration`, for a caller that polls a state it cannot be told
/// about, such as the countersign command waiting for an answer.
#[expect(
    clippy::disallowed_methods,
    reason = "BASE-11: this module owns every sleep"
)]
pub async fn sleep(duration: Duration) {
    tokio::time::sleep(duration).await;
}
