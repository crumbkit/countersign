//! The one module of countersign that reads the time and sleeps (BASE-5,
//! BASE-11).
//!
//! crumbkit_clock owns the clock, and clippy.toml refuses every other read
//! of the time, so every crate of countersign reads it here, through
//! crumbkit_clock. Code that a test must move through time takes `now` as an
//! argument and leaves the reading to its caller.

use std::time::Duration;

use jiff::Timestamp;

/// The wall-clock time now, read through crumbkit_clock.
#[expect(
    clippy::disallowed_methods,
    reason = "BASE-5: this module reads the time for every crate of countersign"
)]
#[must_use]
pub fn now() -> Timestamp {
    crumbkit_clock::timestamp()
}

/// Waits for `duration`, for a caller that polls a state it cannot be told
/// about, such as the countersign command waiting for an answer.
#[expect(
    clippy::disallowed_methods,
    reason = "BASE-11: this module owns every sleep"
)]
pub async fn sleep(duration: Duration) {
    tokio::time::sleep(duration).await;
}
