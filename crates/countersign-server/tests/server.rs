//! countersign-server's tests: each route through `App::handle`, with the
//! in-memory stores, the dummy credential, and webauthn-rs's software
//! passkey in place of Touch ID; and the two loopback listeners.

#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "an integration test fails by panicking, and clippy's test allowances cover only #[test] functions, not their helpers"
)]
#![cfg_attr(test, allow(clippy::disallowed_methods, reason = "BASE-5: test code"))]

mod server {
    mod browser;
    mod checks;
    mod flow;
    pub(crate) mod harness;
    mod listen;
    mod proof;
    mod refusals;
    mod screens;
}
