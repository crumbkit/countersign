//! countersign's HTTP server for slice 1: the approval page, the passkey
//! routes and the tool routes, served only on localhost.
//!
//! An embedder builds an [`App`] from a [`Config`] and its stores, verifier
//! and action, binds both loopback addresses with [`Listeners::bind`], and
//! calls [`Listeners::serve`]. The server reads no environment variable.
//!
//! Every route refuses a `Host` other than `localhost:<port>`. A browser
//! route that changes state needs `Origin: http://localhost:<port>`
//! exactly, and a tool route needs a call signed with the requester key,
//! which never travels, and refuses any request that carries an `Origin`.
//! Every answer to a signed call is signed with the same key. No answer
//! carries a CORS header.

mod app;
mod browser;
mod config;
mod guard;
mod listen;
mod nonces;
mod page;
mod problem;
mod tasks;
mod tool;

pub use app::{App, Backend, ConfigRefused, SetupCodeRefused, Stores};
pub use config::{Config, Requester};
pub use listen::{BindError, Listeners};
pub use problem::CODES;
