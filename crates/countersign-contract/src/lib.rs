//! The JSON types that the countersign command and countersign-server
//! exchange on the tool routes, and the problem that every refusal carries.
//!
//! The JSON Schema of each type is pinned under `schema/` at the
//! repository's root, and `examples/schema.rs` writes it. A field that is
//! removed, renamed or retyped needs a new route version (SVC-3).

use jiff::Timestamp;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The body of `POST /api/requests`: what an agent asks for, and the public
/// key that the release is encrypted to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NewRequest {
    /// The name of the credential, such as `COUNTERSIGN_DUMMY`.
    pub credential: String,
    /// Why the agent asks, in its own words. The page marks it as claimed.
    pub purpose: String,
    /// The agent session that the request claims to come from.
    pub session: String,
    /// How long the approval lasts once given, in seconds, at most 8 hours.
    pub duration_seconds: u32,
    /// The request's X25519 HPKE public key, in unpadded base64url.
    pub public_key: String,
}

/// The state of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Waiting for the owner to approve or refuse it.
    Pending,
    /// The owner approved it with a passkey.
    Approved,
    /// The owner refused it.
    Denied,
    /// Nobody answered in time, or the approval's duration ended.
    Expired,
    /// The requester withdrew it while it was pending.
    Withdrawn,
    /// The requester acknowledged its release.
    Completed,
}

impl State {
    /// The state's name, as JSON spells it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::Withdrawn => "withdrawn",
            Self::Completed => "completed",
        }
    }

    /// Whether no event can move the request on from this state.
    #[must_use]
    pub const fn is_final(self) -> bool {
        matches!(
            self,
            Self::Denied | Self::Expired | Self::Withdrawn | Self::Completed
        )
    }
}

/// A request as its requester reads it, which holds no value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RequestStatus {
    /// The request's unguessable ID.
    pub id: String,
    /// The page where the owner approves or refuses the request.
    pub link: String,
    /// The request's state now.
    pub state: State,
    /// The credential's name.
    pub credential: String,
    /// When a pending request expires.
    #[schemars(with = "String")]
    pub expires_at: Timestamp,
    /// When an approved request's access ends.
    #[schemars(with = "Option<String>")]
    pub ends_at: Option<Timestamp>,
}

/// The answer of `GET /api/requests/{id}/release` once the request is
/// approved: the credential's value, encrypted with HPKE to the request's
/// public key, with the request's ID as associated data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Release {
    /// The request's ID.
    pub id: String,
    /// The HPKE encapsulated key, in unpadded base64url.
    pub encapsulated_key: String,
    /// The encrypted value, in unpadded base64url.
    pub ciphertext: String,
}

/// The body of every refusal, after RFC 9457's problem details: a stable
/// code and a sentence (SVC-4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Problem {
    /// The refusal's stable code, such as `countersign::requests::not_found`.
    pub code: String,
    /// What was refused, in one sentence, with no value in it.
    pub detail: String,
}

/// The header of every tool call that names the requester key, by the
/// digest that `countersign_core::proof::key_id` gives. The key itself
/// never travels.
pub const REQUESTER_HEADER: &str = "countersign-requester";

/// The header of every tool call that carries its 16 random bytes, in
/// unpadded base64url. The server refuses a nonce it has already seen.
pub const NONCE_HEADER: &str = "countersign-nonce";

/// The header of every tool call that carries when it was made, in seconds
/// since the Unix epoch. The server refuses a call more than 60 seconds
/// from its own clock.
pub const TIMESTAMP_HEADER: &str = "countersign-timestamp";

/// The header that carries the HMAC-SHA256 of a tool call, or of the
/// server's answer to it, under the requester key, in unpadded base64url.
pub const MAC_HEADER: &str = "countersign-mac";

/// The longest approval a request can ask for: 8 hours, in seconds.
pub const MAX_DURATION_SECONDS: u32 = 8 * 60 * 60;

#[cfg(test)]
mod tests;
