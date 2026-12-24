//! The limits of slice 1: how many requests may wait, how long a request,
//! a challenge and a setup code last, and how long a refusal blocks.

use jiff::SignedDuration;

/// The limits that the stores and the server apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Pending requests for one claimed session of one requester.
    pub pending_per_session: usize,
    /// Pending requests of one requester, over all its sessions. Each
    /// requester counts separately, so one requester cannot use another's
    /// places.
    pub pending_per_requester: usize,
    /// How long a pending request waits before it expires.
    pub pending_life: SignedDuration,
    /// How long a passkey challenge lasts.
    pub challenge_life: SignedDuration,
    /// How long a setup code lasts.
    pub setup_code_life: SignedDuration,
    /// How long a refusal blocks the same credential for every session of
    /// the same requester.
    pub refusal_block: SignedDuration,
}

impl Limits {
    /// Slice 1's limits: three pending requests for each session and twenty
    /// for each requester, 15 minutes to answer, five-minute challenges, a
    /// 10-minute setup code and a 30-minute block after a refusal.
    pub const SLICE_1: Self = Self {
        pending_per_session: 3,
        pending_per_requester: 20,
        pending_life: SignedDuration::from_mins(15),
        challenge_life: SignedDuration::from_mins(5),
        setup_code_life: SignedDuration::from_mins(10),
        refusal_block: SignedDuration::from_mins(30),
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::SLICE_1
    }
}
