//! The dummy credential of slice 1, which an approval releases.

use secrecy::{ExposeSecret as _, SecretString};

use crate::ids::{RandomError, base64url, random};
use crate::release::{self, SealedRelease};
use crate::request::Request;
use crate::store::{Action, ActionError};

/// The dummy credential of slice 1: 32 random bytes made when the server
/// starts, which an approval releases, encrypted to the request's key. Its
/// Debug prints a placeholder.
#[derive(Debug)]
pub struct DummyCredential {
    name: String,
    value: SecretString,
}

impl DummyCredential {
    /// The name every request for the dummy credential gives.
    pub const NAME: &str = "COUNTERSIGN_DUMMY";

    /// Makes the dummy credential's value.
    ///
    /// # Errors
    ///
    /// [`RandomError`] when the operating system gives no random bytes.
    pub fn new() -> Result<Self, RandomError> {
        Ok(Self {
            name: Self::NAME.to_owned(),
            value: SecretString::from(base64url(&random::<32>()?)),
        })
    }

    /// The credential's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The value, for a test that checks where it went.
    #[cfg(feature = "testing")]
    #[must_use]
    pub const fn value(&self) -> &SecretString {
        &self.value
    }
}

impl Action for DummyCredential {
    #[expect(
        clippy::disallowed_methods,
        reason = "BASE-24: dummy.rs reads the dummy value to seal it to the request's key"
    )]
    async fn perform(&self, request: &Request) -> Result<SealedRelease, ActionError> {
        if request.asked.credential != self.name {
            return Err(ActionError::UnknownCredential);
        }
        release::seal(
            &request.asked.public_key,
            &request.id,
            self.value.expose_secret().as_bytes(),
        )
        .map_err(|_| ActionError::Seal)
    }
}
