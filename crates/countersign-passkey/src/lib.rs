//! countersign's passkey verifier over webauthn-rs.
//!
//! The relying party is `localhost`, at the origin `http://localhost:<port>`
//! that the server serves, with the port checked. Every passkey call of
//! webauthn-rs requires user verification, so an answer without Touch ID,
//! Face ID or the device passcode is refused. The half-finished check state
//! goes to the server's store as JSON and never to the browser.
//!
//! The user handle is fixed, so a second enrolment for `localhost` replaces
//! the passkey in the owner's keychain in place of adding another.

use countersign_core::approval::NewPasskey;
use countersign_core::{CheckState, PasskeyUse, StoredPasskey, Verifier, VerifierError};
use url::Url;
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Uuid,
};
use webauthn_rs::{Webauthn, WebauthnBuilder};

/// The relying party ID of every passkey: the site `localhost`.
pub const RP_ID: &str = "localhost";

/// The fixed user handle of the owner's passkey.
const OWNER: Uuid = Uuid::from_u128(0x636f_756e_7465_7273_6967_6e2d_6f77_6e72);

/// The verifier could not be built for the origin.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("webauthn-rs refused the origin {0}")]
pub struct OriginRefused(pub String);

/// The passkey verifier for one origin.
#[derive(Debug)]
pub struct PasskeyVerifier {
    webauthn: Webauthn,
}

impl PasskeyVerifier {
    /// Returns the verifier for `http://localhost:<port>`.
    ///
    /// # Errors
    ///
    /// [`OriginRefused`] when webauthn-rs refuses the origin.
    pub fn for_localhost(port: u16) -> Result<Self, OriginRefused> {
        let origin = format!("http://{RP_ID}:{port}");
        let url = Url::parse(&origin).map_err(|_| OriginRefused(origin.clone()))?;
        let webauthn = WebauthnBuilder::new(RP_ID, &url)
            .and_then(|builder| builder.rp_name("countersign").build())
            .map_err(|_| OriginRefused(origin))?;
        Ok(Self { webauthn })
    }
}

fn to_json<T: serde::Serialize>(value: &T) -> Result<serde_json::Value, VerifierError> {
    serde_json::to_value(value).map_err(|_| VerifierError::Failed)
}

fn from_json<T: serde::de::DeserializeOwned>(
    value: &serde_json::Value,
    error: VerifierError,
) -> Result<T, VerifierError> {
    serde_json::from_value(value.clone()).map_err(|_| error)
}

fn passkeys_of(stored: &[StoredPasskey]) -> Result<Vec<Passkey>, VerifierError> {
    stored
        .iter()
        .map(|passkey| from_json(&passkey.data, VerifierError::Failed))
        .collect()
}

impl Verifier for PasskeyVerifier {
    fn begin_approval(
        &self,
        passkeys: &[StoredPasskey],
    ) -> Result<(serde_json::Value, CheckState), VerifierError> {
        let passkeys = passkeys_of(passkeys)?;
        if passkeys.is_empty() {
            return Err(VerifierError::NoPasskey);
        }
        let (options, state) = self
            .webauthn
            .start_passkey_authentication(&passkeys)
            .map_err(|_| VerifierError::Failed)?;
        Ok((to_json(&options)?, CheckState(to_json(&state)?)))
    }

    fn finish_approval(
        &self,
        state: &CheckState,
        response: &serde_json::Value,
        passkeys: &[StoredPasskey],
    ) -> Result<PasskeyUse, VerifierError> {
        let state: PasskeyAuthentication = from_json(&state.0, VerifierError::Failed)?;
        let response: PublicKeyCredential = from_json(response, VerifierError::Rejected)?;
        let result = self
            .webauthn
            .finish_passkey_authentication(&response, &state)
            .map_err(|_| VerifierError::Rejected)?;
        let mut passkey = passkeys_of(passkeys)?
            .into_iter()
            .find(|passkey| passkey.cred_id() == result.cred_id())
            .ok_or(VerifierError::Rejected)?;
        passkey.update_credential(&result);
        Ok(PasskeyUse {
            credential_id: result.cred_id().to_vec(),
            user_verified: result.user_verified(),
            data: to_json(&passkey)?,
        })
    }

    fn begin_enrolment(
        &self,
        _existing: &[StoredPasskey],
    ) -> Result<(serde_json::Value, CheckState), VerifierError> {
        let (options, state) = self
            .webauthn
            .start_passkey_registration(OWNER, "owner", "The owner", None)
            .map_err(|_| VerifierError::Failed)?;
        Ok((to_json(&options)?, CheckState(to_json(&state)?)))
    }

    fn finish_enrolment(
        &self,
        state: &CheckState,
        response: &serde_json::Value,
    ) -> Result<NewPasskey, VerifierError> {
        let state: PasskeyRegistration = from_json(&state.0, VerifierError::Failed)?;
        let response: RegisterPublicKeyCredential = from_json(response, VerifierError::Rejected)?;
        let passkey = self
            .webauthn
            .finish_passkey_registration(&response, &state)
            .map_err(|_| VerifierError::Rejected)?;
        Ok(NewPasskey {
            credential_id: passkey.cred_id().to_vec(),
            data: to_json(&passkey)?,
        })
    }
}
