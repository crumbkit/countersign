//! The HTTP client of the countersign command: the one module that talks
//! to the server. It calls only `http://localhost:<port>` and never sends
//! an `Origin`. It never sends the requester key: each call carries the
//! key's name, a fresh nonce, the time and the call's MAC under the key,
//! and each answer must carry the answer's MAC under the same key, or the
//! command reads nothing from it.

use std::time::Duration;

use countersign_contract::{
    MAC_HEADER, NONCE_HEADER, NewRequest, Problem, REQUESTER_HEADER, Release, RequestStatus,
    TIMESTAMP_HEADER,
};
use countersign_core::clock;
use countersign_core::ids::{base64url, from_base64url, random};
use countersign_core::proof::{self, NONCE_BYTES};
use reqwest::{Method, StatusCode};
use secrecy::{ExposeSecret as _, SecretString};
use serde::de::DeserializeOwned;

use crate::failure::CommandError;

/// How long one call may take, from connecting to the last byte.
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// How long connecting may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// The most bytes of an answer that countersign reads.
const MOST_ANSWER_BYTES: usize = 64 * 1024;

/// A client of the countersign server on one port.
pub(crate) struct Client {
    http: reqwest::Client,
    base: String,
    port: u16,
    key: SecretString,
    requester: String,
}

impl Client {
    /// A client of the server on `localhost:port` that signs with `key`.
    pub(crate) fn new(port: u16, key: &SecretString) -> Result<Self, CommandError> {
        #[expect(
            clippy::disallowed_methods,
            reason = "BASE-24: client.rs names the requester key by its digest in each call"
        )]
        let requester = proof::key_id(key.expose_secret().as_bytes());
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(CALL_TIMEOUT)
            .connect_timeout(CONNECT_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| CommandError::Unreachable { port, error })?;
        Ok(Self {
            http,
            base: format!("http://localhost:{port}"),
            port,
            key: key.clone(),
            requester,
        })
    }

    /// The port of the server.
    pub(crate) const fn port(&self) -> u16 {
        self.port
    }

    /// Sends a new request.
    pub(crate) async fn create(&self, request: &NewRequest) -> Result<RequestStatus, CommandError> {
        let body = serde_json::to_vec(request).map_err(|error| CommandError::Unexpected {
            reason: error.to_string(),
        })?;
        self.call(Method::POST, "/api/requests", Some(body)).await
    }

    /// Reads a request's status.
    pub(crate) async fn status(&self, id: &str) -> Result<RequestStatus, CommandError> {
        self.call(
            Method::GET,
            &format!("/api/requests/{}", path_part(id)),
            None,
        )
        .await
    }

    /// Withdraws a pending request.
    pub(crate) async fn withdraw(&self, id: &str) -> Result<RequestStatus, CommandError> {
        self.call(
            Method::POST,
            &format!("/api/requests/{}/withdraw", path_part(id)),
            Some(Vec::new()),
        )
        .await
    }

    /// Fetches an approved request's release.
    pub(crate) async fn release(&self, id: &str) -> Result<Release, CommandError> {
        self.call(
            Method::GET,
            &format!("/api/requests/{}/release", path_part(id)),
            None,
        )
        .await
    }

    /// Tells the server that the release arrived, which completes the
    /// request so the server sends it no more.
    pub(crate) async fn acknowledge(&self, id: &str) -> Result<RequestStatus, CommandError> {
        self.call(
            Method::POST,
            &format!("/api/requests/{}/acknowledge", path_part(id)),
            Some(Vec::new()),
        )
        .await
    }

    async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<T, CommandError> {
        let port = self.port;
        let nonce: [u8; NONCE_BYTES] = random().map_err(|_| CommandError::Unexpected {
            reason: "the operating system gave no random bytes".to_owned(),
        })?;
        let timestamp = clock::now().as_second();
        #[expect(
            clippy::disallowed_methods,
            reason = "BASE-24: client.rs signs each call with the requester key"
        )]
        let key = self.key.expose_secret().as_bytes();
        let mac = proof::Call {
            requester: &self.requester,
            method: method.as_str(),
            path,
            nonce: &nonce,
            timestamp,
            body: body.as_deref().unwrap_or_default(),
        }
        .sign(key);
        let mut call = self
            .http
            .request(method, format!("{}{path}", self.base))
            .header(REQUESTER_HEADER, &self.requester)
            .header(NONCE_HEADER, base64url(&nonce))
            .header(TIMESTAMP_HEADER, timestamp.to_string())
            .header(MAC_HEADER, base64url(&mac));
        if let Some(body) = body {
            call = call
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body);
        }
        let answer = call
            .send()
            .await
            .map_err(|error| CommandError::Unreachable { port, error })?;
        let status = answer.status();
        let presented = answer
            .headers()
            .get(MAC_HEADER)
            .and_then(|mac| mac.to_str().ok())
            .and_then(from_base64url);
        let bytes = answer
            .bytes()
            .await
            .map_err(|error| CommandError::Unreachable { port, error })?;
        if bytes.len() > MOST_ANSWER_BYTES {
            return Err(CommandError::Unexpected {
                reason: format!("the answer holds {} bytes", bytes.len()),
            });
        }
        let answer = proof::Answer {
            nonce: &nonce,
            status: status.as_u16(),
            body: &bytes,
        };
        if !presented.is_some_and(|mac| answer.verify(key, &mac)) {
            return Err(CommandError::Unproven { port });
        }
        read(status, &bytes)
    }
}

/// Reads an answer: the value on success, and the server's problem on a
/// refusal.
fn read<T: DeserializeOwned>(status: StatusCode, bytes: &[u8]) -> Result<T, CommandError> {
    if status.is_success() {
        return serde_json::from_slice(bytes).map_err(|error| CommandError::Unexpected {
            reason: error.to_string(),
        });
    }
    match serde_json::from_slice::<Problem>(bytes) {
        Ok(problem) => Err(CommandError::Refused {
            server_code: problem.code,
            detail: problem.detail,
        }),
        Err(_) => Err(CommandError::Unexpected {
            reason: format!("the server answered {status} with no problem in its body"),
        }),
    }
}

/// Keeps an ID that the caller typed to the characters of a request ID, so
/// it cannot change the path that it sits in. A typed ID with any other
/// character is sent as one that no request has.
fn path_part(id: &str) -> &str {
    if !id.is_empty()
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        id
    } else {
        "-"
    }
}

#[cfg(test)]
mod tests;
