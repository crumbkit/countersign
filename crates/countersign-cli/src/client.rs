//! The HTTP client of the countersign command: the one module that talks
//! to the server. It calls only `http://localhost:<port>`, sends the
//! requester key in its header on every call and never sends an `Origin`.

use std::time::Duration;

use countersign_contract::{NewRequest, Problem, REQUESTER_KEY_HEADER, Release, RequestStatus};
use reqwest::header::HeaderValue;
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
    key: HeaderValue,
}

impl Client {
    /// A client of the server on `localhost:port` that sends `key`.
    pub(crate) fn new(port: u16, key: &SecretString) -> Result<Self, CommandError> {
        let mut key =
            HeaderValue::from_str(key.expose_secret()).map_err(|_| CommandError::Unexpected {
                reason: "the requester key file holds a character that no header can carry"
                    .to_owned(),
            })?;
        key.set_sensitive(true);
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
            key,
        })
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
        let mut call = self
            .http
            .request(method, format!("{}{path}", self.base))
            .header(REQUESTER_KEY_HEADER, self.key.clone());
        if let Some(body) = body {
            call = call
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body);
        }
        let port = self.port;
        let answer = call
            .send()
            .await
            .map_err(|error| CommandError::Unreachable { port, error })?;
        let status = answer.status();
        let bytes = answer
            .bytes()
            .await
            .map_err(|error| CommandError::Unreachable { port, error })?;
        if bytes.len() > MOST_ANSWER_BYTES {
            return Err(CommandError::Unexpected {
                reason: format!("the answer holds {} bytes", bytes.len()),
            });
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
