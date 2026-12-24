//! [`App`]: the routes, behind the `Host` check, and the headers every
//! answer carries.

use std::sync::{Arc, Mutex};

use bytes::Bytes;
use countersign_core::{
    Action, EnrolRefused, Passkeys, RandomError, Requests, SetupCode, Verifier,
};
use http::header::{HeaderName, HeaderValue};
use http::{Method, Response};
use http_body_util::Full;
use jiff::Timestamp;

use crate::config::Config;
use crate::nonces::Nonces;
use crate::problem;
use crate::{browser, guard, tool};

/// The stores, verifier and action that an [`App`] runs on.
pub trait Stores: Send + Sync + 'static {
    /// The requests store.
    type Requests: Requests + 'static;
    /// The passkeys store.
    type Passkeys: Passkeys + 'static;
    /// The passkey verifier.
    type Verifier: Verifier + 'static;
    /// What an approval releases.
    type Action: Action + 'static;

    /// The requests store.
    fn requests(&self) -> &Self::Requests;
    /// The passkeys store.
    fn passkeys(&self) -> &Self::Passkeys;
    /// The passkey verifier.
    fn verifier(&self) -> &Self::Verifier;
    /// What an approval releases.
    fn action(&self) -> &Self::Action;
}

/// The four parts an [`App`] runs on, as one value.
#[derive(Debug)]
pub struct Backend<R, P, V, A> {
    /// The requests store.
    pub requests: R,
    /// The passkeys store.
    pub passkeys: P,
    /// The passkey verifier.
    pub verifier: V,
    /// What an approval releases.
    pub action: A,
    /// The names of the credentials the action can release.
    pub credentials: Vec<String>,
}

impl<R, P, V, A> Stores for Backend<R, P, V, A>
where
    R: Requests + 'static,
    P: Passkeys + 'static,
    V: Verifier + 'static,
    A: Action + 'static,
{
    type Requests = R;
    type Passkeys = P;
    type Verifier = V;
    type Action = A;

    fn requests(&self) -> &R {
        &self.requests
    }
    fn passkeys(&self) -> &P {
        &self.passkeys
    }
    fn verifier(&self) -> &V {
        &self.verifier
    }
    fn action(&self) -> &A {
        &self.action
    }
}

/// Why [`App::issue_setup_code`] made no setup code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SetupCodeRefused {
    /// The operating system gave no random bytes.
    #[error(transparent)]
    Random(#[from] RandomError),
    /// A passkey is already enrolled, so no setup code works until the
    /// server restarts.
    #[error("a passkey is already enrolled")]
    AlreadyEnrolled,
    /// The store could not keep the code.
    #[error("the store could not keep the setup code")]
    Store,
}

/// The server's routes and state. Cloning it is cheap.
#[derive(Debug)]
pub struct App<S> {
    inner: Arc<Inner<S>>,
}

impl<S> Clone for App<S> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

#[derive(Debug)]
pub(crate) struct Inner<S> {
    pub(crate) config: Config,
    pub(crate) stores: S,
    pub(crate) credentials: Vec<String>,
    /// The nonces of the proved tool calls of the last 2 minutes.
    pub(crate) nonces: Mutex<Nonces>,
}

impl<R, P, V, A> App<Backend<R, P, V, A>>
where
    R: Requests + 'static,
    P: Passkeys + 'static,
    V: Verifier + 'static,
    A: Action + 'static,
{
    /// Builds the app from its configuration and its backend.
    #[must_use]
    pub fn new(config: Config, backend: Backend<R, P, V, A>) -> Self {
        let credentials = backend.credentials.clone();
        Self {
            inner: Arc::new(Inner {
                config,
                stores: backend,
                credentials,
                nonces: Mutex::new(Nonces::default()),
            }),
        }
    }
}

/// The headers every answer carries. The page loads only its own script
/// and style, and no answer carries a CORS header, so no other site can
/// read one. The referrer policy is `same-origin`: a link to another site
/// carries no referrer, and the Refuse form, a plain POST, keeps this
/// server's `Origin`. Under `no-referrer` a browser sends `Origin: null`
/// with that form, and the `Origin` check refuses it.
const HEADERS: &[(&str, &str)] = &[
    (
        "content-security-policy",
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    ),
    ("cache-control", "no-store"),
    ("referrer-policy", "same-origin"),
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
];

impl<S: Stores> App<S> {
    pub(crate) fn inner(&self) -> &Inner<S> {
        &self.inner
    }

    /// The stores, verifier and action the app runs on.
    #[must_use]
    pub fn stores(&self) -> &S {
        &self.inner.stores
    }

    /// The link of the page that approves `id`.
    pub(crate) fn link(&self, id: &countersign_core::RequestId) -> String {
        format!("{}/r/{id}", self.inner.config.origin())
    }

    /// Makes a new setup code, valid for 10 minutes from `now`, in place of
    /// any earlier one, and returns it for the embedder to show once. A
    /// setup code works only while no passkey is enrolled.
    ///
    /// # Errors
    ///
    /// [`SetupCodeRefused::AlreadyEnrolled`] while a passkey is enrolled,
    /// [`SetupCodeRefused::Random`] when the operating system gives no
    /// random bytes, and [`SetupCodeRefused::Store`] when the store cannot
    /// keep the code.
    pub async fn issue_setup_code(&self, now: Timestamp) -> Result<SetupCode, SetupCodeRefused> {
        let code = SetupCode::new()?;
        let expires = now
            .saturating_add(self.inner.config.limits.setup_code_life)
            .unwrap_or(now);
        self.inner
            .stores
            .passkeys()
            .set_setup_code(code.digest(), expires)
            .await
            .map_err(|refused| match refused {
                EnrolRefused::AlreadyEnrolled => SetupCodeRefused::AlreadyEnrolled,
                EnrolRefused::Store(_) | EnrolRefused::SetupCode | EnrolRefused::Check | _ => {
                    SetupCodeRefused::Store
                }
            })?;
        Ok(code)
    }

    /// The link of the enrolment page.
    #[must_use]
    pub fn enrol_link(&self) -> String {
        format!("{}/enrol", self.inner.config.origin())
    }

    /// Answers one request at `now`. The body was already read under the
    /// 64 KiB limit.
    pub async fn handle(
        &self,
        request: http::Request<Bytes>,
        now: Timestamp,
    ) -> Response<Full<Bytes>> {
        let config = &self.inner.config;
        if !guard::host_allowed(request.headers(), config) {
            tracing::info!(
                code = problem::HOST.code,
                "refused a request for another host"
            );
            return self.finish(problem::HOST.json());
        }
        let path = request.uri().path().to_owned();
        let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        let method = request.method().clone();
        let response = match segments.as_slice() {
            ["api", ..] => tool::route(self, &method, &segments, request, now).await,
            _ => browser::route(self, &method, &segments, request, now).await,
        };
        tracing::info!(method = %method, status = response.status().as_u16(), "answered");
        self.finish(response)
    }

    /// Adds the headers every answer carries.
    pub(crate) fn finish(&self, mut response: Response<Full<Bytes>>) -> Response<Full<Bytes>> {
        let headers = response.headers_mut();
        for (name, value) in HEADERS {
            headers.insert(
                HeaderName::from_static(name),
                HeaderValue::from_static(value),
            );
        }
        response
    }
}

/// Whether `method` changes state.
pub(crate) fn changes_state(method: &Method) -> bool {
    method != Method::GET && method != Method::HEAD
}
