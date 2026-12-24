//! Every refusal's stable code (SVC-4), and the JSON problem that carries
//! it.

use std::borrow::Cow;

use bytes::Bytes;
use countersign_contract::Problem;
use http::StatusCode;
use http_body_util::Full;

/// A refusal: its status, its code and its sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub(crate) status: StatusCode,
    pub(crate) code: &'static str,
    pub(crate) detail: Cow<'static, str>,
}

macro_rules! refusals {
    ($($name:ident = ($status:ident, $code:literal, $detail:literal);)*) => {
        $(
            pub(crate) const $name: Refusal = Refusal {
                status: StatusCode::$status,
                code: $code,
                detail: Cow::Borrowed($detail),
            };
        )*

        /// Every code that a route of the server can answer with.
        pub const CODES: &[&str] = &[$($code),*];
    };
}

refusals! {
    HOST = (MISDIRECTED_REQUEST, "countersign::host::refused", "the server answers only at localhost on its own port");
    ORIGIN = (FORBIDDEN, "countersign::origin::refused", "the request's Origin header is not this server's page");
    REQUESTER = (UNAUTHORIZED, "countersign::requesters::refused", "the call carries no valid proof of a requester key; the countersign command may be older than the server, or its key file may belong to another server");
    TOO_MANY_CALLS = (TOO_MANY_REQUESTS, "countersign::requests::too_many_calls", "the server has seen 4,096 calls in the last 2 minutes; call again in a minute");
    NOT_FOUND = (NOT_FOUND, "countersign::requests::not_found", "no request of yours has this ID");
    ROUTE = (NOT_FOUND, "countersign::routes::not_found", "no route has this path and method");
    INVALID = (BAD_REQUEST, "countersign::requests::invalid", "the request body is not a valid request");
    TOO_LARGE = (PAYLOAD_TOO_LARGE, "countersign::requests::too_large", "the request body is larger than 64 KiB");
    CREDENTIAL = (UNPROCESSABLE_ENTITY, "countersign::credentials::unknown", "the server holds no credential of this name");
    SESSION_FULL = (TOO_MANY_REQUESTS, "countersign::requests::session_full", "this session already has three pending requests");
    REQUESTER_FULL = (TOO_MANY_REQUESTS, "countersign::requests::requester_full", "this requester already has twenty pending requests");
    BLOCKED = (TOO_MANY_REQUESTS, "countersign::requests::blocked", "the owner refused this credential for this requester in the last 30 minutes");
    HIDDEN_TEXT = (BAD_REQUEST, "countersign::requests::hidden_text", "the purpose or session holds a character that the page would not show");
    WRONG_STATE = (CONFLICT, "countersign::requests::wrong_state", "the request's state does not allow this");
    NO_RELEASE = (CONFLICT, "countersign::releases::not_ready", "the request has no release yet");
    CHALLENGE = (CONFLICT, "countersign::challenges::unknown", "the passkey challenge is unknown, used, expired or for another request");
    NOT_VERIFIED = (FORBIDDEN, "countersign::passkeys::not_verified", "the passkey check did not pass");
    NO_PASSKEY = (CONFLICT, "countersign::passkeys::none", "no passkey is enrolled; enrol one with the setup code first");
    SETUP_CODE = (FORBIDDEN, "countersign::setup_codes::refused", "the setup code is wrong, used or expired");
    ALREADY_ENROLLED = (CONFLICT, "countersign::passkeys::already_enrolled", "a passkey is already enrolled, so no setup code works; restart the server to enrol another");
    UNAVAILABLE = (SERVICE_UNAVAILABLE, "countersign::store::unavailable", "the server could not read or write its store, so it refused to be safe");
    UNKNOWN = (SERVICE_UNAVAILABLE, "countersign::store::unknown", "the server could not tell whether its store kept the change; read the request again");
}

impl Refusal {
    /// The refusal with `detail` as its sentence, which names what this
    /// refusal is about, such as when a block ends.
    pub(crate) fn saying(self, detail: String) -> Self {
        Self {
            detail: Cow::Owned(detail),
            ..self
        }
    }

    /// The refusal as an RFC 9457 problem in JSON.
    pub(crate) fn json(self) -> http::Response<Full<Bytes>> {
        let problem = Problem {
            code: self.code.to_owned(),
            detail: self.detail.into_owned(),
        };
        let body = serde_json::to_vec(&problem).unwrap_or_default();
        let mut response = http::Response::new(Full::new(Bytes::from(body)));
        *response.status_mut() = self.status;
        response.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/problem+json"),
        );
        response
    }
}
