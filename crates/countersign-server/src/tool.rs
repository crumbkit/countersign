//! The tool routes under `/api/`, which the countersign command calls. Each
//! needs a call signed with the requester key, with a fresh nonce, and
//! refuses a request that carries an `Origin`. Each answer to a signed call
//! carries the MAC of the answer under the same key. A requester reads,
//! withdraws and fetches only its own requests.

use bytes::Bytes;
use countersign_contract::{
    MAC_HEADER, MAX_DURATION_SECONDS, NewRequest as Asked, Release, RequestStatus,
};
use countersign_core::ids::{base64url, from_base64url};
use countersign_core::lock;
use countersign_core::proof::{self, NONCE_BYTES};
use countersign_core::release;
use countersign_core::{
    Action as _, AuditEvent, CreateRefused, End, NewRequest, PublicKey, Request, RequestId,
    Requests as _, SealedRelease, State, StoreError, TransitionRefused,
};
use http::{Method, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use jiff::{SignedDuration, Timestamp};
use secrecy::ExposeSecret as _;

use crate::app::{App, Stores};
use crate::config::Requester;
use crate::guard::{self, Origin};
use crate::nonces::Admission;
use crate::problem::{self, Refusal};

/// The longest purpose and session the server keeps, in characters.
const MAX_TEXT: usize = 500;

pub(crate) async fn route<S: Stores>(
    app: &App<S>,
    method: &Method,
    segments: &[&str],
    request: http::Request<Bytes>,
    now: Timestamp,
) -> Response<Full<Bytes>> {
    let config = &app.inner().config;
    if guard::origin(request.headers(), config) != Origin::Missing {
        tracing::info!(
            code = problem::ORIGIN.code,
            "refused a tool request from a browser"
        );
        return problem::ORIGIN.json();
    }
    let Some(proved) = guard::proved(&request, config, &app.inner().key_ids, now) else {
        tracing::info!(
            code = problem::REQUESTER.code,
            "refused a tool request without a valid proof"
        );
        return problem::REQUESTER.json();
    };
    let requester = proved.requester;
    let key = requester.key.expose_secret().as_bytes();
    let admission = lock::recovered(&app.inner().nonces).admit(
        &requester.id,
        proved.nonce,
        proved.timestamp,
        now,
    );
    let result = match admission {
        Admission::Fresh => answer(app, requester, method, segments, &request, now).await,
        Admission::Repeated => {
            tracing::info!(
                code = problem::REQUESTER.code,
                "refused a replayed tool request"
            );
            Err(problem::REQUESTER)
        }
        Admission::Full => {
            tracing::warn!(
                code = problem::TOO_MANY_CALLS.code,
                "refused a tool request while the requester's nonce memory is full"
            );
            Err(problem::TOO_MANY_CALLS)
        }
    };
    signed(result.unwrap_or_else(Refusal::json), key, &proved.nonce).await
}

/// Answers a proved call.
async fn answer<S: Stores>(
    app: &App<S>,
    requester: &Requester,
    method: &Method,
    segments: &[&str],
    request: &http::Request<Bytes>,
    now: Timestamp,
) -> Result<Response<Full<Bytes>>, Refusal> {
    match (method, segments) {
        (&Method::POST, ["api", "requests"]) => create(app, requester, request.body(), now).await,
        (&Method::GET, ["api", "requests", id]) => status(app, requester, id, now).await,
        (&Method::POST, ["api", "requests", id, "withdraw"]) => {
            end(app, requester, id, End::Withdrawn, now).await
        }
        (&Method::GET, ["api", "requests", id, "release"]) => {
            release(app, requester, id, now).await
        }
        (&Method::POST, ["api", "requests", id, "acknowledge"]) => {
            end(app, requester, id, End::Completed, now).await
        }
        _ => Err(problem::ROUTE),
    }
}

/// Adds the MAC of `response` under `key`, for the call with `nonce`.
async fn signed(
    response: Response<Full<Bytes>>,
    key: &[u8],
    nonce: &[u8; NONCE_BYTES],
) -> Response<Full<Bytes>> {
    let (mut parts, body) = response.into_parts();
    let body = body
        .collect()
        .await
        .map(http_body_util::Collected::to_bytes)
        .unwrap_or_default();
    let mac = proof::Answer {
        nonce,
        status: parts.status.as_u16(),
        body: &body,
    }
    .sign(key);
    if let Ok(mac) = http::HeaderValue::from_str(&base64url(&mac)) {
        parts.headers.insert(MAC_HEADER, mac);
    }
    Response::from_parts(parts, Full::new(body))
}

fn json<T: serde::Serialize>(status: StatusCode, value: &T) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(value).unwrap_or_default();
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    response
}

fn status_of<S: Stores>(app: &App<S>, request: &Request) -> RequestStatus {
    RequestStatus {
        id: request.id.to_string(),
        link: app.link(&request.id),
        state: request.state,
        credential: request.asked.credential.clone(),
        expires_at: request.expires,
        ends_at: request.ends,
    }
}

/// Refusal of a store error, or of a transition.
pub(crate) fn refused(refused: TransitionRefused) -> Refusal {
    match refused {
        TransitionRefused::NotFound => problem::NOT_FOUND,
        TransitionRefused::WrongState(_) => problem::WRONG_STATE,
        TransitionRefused::ChallengeUnknown | TransitionRefused::ChallengeOtherRequest => {
            problem::CHALLENGE
        }
        TransitionRefused::NoRelease => problem::NO_RELEASE,
        TransitionRefused::Store(error) => unavailable(error),
        _ => problem::UNAVAILABLE,
    }
}

/// Refusal of a store error: unknown when the store may have written.
pub(crate) fn unavailable(error: StoreError) -> Refusal {
    match error {
        StoreError::Unknown => problem::UNKNOWN,
        StoreError::Unavailable | _ => problem::UNAVAILABLE,
    }
}

/// Whether `code` is a format character, which a page shows as nothing or
/// uses to reorder the text around it.
const fn is_hidden(code: u32) -> bool {
    matches!(
        code,
        0x00AD
            | 0x061C
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0xE0000..=0xE007F
    )
}

/// The refusal of a `field` that holds a format character, which names
/// the first one.
fn hidden_text(field: &str, text: &str) -> Result<(), Refusal> {
    match text.chars().map(u32::from).find(|code| is_hidden(*code)) {
        Some(code) => Err(problem::HIDDEN_TEXT.saying(format!(
            "the {field} holds U+{code:04X}, a character that the page would not show; send it without that character"
        ))),
        None => Ok(()),
    }
}

fn parse(
    app_credentials: &[String],
    requester: &Requester,
    body: &[u8],
) -> Result<NewRequest, Refusal> {
    let asked: Asked = serde_json::from_slice(body).map_err(|_| problem::INVALID)?;
    let text_ok = |text: &str| {
        !text.trim().is_empty()
            && text.chars().count() <= MAX_TEXT
            && !text.chars().any(char::is_control)
    };
    if !text_ok(&asked.purpose) || !text_ok(&asked.session) {
        return Err(problem::INVALID);
    }
    hidden_text("purpose", &asked.purpose)?;
    hidden_text("session", &asked.session)?;
    if asked.duration_seconds == 0 || asked.duration_seconds > MAX_DURATION_SECONDS {
        return Err(problem::INVALID);
    }
    if !app_credentials.contains(&asked.credential) {
        return Err(problem::CREDENTIAL);
    }
    let public_key = from_base64url(&asked.public_key)
        .and_then(|bytes| PublicKey::from_slice(&bytes))
        .ok_or(problem::INVALID)?;
    release::check_key(&public_key).map_err(|_| problem::INVALID)?;
    Ok(NewRequest {
        bytes: body.to_vec(),
        requester: requester.id.clone(),
        session: asked.session,
        credential: asked.credential,
        purpose: asked.purpose,
        duration: SignedDuration::from_secs(i64::from(asked.duration_seconds)),
        public_key,
    })
}

async fn create<S: Stores>(
    app: &App<S>,
    requester: &Requester,
    body: &[u8],
    now: Timestamp,
) -> Result<Response<Full<Bytes>>, Refusal> {
    let new = parse(&app.inner().credentials, requester, body)?;
    let created = app
        .inner()
        .stores
        .requests()
        .create(new, now)
        .await
        .map_err(|refused| match refused {
            CreateRefused::SessionFull => problem::SESSION_FULL,
            CreateRefused::RequesterFull => problem::REQUESTER_FULL,
            CreateRefused::Blocked { until } => problem::BLOCKED.saying(format!(
                "the owner refused this credential for this requester; ask again from {until}"
            )),
            CreateRefused::Store(_) | _ => problem::UNAVAILABLE,
        })?;
    tracing::info!(request = %created.id, state = created.state.name(), "stored a request");
    Ok(json(StatusCode::CREATED, &status_of(app, &created)))
}

/// The requester's own request with the ID that `text` spells.
async fn own<S: Stores>(
    app: &App<S>,
    requester: &Requester,
    text: &str,
    now: Timestamp,
) -> Result<Request, Refusal> {
    let id = RequestId::parse(text).ok_or(problem::NOT_FOUND)?;
    let request = app
        .inner()
        .stores
        .requests()
        .get(&id, now)
        .await
        .map_err(unavailable)?;
    request
        .filter(|request| request.asked.requester == requester.id)
        .ok_or(problem::NOT_FOUND)
}

async fn status<S: Stores>(
    app: &App<S>,
    requester: &Requester,
    id: &str,
    now: Timestamp,
) -> Result<Response<Full<Bytes>>, Refusal> {
    let request = own(app, requester, id, now).await?;
    Ok(json(StatusCode::OK, &status_of(app, &request)))
}

async fn end<S: Stores>(
    app: &App<S>,
    requester: &Requester,
    id: &str,
    end: End,
    now: Timestamp,
) -> Result<Response<Full<Bytes>>, Refusal> {
    let request = own(app, requester, id, now).await?;
    let ended = app
        .inner()
        .stores
        .requests()
        .finish(&request.id, end, now)
        .await
        .map_err(refused)?;
    tracing::info!(request = %ended.id, state = ended.state.name(), "ended a request");
    Ok(json(StatusCode::OK, &status_of(app, &ended)))
}

async fn release<S: Stores>(
    app: &App<S>,
    requester: &Requester,
    id: &str,
    now: Timestamp,
) -> Result<Response<Full<Bytes>>, Refusal> {
    let request = own(app, requester, id, now).await?;
    let sealed = match (request.state, &request.release) {
        (State::Approved, Some(kept)) => recorded(app, &request, kept.clone(), now).await?,
        (State::Approved, None) => {
            let made = app
                .inner()
                .stores
                .action()
                .perform(&request)
                .await
                .map_err(|_| problem::UNAVAILABLE)?;
            recorded(app, &request, made, now).await?
        }
        (State::Pending, _) => return Err(problem::NO_RELEASE),
        (State::Denied | State::Expired | State::Withdrawn | State::Completed, _) => {
            return Err(problem::WRONG_STATE);
        }
    };
    tracing::info!(request = %request.id, "sent a release");
    Ok(json(
        StatusCode::OK,
        &Release {
            id: request.id.to_string(),
            encapsulated_key: base64url(&sealed.encapsulated_key),
            ciphertext: base64url(&sealed.ciphertext),
        },
    ))
}

/// How many release entries, first sends and resends, the request's audit
/// holds.
async fn sends<S: Stores>(app: &App<S>, request: &Request) -> Result<usize, Refusal> {
    let audit = app
        .inner()
        .stores
        .requests()
        .audit(&request.id)
        .await
        .map_err(unavailable)?;
    Ok(audit
        .iter()
        .filter(|entry| entry.event != AuditEvent::Moved)
        .count())
}

/// Records that `release` is sent, which writes its audit entry, and
/// returns the release the store keeps.
///
/// When the store cannot tell whether it wrote, the server reads again. It
/// sends the kept release only when the request is still approved and its
/// audit holds a new release entry, the one this send wrote. Otherwise it
/// answers `countersign::store::unknown`, and the command reads again.
async fn recorded<S: Stores>(
    app: &App<S>,
    request: &Request,
    release: SealedRelease,
    now: Timestamp,
) -> Result<SealedRelease, Refusal> {
    let requests = app.inner().stores.requests();
    let before = sends(app, request).await?;
    match requests.record_release(&request.id, release, now).await {
        Ok(kept) => Ok(kept),
        Err(TransitionRefused::Store(StoreError::Unknown)) => {
            let read = requests
                .get(&request.id, now)
                .await
                .ok()
                .flatten()
                .filter(|read| read.state == State::Approved)
                .and_then(|read| read.release)
                .ok_or(problem::UNKNOWN)?;
            if sends(app, request).await? > before {
                Ok(read)
            } else {
                Err(problem::UNKNOWN)
            }
        }
        Err(other) => Err(refused(other)),
    }
}
