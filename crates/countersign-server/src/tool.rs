//! The tool routes under `/api/`, which the countersign command calls. Each
//! needs the requester key and refuses a request that carries an `Origin`.
//! A requester reads, withdraws and fetches only its own requests.

use bytes::Bytes;
use countersign_contract::{MAX_DURATION_SECONDS, NewRequest as Asked, Release, RequestStatus};
use countersign_core::ids::{base64url, from_base64url};
use countersign_core::{
    Action as _, CreateRefused, End, NewRequest, PublicKey, Request, RequestId, Requests as _,
    State, StoreError, TransitionRefused,
};
use http::{Method, Response, StatusCode};
use http_body_util::Full;
use jiff::{SignedDuration, Timestamp};

use crate::app::{App, Stores};
use crate::config::Requester;
use crate::guard::{self, Origin};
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
    let Some(requester) = guard::requester(request.headers(), config) else {
        tracing::info!(
            code = problem::REQUESTER.code,
            "refused a tool request without a known key"
        );
        return problem::REQUESTER.json();
    };
    let result = match (method, segments) {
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
    };
    result.unwrap_or_else(Refusal::json)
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
        TransitionRefused::Store(_) | _ => problem::UNAVAILABLE,
    }
}

fn unavailable(_: StoreError) -> Refusal {
    problem::UNAVAILABLE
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
    if asked.duration_seconds == 0 || asked.duration_seconds > MAX_DURATION_SECONDS {
        return Err(problem::INVALID);
    }
    if !app_credentials.contains(&asked.credential) {
        return Err(problem::CREDENTIAL);
    }
    let public_key = from_base64url(&asked.public_key)
        .and_then(|bytes| PublicKey::from_slice(&bytes))
        .ok_or(problem::INVALID)?;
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
            CreateRefused::ServerFull => problem::SERVER_FULL,
            CreateRefused::Blocked { .. } => problem::BLOCKED,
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
        (State::Approved, Some(kept)) => kept.clone(),
        (State::Approved, None) => {
            let made = app
                .inner()
                .stores
                .action()
                .perform(&request)
                .await
                .map_err(|_| problem::UNAVAILABLE)?;
            app.inner()
                .stores
                .requests()
                .record_release(&request.id, made, now)
                .await
                .map_err(refused)?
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
