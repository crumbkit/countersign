//! The browser routes: the approval page, enrolment, the passkey check,
//! refusal and the page's own assets. Each POST needs this server's
//! `Origin`; opening a page needs nothing, because a page shows names and
//! never a value.

use bytes::Bytes;
use countersign_core::approval::{self, ApprovalRefused};
use countersign_core::setup;
use countersign_core::{
    Challenge, ChallengeId, End, EnrolRefused, EnrolmentCheck, Passkeys as _, Request, RequestId,
    Requests as _, State, StoreError, StoredPasskey, TransitionRefused, Verifier as _,
    VerifierError,
};
use http::{Method, Response, StatusCode};
use http_body_util::Full;
use jiff::Timestamp;
use serde::Deserialize;

use crate::app::{App, Stores, changes_state};
use crate::guard::{self, Origin};
use crate::page;
use crate::problem::{self, Refusal};
use crate::tool::{refused, unavailable};

/// The name every enrolled passkey has on the page.
const PASSKEY_NAME: &str = "your passkey for localhost";

const CSS: &str = include_str!("../assets/countersign.css");
const JS: &str = include_str!("../assets/countersign.js");

pub(crate) async fn route<S: Stores>(
    app: &App<S>,
    method: &Method,
    segments: &[&str],
    request: http::Request<Bytes>,
    now: Timestamp,
) -> Response<Full<Bytes>> {
    if changes_state(method)
        && guard::origin(request.headers(), &app.inner().config) != Origin::Ours
    {
        tracing::info!(
            code = problem::ORIGIN.code,
            "refused a browser request from another origin"
        );
        return problem::ORIGIN.json();
    }
    let body = request.body();
    let result = match (method, segments) {
        (&Method::GET, ["enrol"]) => Ok(page::html(StatusCode::OK, &page::enrol())),
        (&Method::POST, ["enrol", "begin"]) => enrol_begin(app, body, now).await,
        (&Method::POST, ["enrol", "finish"]) => enrol_finish(app, body, now).await,
        (&Method::GET, ["r", id]) => show(app, id, request.uri().query(), now).await,
        (&Method::POST, ["r", id, "approve", "begin"]) => approve_begin(app, id, now).await,
        (&Method::POST, ["r", id, "approve", "finish"]) => approve_finish(app, id, body, now).await,
        (&Method::POST, ["r", id, "refuse"]) => refuse(app, id, now).await,
        (&Method::GET, ["assets", "countersign.css"]) => Ok(asset(CSS, "text/css; charset=utf-8")),
        (&Method::GET, ["assets", "countersign.js"]) => {
            Ok(asset(JS, "text/javascript; charset=utf-8"))
        }
        _ => Err(problem::ROUTE),
    };
    result.unwrap_or_else(Refusal::json)
}

fn asset(text: &'static str, kind: &'static str) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from_static(text.as_bytes())));
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static(kind),
    );
    response
}

fn json(value: &serde_json::Value) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(value.to_string())));
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    response
}

async fn passkeys<S: Stores>(app: &App<S>) -> Result<Vec<StoredPasskey>, Refusal> {
    app.inner()
        .stores
        .passkeys()
        .list()
        .await
        .map_err(|_| problem::UNAVAILABLE)
}

async fn request_of<S: Stores>(
    app: &App<S>,
    text: &str,
    now: Timestamp,
) -> Result<Request, Refusal> {
    let id = RequestId::parse(text).ok_or(problem::NOT_FOUND)?;
    let request = app.inner().stores.requests().get(&id, now).await;
    request
        .map_err(|_| problem::UNAVAILABLE)?
        .ok_or(problem::NOT_FOUND)
}

async fn show<S: Stores>(
    app: &App<S>,
    id: &str,
    query: Option<&str>,
    now: Timestamp,
) -> Result<Response<Full<Bytes>>, Refusal> {
    let request = match request_of(app, id, now).await {
        Ok(request) => request,
        Err(refusal) if refusal == problem::NOT_FOUND => {
            return Ok(page::html(StatusCode::NOT_FOUND, &page::not_found()));
        }
        Err(refusal) => return Err(refusal),
    };
    // A failed approval returns the page with the code of its refusal.
    // Only a declared code is shown, so the page never repeats other text
    // from the address.
    let failed = query
        .and_then(|query| query.strip_prefix("failed="))
        .map(|code| code.replace("%3A", ":").replace("%3a", ":"))
        .and_then(|code| problem::CODES.iter().find(|known| **known == code))
        .copied();
    let context = page::Context::new(&app.inner().config, now);
    Ok(page::html(
        StatusCode::OK,
        &page::request(&context, &request, failed),
    ))
}

#[derive(Deserialize)]
struct EnrolBegin {
    code: String,
}

#[derive(Deserialize)]
struct EnrolFinish {
    check: String,
    code: String,
    credential: serde_json::Value,
}

#[derive(Deserialize)]
struct ApproveFinish {
    challenge: String,
    credential: serde_json::Value,
}

fn parse<'a, T: Deserialize<'a>>(body: &'a [u8]) -> Result<T, Refusal> {
    serde_json::from_slice(body).map_err(|_| problem::INVALID)
}

fn verifier_refusal(error: &VerifierError) -> Refusal {
    match error {
        VerifierError::NoPasskey => problem::NO_PASSKEY,
        VerifierError::Rejected => problem::NOT_VERIFIED,
        VerifierError::Failed | _ => problem::UNAVAILABLE,
    }
}

async fn enrol_begin<S: Stores>(
    app: &App<S>,
    body: &[u8],
    now: Timestamp,
) -> Result<Response<Full<Bytes>>, Refusal> {
    let asked: EnrolBegin = parse(body)?;
    let existing = passkeys(app).await?;
    if !existing.is_empty() {
        tracing::info!(
            code = problem::ALREADY_ENROLLED.code,
            "refused an enrolment"
        );
        return Err(problem::ALREADY_ENROLLED);
    }
    let code = setup::digest(&asked.code);
    let passkeys_store = app.inner().stores.passkeys();
    let valid = passkeys_store
        .setup_code_valid(&code, now)
        .await
        .map_err(|_| problem::UNAVAILABLE)?;
    if !valid {
        tracing::info!(code = problem::SETUP_CODE.code, "refused an enrolment");
        return Err(problem::SETUP_CODE);
    }
    let (options, state) = app
        .inner()
        .stores
        .verifier()
        .begin_enrolment(&existing)
        .map_err(|error| verifier_refusal(&error))?;
    let id = ChallengeId::new().map_err(|_| problem::UNAVAILABLE)?;
    let expires = now
        .saturating_add(app.inner().config.limits.challenge_life)
        .unwrap_or(now);
    let check = EnrolmentCheck {
        id: id.clone(),
        code,
        state,
        expires,
    };
    passkeys_store
        .add_check(check)
        .await
        .map_err(|_| problem::UNAVAILABLE)?;
    Ok(json(
        &serde_json::json!({"check": id.as_str(), "options": options}),
    ))
}

async fn enrol_finish<S: Stores>(
    app: &App<S>,
    body: &[u8],
    now: Timestamp,
) -> Result<Response<Full<Bytes>>, Refusal> {
    let asked: EnrolFinish = parse(body)?;
    let id = ChallengeId::parse(&asked.check).ok_or(problem::CHALLENGE)?;
    let code = setup::digest(&asked.code);
    let store = app.inner().stores.passkeys();
    if !store
        .setup_code_valid(&code, now)
        .await
        .map_err(|_| problem::UNAVAILABLE)?
    {
        return Err(problem::SETUP_CODE);
    }
    let check = store
        .check(&id, now)
        .await
        .map_err(|_| problem::UNAVAILABLE)?
        .filter(|check| check.code == code)
        .ok_or(problem::CHALLENGE)?;
    let new = app
        .inner()
        .stores
        .verifier()
        .finish_enrolment(&check.state, &asked.credential)
        .map_err(|error| verifier_refusal(&error))?;
    let passkey = StoredPasskey {
        name: PASSKEY_NAME.to_owned(),
        credential_id: new.credential_id,
        data: new.data,
        added: now,
        last_used: None,
    };
    store
        .enrol(&id, &code, passkey, now)
        .await
        .map_err(|refused| match refused {
            EnrolRefused::SetupCode => problem::SETUP_CODE,
            EnrolRefused::Check => problem::CHALLENGE,
            EnrolRefused::AlreadyEnrolled => problem::ALREADY_ENROLLED,
            EnrolRefused::Store(error) => unavailable(error),
            _ => problem::UNAVAILABLE,
        })?;
    tracing::info!("enrolled a passkey");
    Ok(json(&serde_json::json!({"enrolled": true})))
}

async fn approve_begin<S: Stores>(
    app: &App<S>,
    id: &str,
    now: Timestamp,
) -> Result<Response<Full<Bytes>>, Refusal> {
    let request = request_of(app, id, now).await?;
    if request.state != State::Pending {
        return Err(problem::WRONG_STATE);
    }
    let passkeys = passkeys(app).await?;
    let (options, state) = app
        .inner()
        .stores
        .verifier()
        .begin_approval(&passkeys)
        .map_err(|error| verifier_refusal(&error))?;
    let challenge = Challenge {
        id: ChallengeId::new().map_err(|_| problem::UNAVAILABLE)?,
        request: request.id.clone(),
        digest: request.digest,
        state,
        expires: now
            .saturating_add(app.inner().config.limits.challenge_life)
            .unwrap_or(now),
    };
    let challenge_id = challenge.id.clone();
    app.inner()
        .stores
        .requests()
        .add_challenge(challenge, now)
        .await
        .map_err(refused)?;
    Ok(json(
        &serde_json::json!({"challenge": challenge_id.as_str(), "options": options}),
    ))
}

async fn approve_finish<S: Stores>(
    app: &App<S>,
    id: &str,
    body: &[u8],
    now: Timestamp,
) -> Result<Response<Full<Bytes>>, Refusal> {
    let asked: ApproveFinish = parse(body)?;
    let request = request_of(app, id, now).await?;
    let challenge_id = ChallengeId::parse(&asked.challenge).ok_or(problem::CHALLENGE)?;
    let requests = app.inner().stores.requests();
    let challenge = requests
        .challenge(&challenge_id, now)
        .await
        .map_err(|_| problem::UNAVAILABLE)?
        .ok_or(problem::CHALLENGE)?;
    let passkeys = passkeys(app).await?;
    let (approval, used) = approval::check(
        app.inner().stores.verifier(),
        &challenge,
        &request,
        &passkeys,
        &asked.credential,
    )
    .map_err(|refused| match refused {
        ApprovalRefused::OtherRequest => problem::CHALLENGE,
        ApprovalRefused::Verifier(error) => verifier_refusal(&error),
        ApprovalRefused::NotVerified | ApprovalRefused::UnknownPasskey | _ => problem::NOT_VERIFIED,
    })
    .inspect_err(
        |refusal| tracing::info!(request = %request.id, code = refusal.code, "refused an approval"),
    )?;
    let approved = match requests.approve(approval, now).await {
        Ok(approved) => Ok(approved),
        // The store may have written the approval. Reading the request
        // again tells: an approved request answers success, and its one
        // audit entry is the store's own.
        Err(TransitionRefused::Store(StoreError::Unknown)) => requests
            .get(&request.id, now)
            .await
            .ok()
            .flatten()
            .filter(|read| read.state == State::Approved)
            .ok_or(problem::UNKNOWN),
        Err(other) => Err(refused(other)),
    }
    .inspect_err(|refusal| {
        tracing::warn!(request = %request.id, code = refusal.code, "refused an approval");
    })?;
    // The approval stands even when the passkey's counter is not saved.
    if app
        .inner()
        .stores
        .passkeys()
        .record_use(&used.credential_id, used.data, now)
        .await
        .is_err()
    {
        tracing::warn!(request = %approved.id, "the passkey's use was not recorded");
    }
    tracing::info!(request = %approved.id, state = approved.state.name(), "approved a request");
    Ok(json(&serde_json::json!({"state": approved.state.name()})))
}

async fn refuse<S: Stores>(
    app: &App<S>,
    id: &str,
    now: Timestamp,
) -> Result<Response<Full<Bytes>>, Refusal> {
    let request = request_of(app, id, now).await?;
    let ended = app
        .inner()
        .stores
        .requests()
        .finish(&request.id, End::Denied, now)
        .await
        .map_err(refused)?;
    tracing::info!(request = %ended.id, state = ended.state.name(), "refused a request");
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = StatusCode::SEE_OTHER;
    if let Ok(location) = http::HeaderValue::from_str(&format!("/r/{}", ended.id)) {
        response
            .headers_mut()
            .insert(http::header::LOCATION, location);
    }
    Ok(response)
}
