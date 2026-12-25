//! The test server: an [`App`] on the in-memory stores, two requesters, and
//! helpers that send requests to it.

use bytes::Bytes;
use countersign_contract::{
    MAC_HEADER, NONCE_HEADER, NewRequest, REQUESTER_HEADER, Release, RequestStatus,
    TIMESTAMP_HEADER,
};
use countersign_core::ids::{base64url, from_base64url, random};
use countersign_core::memory::{DummyCredential, MemoryPasskeys, MemoryRequests};
use countersign_core::proof;
use countersign_core::testing::{Faulty, start};
use countersign_core::{Limits, ReleaseKey, RequestId, RequesterId, SealedRelease};
use countersign_passkey::PasskeyVerifier;
use countersign_server::{App, Backend, Config, Requester};
use http::{Method, Request, Response};
use http_body_util::{BodyExt as _, Full};
use jiff::Timestamp;
use jiff::tz::TimeZone;
use secrecy::{ExposeSecret as _, SecretString};
use url::Url;
use webauthn_authenticator_rs::WebauthnAuthenticator as _;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;

pub(crate) const PORT: u16 = 8471;
pub(crate) const ORIGIN: &str = "http://localhost:8471";
pub(crate) const MAC_KEY: &str = "mac-requester-key-0123456789abcdef";
pub(crate) const OTHER_KEY: &str = "other-requester-key-0123456789abcd";

pub(crate) type TestApp =
    App<Backend<Faulty<MemoryRequests>, MemoryPasskeys, PasskeyVerifier, DummyCredential>>;

/// A test server and what a test needs to drive it.
pub(crate) struct Server {
    pub(crate) app: TestApp,
    pub(crate) value: String,
}

/// An answer, with its body read.
pub(crate) struct Answer {
    pub(crate) status: u16,
    pub(crate) headers: http::HeaderMap,
    pub(crate) body: String,
    /// Whether the answer carries the MAC of a tool call's key and nonce.
    pub(crate) signed: bool,
}

/// What a signed tool call carries, which a test may change before it is
/// sent.
#[derive(Clone)]
pub(crate) struct Proof {
    pub(crate) requester: String,
    pub(crate) nonce: [u8; proof::NONCE_BYTES],
    pub(crate) timestamp: i64,
    pub(crate) mac: String,
}

impl Proof {
    /// The proof of a call under `key` at `now`, with a fresh nonce.
    pub(crate) fn of(method: &Method, path: &str, key: &str, body: &str, now: Timestamp) -> Self {
        Self::with_nonce(method, path, key, body, now, random().unwrap())
    }

    /// The proof of a call under `key` at `now` with `nonce`.
    pub(crate) fn with_nonce(
        method: &Method,
        path: &str,
        key: &str,
        body: &str,
        now: Timestamp,
        nonce: [u8; proof::NONCE_BYTES],
    ) -> Self {
        let requester = proof::key_id(key.as_bytes());
        let timestamp = now.as_second();
        let mac = proof::Call {
            requester: &requester,
            method: method.as_str(),
            path,
            nonce: &nonce,
            timestamp,
            body: body.as_bytes(),
        }
        .sign(key.as_bytes());
        Self {
            requester,
            nonce,
            timestamp,
            mac: base64url(&mac),
        }
    }
}

impl Answer {
    pub(crate) fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap_or(serde_json::Value::Null)
    }

    pub(crate) fn code(&self) -> String {
        self.json()["code"].as_str().unwrap_or_default().to_owned()
    }
}

fn config(port: u16) -> Config {
    Config {
        port,
        requesters: vec![
            Requester {
                id: RequesterId("mac".to_owned()),
                label: "this Mac".to_owned(),
                key: SecretString::from(MAC_KEY),
            },
            Requester {
                id: RequesterId("other".to_owned()),
                label: "the other Mac".to_owned(),
                key: SecretString::from(OTHER_KEY),
            },
        ],
        time_zone: TimeZone::UTC,
        limits: Limits::SLICE_1,
    }
}

impl Server {
    pub(crate) fn new() -> Self {
        Self::on_port(PORT)
    }

    pub(crate) fn on_port(port: u16) -> Self {
        let dummy = DummyCredential::new().unwrap();
        let value = dummy.value().expose_secret().to_owned();
        let backend = Backend {
            requests: Faulty::new(MemoryRequests::new(Limits::SLICE_1)),
            passkeys: MemoryPasskeys::new(),
            verifier: PasskeyVerifier::for_localhost(port).unwrap(),
            action: dummy,
            credentials: vec![DummyCredential::NAME.to_owned()],
        };
        Self {
            app: App::new(config(port), backend).unwrap(),
            value,
        }
    }

    /// Sends one request with the headers given, at `now`.
    pub(crate) async fn send(
        &self,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
        now: Timestamp,
    ) -> Answer {
        let mut request = Request::builder().method(method).uri(path);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request.body(Bytes::from(body.to_owned())).unwrap();
        read(self.app.handle(request, now).await).await
    }

    /// A browser request: this server's `Host` and `Origin`.
    pub(crate) async fn browser(
        &self,
        method: Method,
        path: &str,
        body: &str,
        now: Timestamp,
    ) -> Answer {
        self.send(
            method,
            path,
            &[("host", "localhost:8471"), ("origin", ORIGIN)],
            body,
            now,
        )
        .await
    }

    /// A tool request signed with `key`, without an `Origin`.
    pub(crate) async fn tool(
        &self,
        method: Method,
        path: &str,
        key: &str,
        body: &str,
        now: Timestamp,
    ) -> Answer {
        let proof = Proof::of(&method, path, key, body, now);
        self.proved(method, path, key, &proof, body, now).await
    }

    /// A tool request that carries `proof`, without an `Origin`. The answer
    /// is checked for the MAC of `key` and the proof's nonce.
    pub(crate) async fn proved(
        &self,
        method: Method,
        path: &str,
        key: &str,
        proof: &Proof,
        body: &str,
        now: Timestamp,
    ) -> Answer {
        let nonce = base64url(&proof.nonce);
        let timestamp = proof.timestamp.to_string();
        let mut answer = self
            .send(
                method,
                path,
                &[
                    ("host", "localhost:8471"),
                    (REQUESTER_HEADER, &proof.requester),
                    (NONCE_HEADER, &nonce),
                    (TIMESTAMP_HEADER, &timestamp),
                    (MAC_HEADER, &proof.mac),
                ],
                body,
                now,
            )
            .await;
        let mac = answer
            .headers
            .get(MAC_HEADER)
            .and_then(|mac| mac.to_str().ok())
            .and_then(from_base64url);
        answer.signed = mac.is_some_and(|mac| {
            proof::Answer {
                nonce: &proof.nonce,
                status: answer.status,
                body: answer.body.as_bytes(),
            }
            .verify(key.as_bytes(), &mac)
        });
        answer
    }

    /// Creates a request from the Mac in `session`, and returns its status
    /// and the key that its release opens with.
    pub(crate) async fn ask(&self, session: &str, now: Timestamp) -> (RequestStatus, ReleaseKey) {
        let key = ReleaseKey::generate();
        let body = serde_json::to_string(&NewRequest {
            credential: DummyCredential::NAME.to_owned(),
            purpose: "Run the dummy test".to_owned(),
            session: session.to_owned(),
            duration_seconds: 7200,
            public_key: base64url(&key.public_key().0),
        })
        .unwrap();
        let answer = self
            .tool(Method::POST, "/api/requests", MAC_KEY, &body, now)
            .await;
        assert_eq!(answer.status, 201, "{}", answer.body);
        (serde_json::from_str(&answer.body).unwrap(), key)
    }

    /// Enrols a software passkey through the enrolment routes.
    pub(crate) async fn enrol(&self, now: Timestamp) -> SoftPasskey {
        let code = self.app.issue_setup_code(now).await.unwrap();
        let code = code.secret().expose_secret().to_owned();
        let begun = self
            .browser(
                Method::POST,
                "/enrol/begin",
                &serde_json::json!({"code": code}).to_string(),
                now,
            )
            .await;
        assert_eq!(begun.status, 200, "{}", begun.body);
        let begun = begun.json();
        let mut authenticator = SoftPasskey::new(true);
        let options = serde_json::from_value(begun["options"].clone()).unwrap();
        let credential = authenticator
            .do_registration(Url::parse(ORIGIN).unwrap(), options)
            .unwrap();
        let body =
            serde_json::json!({"check": begun["check"], "code": code, "credential": credential});
        let finished = self
            .browser(Method::POST, "/enrol/finish", &body.to_string(), now)
            .await;
        assert_eq!(finished.status, 200, "{}", finished.body);
        authenticator
    }

    /// Begins an approval of `id` and answers it with `authenticator`.
    /// Returns the finish route's answer.
    pub(crate) async fn approve(
        &self,
        id: &str,
        authenticator: &mut SoftPasskey,
        now: Timestamp,
    ) -> Answer {
        let begun = self
            .browser(Method::POST, &format!("/r/{id}/approve/begin"), "{}", now)
            .await;
        assert_eq!(begun.status, 200, "{}", begun.body);
        let begun = begun.json();
        let options = serde_json::from_value(begun["options"].clone()).unwrap();
        let credential = authenticator
            .do_authentication(Url::parse(ORIGIN).unwrap(), options)
            .unwrap();
        let body = serde_json::json!({"challenge": begun["challenge"], "credential": credential});
        self.browser(
            Method::POST,
            &format!("/r/{id}/approve/finish"),
            &body.to_string(),
            now,
        )
        .await
    }

    /// Fetches the release of `id` and opens it with `key`.
    pub(crate) async fn fetch(
        &self,
        id: &str,
        key: &ReleaseKey,
        now: Timestamp,
    ) -> (Answer, Option<String>) {
        let answer = self
            .tool(
                Method::GET,
                &format!("/api/requests/{id}/release"),
                MAC_KEY,
                "",
                now,
            )
            .await;
        if answer.status != 200 {
            return (answer, None);
        }
        let release: Release = serde_json::from_str(&answer.body).unwrap();
        let sealed = SealedRelease {
            encapsulated_key: from_base64url(&release.encapsulated_key).unwrap(),
            ciphertext: from_base64url(&release.ciphertext).unwrap(),
        };
        let id = RequestId::parse(id).unwrap();
        let value = key
            .open(&id, &sealed)
            .ok()
            .map(|value| String::from_utf8(value.expose_secret().to_vec()).unwrap());
        (answer, value)
    }
}

pub(crate) async fn read(response: Response<Full<Bytes>>) -> Answer {
    let (parts, body) = response.into_parts();
    let body = body
        .collect()
        .await
        .map(|body| body.to_bytes())
        .unwrap_or_default();
    Answer {
        status: parts.status.as_u16(),
        headers: parts.headers,
        body: String::from_utf8_lossy(&body).into_owned(),
        signed: false,
    }
}

pub(crate) fn now() -> Timestamp {
    start()
}

/// What the `<template>` of `page` for `token` holds: the screen that the
/// page's script shows in place of the pending screen when the server
/// refuses an approval. A token is a refusal code, or a code after
/// `begin:` or `finish:` for a refusal from that step of an approval.
/// `None` when no template lists the token, and the script then reloads
/// the page.
pub(crate) fn template_for<'a>(page: &'a str, token: &str) -> Option<&'a str> {
    page.split("<template data-for=\"")
        .skip(1)
        .find_map(|rest| {
            let (tokens, rest) = rest.split_once("\">")?;
            tokens
                .split(' ')
                .any(|listed| listed == token)
                .then(|| rest.split("</template>").next().unwrap())
        })
}

/// What the `<template>` of `page` for `token` holds, which must exist.
pub(crate) fn template<'a>(page: &'a str, token: &str) -> &'a str {
    let found = template_for(page, token);
    assert!(
        found.is_some(),
        "the page has no template for {token}:\n{page}"
    );
    found.unwrap()
}
