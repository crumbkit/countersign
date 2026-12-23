//! The countersign command against a real countersign server on a free
//! port of this machine. A software passkey stands in for Touch ID, and
//! each test keeps its key file and its usage log, under XDG_STATE_HOME, in
//! a folder of its own.

#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "an integration test fails by panicking, and clippy's test allowances cover only #[test] functions, not their helpers"
)]

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use bytes::Bytes;
use countersign_core::clock;
use countersign_core::memory::{DummyCredential, MemoryPasskeys, MemoryRequests};
use countersign_core::{Limits, RequesterId};
use countersign_passkey::PasskeyVerifier;
use countersign_server::{App, Backend, Config, Listeners, Requester};
use http::Method;
use http_body_util::BodyExt as _;
use secrecy::{ExposeSecret as _, SecretString};
use tokio::io::{AsyncBufReadExt as _, BufReader};
use tokio::process::{Child, Command};
use url::Url;
use webauthn_authenticator_rs::WebauthnAuthenticator as _;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;

const KEY: &str = "end-to-end-requester-key-0123456789ab";

type TestApp = App<Backend<MemoryRequests, MemoryPasskeys, PasskeyVerifier, DummyCredential>>;

/// A server on a free port, the dummy value it releases, a folder for the
/// key file and the usage log, and a stop signal.
struct Running {
    app: TestApp,
    port: u16,
    value: String,
    folder: tempfile::TempDir,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    serving: tokio::task::JoinHandle<()>,
}

impl Running {
    #[expect(
        clippy::disallowed_methods,
        reason = "the test owns its server task and joins it in stop"
    )]
    async fn start() -> Self {
        let listeners = Listeners::bind(0).unwrap();
        let port = listeners.port();
        let dummy = DummyCredential::new().unwrap();
        let value = dummy.value().expose_secret().to_owned();
        let config = Config {
            port,
            requesters: vec![Requester {
                id: RequesterId("this-mac".to_owned()),
                label: "this Mac".to_owned(),
                key: SecretString::from(KEY),
            }],
            time_zone: jiff::tz::TimeZone::UTC,
            limits: Limits::SLICE_1,
        };
        let backend = Backend {
            requests: MemoryRequests::new(Limits::SLICE_1),
            passkeys: MemoryPasskeys::new(),
            verifier: PasskeyVerifier::for_localhost(port).unwrap(),
            action: dummy,
            credentials: vec![DummyCredential::NAME.to_owned()],
        };
        let app = App::new(config, backend);
        let folder = tempfile::tempdir().unwrap();
        std::fs::write(folder.path().join("requester-key"), format!("{KEY}\n")).unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let serving = tokio::spawn({
            let app = app.clone();
            async move {
                listeners
                    .serve(app, async {
                        let _ = stopped.await;
                    })
                    .await
                    .unwrap();
            }
        });
        Self {
            app,
            port,
            value,
            folder,
            stop: Some(stop),
            serving,
        }
    }

    async fn stop(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let _ = tokio::time::timeout(Duration::from_secs(10), &mut self.serving).await;
    }

    fn origin(&self) -> String {
        format!("http://localhost:{}", self.port)
    }

    fn key_file(&self) -> PathBuf {
        self.folder.path().join("requester-key")
    }

    /// Starts the countersign binary with `args`, its server flags, and its
    /// state and usage log in the test's folder.
    fn countersign(&self, args: &[&str]) -> Child {
        let port = self.port.to_string();
        let key_file = self.key_file();
        let mut command = Command::new(env!("CARGO_BIN_EXE_countersign"));
        command
            .args(args)
            .args(["--port", &port, "--key-file"])
            .arg(&key_file)
            .env("XDG_STATE_HOME", self.folder.path())
            .env("HOME", self.folder.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        command.spawn().unwrap()
    }

    /// Sends a browser request with this server's `Host` and `Origin`.
    async fn browser(&self, path: &str, body: &serde_json::Value) -> (u16, serde_json::Value) {
        let request = http::Request::builder()
            .method(Method::POST)
            .uri(path)
            .header("host", format!("localhost:{}", self.port))
            .header("origin", self.origin())
            .body(Bytes::from(body.to_string()))
            .unwrap();
        let answer = self.app.handle(request, clock::now()).await;
        let status = answer.status().as_u16();
        let bytes = answer.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }

    /// Enrols a software passkey through the enrolment routes.
    async fn enrol(&self) -> SoftPasskey {
        let code = self.app.issue_setup_code(clock::now()).await.unwrap();
        let code = code.secret().expose_secret().to_owned();
        let (status, begun) = self
            .browser("/enrol/begin", &serde_json::json!({"code": code}))
            .await;
        assert_eq!(status, 200, "{begun}");
        let mut authenticator = SoftPasskey::new(true);
        let options = serde_json::from_value(begun["options"].clone()).unwrap();
        let credential = authenticator
            .do_registration(Url::parse(&self.origin()).unwrap(), options)
            .unwrap();
        let body =
            serde_json::json!({"check": begun["check"], "code": code, "credential": credential});
        let (status, finished) = self.browser("/enrol/finish", &body).await;
        assert_eq!(status, 200, "{finished}");
        authenticator
    }

    async fn approve(&self, id: &str, authenticator: &mut SoftPasskey) {
        let (status, begun) = self
            .browser(&format!("/r/{id}/approve/begin"), &serde_json::json!({}))
            .await;
        assert_eq!(status, 200, "{begun}");
        let options = serde_json::from_value(begun["options"].clone()).unwrap();
        let credential = authenticator
            .do_authentication(Url::parse(&self.origin()).unwrap(), options)
            .unwrap();
        let body = serde_json::json!({"challenge": begun["challenge"], "credential": credential});
        let (status, finished) = self
            .browser(&format!("/r/{id}/approve/finish"), &body)
            .await;
        assert_eq!(status, 200, "{finished}");
    }

    async fn refuse(&self, id: &str) {
        let request = http::Request::builder()
            .method(Method::POST)
            .uri(format!("/r/{id}/refuse"))
            .header("host", format!("localhost:{}", self.port))
            .header("origin", self.origin())
            .body(Bytes::new())
            .unwrap();
        let answer = self.app.handle(request, clock::now()).await;
        assert_eq!(answer.status().as_u16(), 303);
    }
}

/// What a finished child printed.
struct Printed {
    code: i32,
    stdout: String,
    stderr: String,
}

/// A running child whose stderr's first line named the request's link.
struct Asked {
    child: Child,
    id: String,
    link: String,
    rest: tokio::task::JoinHandle<String>,
}

/// Reads the first line of the child's stderr, which names the link, and
/// keeps reading the rest so the child never blocks on a full pipe.
#[expect(
    clippy::disallowed_methods,
    reason = "the test reads the child's stderr in a task it joins"
)]
async fn asked(mut child: Child) -> Asked {
    let stderr = child.stderr.take().unwrap();
    let mut lines = BufReader::new(stderr).lines();
    let line = tokio::time::timeout(Duration::from_secs(30), lines.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let link = line
        .split_whitespace()
        .find(|word| word.starts_with("http://"))
        .unwrap()
        .to_owned();
    let id = link.rsplit('/').next().unwrap().to_owned();
    let rest = tokio::spawn(async move {
        let mut rest = String::new();
        while let Ok(Some(line)) = lines.next_line().await {
            rest.push_str(&line);
            rest.push('\n');
        }
        rest
    });
    Asked {
        child,
        id,
        link,
        rest,
    }
}

impl Asked {
    async fn finished(self) -> Printed {
        let mut printed = finished(self.child).await;
        printed.stderr = self.rest.await.unwrap();
        printed
    }
}

/// Waits for the child and returns what it printed.
async fn finished(child: Child) -> Printed {
    let output = tokio::time::timeout(Duration::from_secs(60), child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    Printed {
        code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8(output.stdout).unwrap(),
        stderr: String::from_utf8(output.stderr).unwrap(),
    }
}

/// The code of the failure document that a `--json` run prints on stdout.
fn code_of(printed: &Printed) -> String {
    let document = json(&printed.stdout);
    assert_eq!(
        document["schema"], "countersign/failure/v1",
        "{}",
        printed.stdout
    );
    document["code"].as_str().unwrap_or_default().to_owned()
}

fn json(text: &str) -> serde_json::Value {
    serde_json::from_str(text).unwrap_or_else(|error| panic!("{error}: {text}"))
}

const ASK: &[&str] = &[
    "request",
    "--credential",
    "COUNTERSIGN_DUMMY",
    "--purpose",
    "Try the approval flow",
    "--for",
    "1h",
    "--json",
];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[expect(
    clippy::disallowed_methods,
    reason = "the test reads the usage log that the runs wrote"
)]
async fn request_prints_the_dummy_value_once_the_owner_approves_with_a_passkey() {
    let running = Running::start().await;
    let mut authenticator = running.enrol().await;
    let asked = asked(running.countersign(ASK)).await;
    assert_eq!(
        asked.link,
        format!("http://localhost:{}/r/{}", running.port, asked.id)
    );
    running.approve(&asked.id, &mut authenticator).await;
    let id = asked.id.clone();
    let printed = asked.finished().await;
    assert_eq!(printed.code, 0, "{}", printed.stderr);
    let document = &json(&printed.stdout)["data"];
    assert_eq!(document["id"], id.as_str());
    assert_eq!(document["credential"], "COUNTERSIGN_DUMMY");
    assert_eq!(document["value"], running.value.as_str());
    assert!(
        !printed.stderr.contains(&running.value),
        "stderr never holds the value"
    );

    // The command acknowledged the release, so the request is completed,
    // and wait prints that state with no value.
    let waited = finished(running.countersign(&["wait", &id, "--json"])).await;
    assert_eq!(waited.code, 0, "{}{}", waited.stdout, waited.stderr);
    assert_eq!(json(&waited.stdout)["data"]["state"], "completed");
    assert!(
        !waited.stdout.contains(&running.value),
        "wait never prints a value"
    );

    // The usage log records both runs and never the value.
    let log =
        std::fs::read_to_string(running.folder.path().join("countersign/usage.jsonl")).unwrap();
    assert_eq!(log.lines().count(), 2, "{log}");
    assert!(
        !log.contains(&running.value),
        "the usage log never holds a value"
    );
    running.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_fails_with_the_denied_code_when_the_owner_refuses() {
    let running = Running::start().await;
    let asked = asked(running.countersign(ASK)).await;
    running.refuse(&asked.id).await;
    let printed = asked.finished().await;
    assert_ne!(printed.code, 0);
    assert_eq!(code_of(&printed), "countersign::requests::denied");
    running.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn withdraw_ends_a_pending_request_and_request_then_fails_as_withdrawn() {
    let running = Running::start().await;
    let asked = asked(running.countersign(ASK)).await;
    let withdrawn = finished(running.countersign(&["withdraw", &asked.id, "--json"])).await;
    assert_eq!(withdrawn.code, 0, "{}", withdrawn.stderr);
    assert_eq!(json(&withdrawn.stdout)["data"]["state"], "withdrawn");
    let printed = asked.finished().await;
    assert_ne!(printed.code, 0);
    assert_eq!(code_of(&printed), "countersign::requests::withdrawn");
    running.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[expect(
    clippy::disallowed_methods,
    reason = "the test replaces the key file with a wrong key"
)]
async fn a_wrong_requester_key_is_refused_by_the_server() {
    let running = Running::start().await;
    std::fs::write(running.key_file(), "another-key").unwrap();
    let printed = finished(running.countersign(ASK)).await;
    assert_ne!(printed.code, 0);
    assert_eq!(code_of(&printed), "countersign::server::refused");
    assert!(
        printed.stdout.contains("countersign::requesters::refused"),
        "{}",
        printed.stdout
    );
    running.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_credential_other_than_the_dummy_is_refused_before_any_call() {
    let running = Running::start().await;
    let printed = finished(running.countersign(&[
        "request",
        "--credential",
        "REAL_TOKEN",
        "--purpose",
        "Deploy",
        "--for",
        "1h",
        "--json",
    ]))
    .await;
    assert_ne!(printed.code, 0);
    assert_eq!(code_of(&printed), "countersign::credentials::not_dummy");
    running.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[expect(
    clippy::disallowed_methods,
    reason = "the test writes a key file for a server that has stopped"
)]
async fn a_stopped_server_is_reported_as_unreachable() {
    let running = Running::start().await;
    let port = running.port;
    running.stop().await;
    let folder = tempfile::tempdir().unwrap();
    let key_file = folder.path().join("requester-key");
    std::fs::write(&key_file, KEY).unwrap();
    let folder = folder.path();
    let child = Command::new(env!("CARGO_BIN_EXE_countersign"))
        .args([
            "wait",
            "Hk3x9QmZt2bW7cVnR4pLsA",
            "--json",
            "--port",
            &port.to_string(),
            "--key-file",
        ])
        .arg(&key_file)
        .env("XDG_STATE_HOME", folder)
        .env("COUNTERSIGN_USAGE_LOG", "off")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let printed = finished(child).await;
    assert_ne!(printed.code, 0);
    assert_eq!(code_of(&printed), "countersign::server::unreachable");
}
