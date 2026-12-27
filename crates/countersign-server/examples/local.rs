//! Starts countersign on this Mac with the dummy credential:
//!
//! ```text
//! cargo run --example local -- [--port 8471] [--key-file <path>]
//! ```
//!
//! It binds 127.0.0.1 and ::1 on the port and stops when either is taken.
//! It prints a single-use setup code, valid for 10 minutes, and the link of
//! the enrolment page, and writes a new requester key to a file that only
//! the owner can read, by default `$XDG_STATE_HOME/countersign/requester-key`
//! or `~/.local/state/countersign/requester-key`. Everything else stays in
//! memory, so a restart forgets every request and the passkey's
//! registration. Ctrl-C stops it.

use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use countersign_core::ids::{base64url, random};
use countersign_core::memory::{DummyCredential, MemoryPasskeys, MemoryRequests};
use countersign_core::{Limits, RequesterId};
use countersign_passkey::PasskeyVerifier;
use countersign_server::{App, Backend, Config, Listeners, Requester};
use jiff::tz::TimeZone;
use secrecy::{ExposeSecret as _, SecretString};

/// The port when `--port` is not given.
const PORT: u16 = 8471;

struct Options {
    port: u16,
    key_file: PathBuf,
}

/// Reads `--port` and `--key-file`. The example is an entry point, so it
/// reads the environment for the default key file here.
fn options() -> Result<Options, String> {
    #[expect(
        clippy::disallowed_methods,
        reason = "the example's entry point reads its environment once"
    )]
    let state = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| Path::new(&home).join(".local/state")));
    let mut port = PORT;
    let mut key_file = state.map(|state| state.join("countersign").join("requester-key"));
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--port" => {
                port = args
                    .next()
                    .and_then(|value| value.parse().ok())
                    .ok_or("--port needs a port number")?;
            }
            "--key-file" => key_file = Some(args.next().ok_or("--key-file needs a path")?.into()),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let key_file =
        key_file.ok_or("set --key-file, because neither XDG_STATE_HOME nor HOME is set")?;
    Ok(Options { port, key_file })
}

/// Replaces the requester key file with `key`, readable by the owner only.
fn write_key(path: &Path, key: &SecretString) -> std::io::Result<()> {
    if let Some(folder) = path.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(folder)?;
    }
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "the example writes the one file countersign keeps, the requester key"
    )]
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "BASE-24: the example reads the requester key to write it to its 0600 file"
    )]
    let bytes = key.expose_secret().as_bytes();
    file.write_all(bytes)?;
    file.sync_all()
}

#[expect(
    clippy::disallowed_methods,
    reason = "the example writes its setup code and link once to its own terminal"
)]
fn say(text: &str) {
    let _ = writeln!(std::io::stdout().lock(), "{text}");
}

#[expect(
    clippy::disallowed_methods,
    reason = "the example reports why it stopped on its terminal"
)]
fn fail(text: &str) -> ExitCode {
    let _ = writeln!(std::io::stderr().lock(), "countersign: {text}");
    ExitCode::FAILURE
}

#[expect(
    clippy::disallowed_methods,
    reason = "the example logs request IDs and states, never values, on its terminal"
)]
fn log_to_stderr() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_target(false)
        .init();
}

#[tokio::main]
async fn main() -> ExitCode {
    let options = match options() {
        Ok(options) => options,
        Err(error) => return fail(&error),
    };
    log_to_stderr();
    let listeners = match Listeners::bind(options.port) {
        Ok(listeners) => listeners,
        Err(error) => return fail(&error.to_string()),
    };
    // The bound port, which differs from --port when --port is 0.
    let port = listeners.port();
    let Ok(key) = random::<32>().map(|bytes| SecretString::from(base64url(&bytes))) else {
        return fail("the operating system gave no random bytes");
    };
    if let Err(error) = write_key(&options.key_file, &key) {
        return fail(&format!(
            "could not write {}: {error}",
            options.key_file.display()
        ));
    }
    let (Ok(verifier), Ok(dummy)) = (PasskeyVerifier::for_localhost(port), DummyCredential::new())
    else {
        return fail("could not set up the passkey verifier or the dummy credential");
    };
    let config = Config {
        port,
        requesters: vec![Requester {
            id: RequesterId("this-mac".to_owned()),
            label: "this Mac".to_owned(),
            key,
        }],
        time_zone: TimeZone::system(),
        limits: Limits::SLICE_1,
    };
    let backend = Backend {
        requests: MemoryRequests::new(Limits::SLICE_1),
        passkeys: MemoryPasskeys::new(),
        verifier,
        action: dummy,
        credentials: vec![DummyCredential::NAME.to_owned()],
    };
    let app = match App::new(config, backend) {
        Ok(app) => app,
        Err(error) => return fail(&error.to_string()),
    };
    let Ok(code) = app.issue_setup_code(crumbkit_clock::timestamp()).await else {
        return fail("could not make a setup code");
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "BASE-24: the example prints the setup code once on its terminal"
    )]
    let shown = code.secret().expose_secret();
    say(&format!(
        "countersign listens on 127.0.0.1:{port} and [::1]:{port}, holding only a dummy credential.\n\
         Open {enrol} and enter this setup code within 10 minutes; it works once:\n\n    {code}\n\n\
         The requester key is in {key_file}.",
        enrol = app.enrol_link(),
        code = shown,
        key_file = options.key_file.display(),
    ));
    drop(code);
    let stopped = listeners
        .serve(app, async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await;
    match stopped {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => fail(&error.to_string()),
    }
}
