//! What `request`, `wait` and `withdraw` do, and the documents they print.

use std::io::Write as _;
use std::time::Duration;

use countersign_contract::{NewRequest, Release, RequestStatus, State};
use countersign_core::ids::{base64url, from_base64url};
use countersign_core::{ReleaseKey, RequestId, SealedRelease, clock};
use crumbkit::{Document, Row};
use schemars::JsonSchema;
use secrecy::ExposeSecret as _;
use serde::Serialize;

use crate::cli::{RequestArgs, RequestIdArgs, ServerArgs};
use crate::client::Client;
use crate::failure::CommandError;
use crate::key_file::{self, Environment};

/// The only credential whose value countersign prints.
const DUMMY: &str = "COUNTERSIGN_DUMMY";

/// How long the command waits between two reads of a request's state.
const POLL: Duration = Duration::from_secs(1);

/// The server's code for a change that its store may or may not have kept.
/// The command reads again, as it does while a request is pending.
const STORE_UNKNOWN: &str = "countersign::store::unknown";

/// The most reads the command makes, one every [`POLL`], while the server
/// cannot tell what its store kept: 15 minutes, the life of a pending
/// request. After the last, the command fails with the server's refusal.
const MOST_UNKNOWN_READS: u32 = 900;

/// The credential that `request` received.
#[derive(Debug, Serialize, JsonSchema, Row)]
pub(crate) struct Released {
    /// The request's ID.
    #[row(column)]
    id: String,
    /// The credential's name.
    #[row(column)]
    credential: String,
    /// The credential's value. countersign prints it for the dummy
    /// credential only.
    #[row(column)]
    value: String,
}

/// A request's state, with no value.
#[derive(Debug, Serialize, JsonSchema, Row)]
pub(crate) struct RequestState {
    /// The request's ID.
    #[row(column)]
    id: String,
    /// The credential's name.
    #[row(column)]
    credential: String,
    /// The request's state: pending, approved, denied, expired, withdrawn or
    /// completed.
    #[row(column)]
    state: &'static str,
}

impl From<&RequestStatus> for RequestState {
    fn from(status: &RequestStatus) -> Self {
        Self {
            id: status.id.clone(),
            credential: status.credential.clone(),
            state: status.state.name(),
        }
    }
}

/// The document that `request` prints.
pub(crate) const REQUEST: Document<Released> = Document::new(
    "countersign",
    "request",
    1,
    "The dummy credential that the owner approved, opened with the request's own key.",
);

/// The document that `wait` prints.
pub(crate) const WAIT: Document<RequestState> = Document::new(
    "countersign",
    "wait",
    1,
    "A request's state once it is no longer pending, with no value.",
);

/// The document that `withdraw` prints.
pub(crate) const WITHDRAW: Document<RequestState> = Document::new(
    "countersign",
    "withdraw",
    1,
    "A request's state after it was withdrawn.",
);

/// Runs `future` on a runtime of one thread, which the command needs only
/// for its HTTP calls and its waits.
fn block_on<T>(future: impl Future<Output = Result<T, CommandError>>) -> Result<T, CommandError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|error| CommandError::Unexpected {
            reason: format!("countersign could not start its runtime: {error}"),
        })?;
    runtime.block_on(future)
}

fn client(server: &ServerArgs, environment: &Environment) -> Result<Client, CommandError> {
    let key = key_file::read(server.key_file.as_deref(), environment)?;
    Client::new(server.port, &key)
}

/// Checks that the server's link is its own approval page of the request:
/// `http://localhost:<port>/r/<id>`, so the command never shows another
/// page for the owner to open.
fn check_link(status: &RequestStatus, port: u16) -> Result<(), CommandError> {
    let own = RequestId::parse(&status.id)
        .is_some_and(|id| status.link == format!("http://localhost:{port}/r/{id}"));
    if own {
        Ok(())
    } else {
        Err(CommandError::Unexpected {
            reason: format!(
                "the server sent an approval link that is not http://localhost:{port}/r/<the request's ID>"
            ),
        })
    }
}

/// Runs `call` again, every [`POLL`], while the server answers that it
/// cannot tell what its store kept.
async fn patiently<T, F>(call: impl Fn() -> F) -> Result<T, CommandError>
where
    F: Future<Output = Result<T, CommandError>>,
{
    let mut reads = 1;
    loop {
        match call().await {
            Err(CommandError::Refused { server_code, .. })
                if server_code == STORE_UNKNOWN && reads < MOST_UNKNOWN_READS =>
            {
                reads += 1;
                clock::sleep(POLL).await;
            }
            answered => return answered,
        }
    }
}

/// Writes the approval link on standard error, so the caller sees it while
/// the command waits and before the result prints.
#[expect(
    clippy::disallowed_methods,
    reason = "CLI-1: the link must reach the caller while the command waits, before crumbkit prints the result"
)]
fn show_link(status: &RequestStatus) {
    let _ = writeln!(
        std::io::stderr().lock(),
        "countersign: open {} to approve or refuse request {}",
        status.link,
        status.id
    );
}

/// Asks for a credential, waits until the owner answers, and returns the
/// opened value.
pub(crate) fn request(
    args: &RequestArgs,
    environment: &Environment,
) -> Result<Released, CommandError> {
    if args.credential != DUMMY {
        return Err(CommandError::NotDummy {
            credential: args.credential.clone(),
        });
    }
    let client = client(&args.server, environment)?;
    let key = ReleaseKey::generate();
    let asked = NewRequest {
        credential: args.credential.clone(),
        purpose: args.purpose.clone(),
        session: args.session.clone(),
        duration_seconds: args.duration,
        public_key: base64url(&key.public_key().0),
    };
    block_on(async {
        let created = client.create(&asked).await?;
        check_link(&created, client.port())?;
        show_link(&created);
        let answered = until_answered(&client, created).await?;
        match answered.state {
            State::Approved => receive(&client, &key, &answered).await,
            State::Denied => Err(CommandError::Denied { id: answered.id }),
            State::Withdrawn => Err(CommandError::Withdrawn { id: answered.id }),
            State::Expired | State::Completed | State::Pending => {
                Err(CommandError::Expired { id: answered.id })
            }
        }
    })
}

/// Reads the request's state every [`POLL`] until it is no longer pending.
async fn until_answered(
    client: &Client,
    mut status: RequestStatus,
) -> Result<RequestStatus, CommandError> {
    while status.state == State::Pending {
        clock::sleep(POLL).await;
        status = patiently(|| client.status(&status.id)).await?;
    }
    Ok(status)
}

/// Fetches the release of an approved request, opens it with `key` and
/// acknowledges it.
async fn receive(
    client: &Client,
    key: &ReleaseKey,
    status: &RequestStatus,
) -> Result<Released, CommandError> {
    let release = patiently(|| client.release(&status.id)).await?;
    let value = open(key, status, &release)?;
    client.acknowledge(&status.id).await?;
    Ok(Released {
        id: status.id.clone(),
        credential: status.credential.clone(),
        value,
    })
}

/// Opens `release` with `key`, which only this process holds.
fn open(
    key: &ReleaseKey,
    status: &RequestStatus,
    release: &Release,
) -> Result<String, CommandError> {
    let unopenable = || CommandError::Unopenable {
        id: status.id.clone(),
    };
    if release.id != status.id {
        return Err(unopenable());
    }
    let id = RequestId::parse(&status.id).ok_or_else(unopenable)?;
    let sealed = SealedRelease {
        encapsulated_key: from_base64url(&release.encapsulated_key).ok_or_else(unopenable)?,
        ciphertext: from_base64url(&release.ciphertext).ok_or_else(unopenable)?,
    };
    let value = key.open(&id, &sealed).map_err(|_| unopenable())?;
    #[expect(
        clippy::disallowed_methods,
        reason = "BASE-24: flow.rs reads the opened dummy value to print it"
    )]
    let bytes = value.expose_secret().to_vec();
    String::from_utf8(bytes).map_err(|_| unopenable())
}

/// Waits until the request is no longer pending, and returns its state.
pub(crate) fn wait(
    args: &RequestIdArgs,
    environment: &Environment,
) -> Result<RequestState, CommandError> {
    let client = client(&args.server, environment)?;
    block_on(async {
        let status = patiently(|| client.status(&args.id)).await?;
        let answered = until_answered(&client, status).await?;
        Ok(RequestState::from(&answered))
    })
}

/// Ends a pending request, and returns its state.
pub(crate) fn withdraw(
    args: &RequestIdArgs,
    environment: &Environment,
) -> Result<RequestState, CommandError> {
    let client = client(&args.server, environment)?;
    block_on(async {
        let status = client.withdraw(&args.id).await?;
        Ok(RequestState::from(&status))
    })
}
