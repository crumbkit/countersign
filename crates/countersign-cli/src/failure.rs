//! The failures of countersign's commands, each with a stable code and the
//! next step a caller can take.

use crumbkit::{Call, Code, Failure, Recovery, Then};

/// The code of a key file that cannot be read.
pub const UNREADABLE_KEY_FILE: Code<'static> =
    Code::from_spelling("countersign::key_file::unreadable");
/// The code of a run with no `--key-file` and neither `XDG_STATE_HOME` nor
/// `HOME` set.
pub const NO_STATE_DIRECTORY: Code<'static> =
    Code::from_spelling("countersign::key_file::no_state_directory");
/// The code of a server that does not answer on the port.
pub const UNREACHABLE: Code<'static> = Code::from_spelling("countersign::server::unreachable");
/// The code of a refusal that the server sent, whose own code the failure
/// carries in its `server_code` field.
pub const REFUSED: Code<'static> = Code::from_spelling("countersign::server::refused");
/// The code of an answer that carries no MAC, or a wrong one, under the
/// requester key: the server on the port did not write the key file.
pub const UNPROVEN: Code<'static> = Code::from_spelling("countersign::server::unproven");
/// The code of an answer that countersign cannot read.
pub const UNEXPECTED: Code<'static> = Code::from_spelling("countersign::server::unexpected");
/// The code of a request for a credential other than the dummy.
pub const NOT_DUMMY: Code<'static> = Code::from_spelling("countersign::credentials::not_dummy");
/// The code of a request that the owner refused.
pub const DENIED: Code<'static> = Code::from_spelling("countersign::requests::denied");
/// The code of a request that nobody answered in time.
pub const EXPIRED: Code<'static> = Code::from_spelling("countersign::requests::expired");
/// The code of a request that was withdrawn while `request` waited.
pub const WITHDRAWN: Code<'static> = Code::from_spelling("countersign::requests::withdrawn");
/// The code of a release that the request's key does not open.
pub const UNOPENABLE: Code<'static> = Code::from_spelling("countersign::release::unopenable");

/// Every code that countersign's own failures carry.
pub const CODES: &[Code<'static>] = CommandError::CODES;

/// A failure of `request`, `wait` or `withdraw`.
#[derive(Debug, Failure, thiserror::Error)]
pub(crate) enum CommandError {
    /// The key file cannot be read.
    #[error("cannot read the requester key file {path}")]
    #[failure(
        code = UNREADABLE_KEY_FILE,
        recovery = Recovery::after(
            "start the countersign server, which writes the key file, or pass --key-file",
            Then::Retry
        ),
    )]
    UnreadableKeyFile {
        /// The file's path.
        path: String,
        /// Why it cannot be read.
        #[source]
        error: std::io::Error,
    },
    /// No key file was given and no state directory is known.
    #[error("countersign cannot find the requester key file")]
    #[failure(code = NO_STATE_DIRECTORY, hint = "pass --key-file, or set XDG_STATE_HOME or HOME")]
    NoStateDirectory,
    /// The server does not answer.
    #[error("the countersign server does not answer on localhost:{port}")]
    #[failure(
        code = UNREACHABLE,
        recovery = Recovery::after(
            "start the countersign server on this Mac, or pass the --port it listens on",
            Then::Retry
        ),
    )]
    Unreachable {
        /// The port asked.
        port: u16,
        /// What the client reported.
        #[source]
        error: reqwest::Error,
    },
    /// The server refused the call.
    #[error("the countersign server refused: {detail} ({server_code})")]
    #[failure(code = REFUSED, hint = "the server's code names the refusal; its sentence says what to change")]
    Refused {
        /// The server's code, such as `countersign::requests::not_found`.
        server_code: String,
        /// The server's sentence.
        detail: String,
    },
    /// The answer carries no MAC under the requester key, or a wrong one.
    #[error(
        "the server on port {port} did not write this key file; pass the right --port or restart the server"
    )]
    #[failure(
        code = UNPROVEN,
        recovery = Recovery::after(
            "pass the --port of the server that wrote the key file, or restart the server",
            Then::Retry
        ),
    )]
    Unproven {
        /// The port asked.
        port: u16,
    },
    /// The server's answer cannot be read.
    #[error("the countersign server sent an answer that countersign cannot read: {reason}")]
    #[failure(code = UNEXPECTED, hint = "run the countersign server of the same version")]
    Unexpected {
        /// What was wrong with the answer.
        reason: String,
    },
    /// Only the dummy credential is released in this version.
    #[error("countersign releases only the dummy credential COUNTERSIGN_DUMMY, not {credential}")]
    #[failure(
        code = NOT_DUMMY,
        recovery = Recovery::Run(Call::new(&[
            "request", "--credential", "COUNTERSIGN_DUMMY", "--purpose", "Try the approval flow", "--for", "1h",
        ])),
    )]
    NotDummy {
        /// The credential that was asked for.
        credential: String,
    },
    /// The owner refused the request.
    #[error("the owner refused request {id}")]
    #[failure(code = DENIED, hint = "no session of this requester can ask for the same credential again for 30 minutes")]
    Denied {
        /// The request's ID.
        id: String,
    },
    /// Nobody answered the request in time, or its approval ended before
    /// the release was fetched.
    #[error("request {id} expired before its release was fetched")]
    #[failure(code = EXPIRED, recovery = Recovery::after("ask again with request", Then::Retry))]
    Expired {
        /// The request's ID.
        id: String,
    },
    /// The request was withdrawn while `request` waited for it.
    #[error("request {id} was withdrawn")]
    #[failure(code = WITHDRAWN, recovery = Recovery::after("ask again with request", Then::Retry))]
    Withdrawn {
        /// The request's ID.
        id: String,
    },
    /// The release does not open with the request's key.
    #[error("the release of request {id} does not open with this request's key")]
    #[failure(code = UNOPENABLE, hint = "the server sent a release for another key; ask again with request")]
    Unopenable {
        /// The request's ID.
        id: String,
    },
}
