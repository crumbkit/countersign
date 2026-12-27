//! The countersign command. An agent runs `countersign request` to ask the
//! owner for a credential. The command makes an HPKE key pair in its own
//! memory, sends the request with the public key to the countersign server
//! on this Mac, prints the approval link on stderr and waits. Once the owner
//! approves the request with a passkey, the command fetches the value,
//! which the server encrypted to that key, opens it, acknowledges it and
//! prints it. It prints a value for the dummy credential only.
//!
//! `countersign wait <ID>` waits until a request is no longer pending and
//! prints its state, never a value. `countersign withdraw <ID>` ends a
//! pending request.
//!
//! The library holds the whole tool, and the `countersign` binary calls
//! [`run`]. It exports the parser, the tool record and the codes, so the
//! integration tests can pass them to crumbkit-test's checks.

#![cfg_attr(test, allow(clippy::disallowed_methods, reason = "BASE-5: test code"))]

mod cli;
mod client;
mod failure;
mod flow;
mod key_file;

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

pub use crate::cli::{Cli, TOOL};
use crate::cli::{
    CommandsCommand, FiguresCommand, Resource, RunsCommand, SchemasCommand, SelfCommand,
};
pub use crate::failure::{
    CODES, DENIED, EXPIRED, NO_STATE_DIRECTORY, NOT_DUMMY, REFUSED, UNEXPECTED, UNOPENABLE,
    UNPROVEN, UNREACHABLE, UNREADABLE_KEY_FILE, WITHDRAWN,
};
pub use crate::key_file::Environment;

/// Runs countersign with the process's arguments and environment, and
/// returns the exit code.
#[must_use = "the exit code reports how the command ended, so return it from main"]
pub fn run() -> ExitCode {
    #[expect(
        clippy::disallowed_methods,
        reason = "BASE-6: the entry point takes the environment snapshot once"
    )]
    let environment = Environment {
        state_home: std::env::var_os("XDG_STATE_HOME").map(PathBuf::from),
        home: std::env::var_os("HOME").map(PathBuf::from),
    };
    run_from(std::env::args_os(), &environment)
}

/// Runs countersign with `args`, whose first item is the program name, and
/// the environment snapshot `environment`.
#[must_use = "the exit code reports how the command ended, so return it from main"]
pub fn run_from<I, T>(args: I, environment: &Environment) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let (cli, mut run) = match crumbkit::parse_from::<Cli>(&TOOL, args) {
        Ok(parsed) => parsed,
        Err(stop) => return stop.exit_code(),
    };
    match cli.resource {
        Resource::Request(args) => {
            let result = flow::request(&args, environment);
            crumbkit::finish(run, flow::REQUEST, result)
        }
        Resource::Wait(args) => {
            let result = flow::wait(&args, environment);
            crumbkit::finish(run, flow::WAIT, result)
        }
        Resource::Withdraw(args) => {
            let result = flow::withdraw(&args, environment);
            crumbkit::finish(run, flow::WITHDRAW, result)
        }
        // `commands list`, `schemas` and `self` read the command tree
        // through `&mut run`, so each runs before `finish` takes `run`.
        Resource::Commands { command } => match command.into_inner() {
            CommandsCommand::List(args) => {
                let result = crumbkit::commands::list(&mut run, &TOOL, &args);
                crumbkit::finish(run, crumbkit::commands::COMMANDS_LIST, result)
            }
        },
        Resource::Schemas { command } => match command.into_inner() {
            SchemasCommand::List(args) => {
                let result = crumbkit::schemas::list(&mut run, &TOOL, &args);
                crumbkit::finish(run, crumbkit::schemas::SCHEMAS_LIST, result)
            }
            SchemasCommand::Show(args) => {
                let result = crumbkit::schemas::show(&mut run, &TOOL, &args);
                crumbkit::finish(run, crumbkit::schemas::SCHEMAS_SHOW, result)
            }
        },
        Resource::SelfCommand { command } => match command.into_inner() {
            SelfCommand::Usage(args) => {
                let result =
                    Ok::<_, crumbkit::Error>(crumbkit_usage::findings(&mut run, &TOOL, &args));
                crumbkit::finish(run, crumbkit_usage::SELF_USAGE, result)
            }
            SelfCommand::Figures {
                command: FiguresCommand::List(args),
            } => {
                let result =
                    Ok::<_, crumbkit::Error>(crumbkit_usage::figures(&mut run, &TOOL, &args));
                crumbkit::finish(run, crumbkit_usage::SELF_FIGURES_LIST, result)
            }
            SelfCommand::Runs {
                command: RunsCommand::List(args),
            } => {
                let result = Ok::<_, crumbkit::Error>(crumbkit_usage::runs(&mut run, &TOOL, &args));
                crumbkit::finish(run, crumbkit_usage::SELF_RUNS_LIST, result)
            }
            SelfCommand::Runs {
                command: RunsCommand::Export(args),
            } => crumbkit_usage::export(run, &args),
        },
    }
}
