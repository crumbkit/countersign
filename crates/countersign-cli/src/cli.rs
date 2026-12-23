//! countersign's command-line grammar and tool record.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use countersign_contract::MAX_DURATION_SECONDS;
use crumbkit::commands::{COMMANDS_LIST, CommandsList};
use crumbkit::help::{Effects, Example, Goal, Group, Help, Leaf};
use crumbkit::schemas::{SCHEMAS_LIST, SCHEMAS_SHOW, SchemasList, SchemasShow};
use crumbkit::{NoInput, Tool, ViewFlags};
use crumbkit_usage::{
    SELF_FIGURES_LIST, SELF_RUNS_EXPORT, SELF_RUNS_LIST, SelfFigures, SelfRuns, SelfRunsExport,
    SelfUsage,
};
use jiff::SignedDuration;

use crate::flow::{REQUEST, WAIT, WITHDRAW};

/// Ask the owner to approve a credential with a passkey, and receive it.
#[derive(Debug, Parser)]
#[command(name = "countersign", version)]
pub struct Cli {
    /// The command to run.
    #[command(subcommand)]
    pub(crate) resource: Resource,

    /// The flags that choose how the result prints.
    #[command(flatten)]
    pub(crate) view: ViewFlags,

    /// The flag that says no person can answer a prompt. countersign asks
    /// none, so it changes nothing.
    #[command(flatten)]
    pub(crate) no_input: NoInput,
}

/// countersign's tool record: the examples, effects and document of each
/// command.
pub const TOOL: Tool = Tool::new().help(
    Help::new()
        .groups(&[Group::new(
            &[],
            &[
                Goal::new("Ask for a credential and wait for it", &["request"]),
                Goal::new("Follow or end a request", &["wait", "withdraw"]),
                Goal::new("Explore the commands", &["commands", "schemas"]),
                Goal::new("Review how countersign is used", &["self"]),
            ],
        )
        .compact()])
        .root_verbs(
            &["request", "wait", "withdraw"],
            "An agent asks for a credential, waits for it and withdraws it as one word each.",
        )
        .leaves(&[
            Leaf::new(&["request"])
                .examples(&[Example::new(
                    &[
                        "--credential",
                        "COUNTERSIGN_DUMMY",
                        "--purpose",
                        "Try the approval flow",
                        "--for",
                        "2h",
                    ],
                    "Ask for the dummy credential for 2 hours and print it once approved",
                )])
                .notes(&["The link prints on stderr. Only the dummy's value prints."])
                .effects(Effects::additive())
                .document(REQUEST),
            Leaf::new(&["wait"])
                .examples(&[Example::new(
                    &["Hk3x9QmZt2bW7cVnR4pLsA"],
                    "Wait until request Hk3x9QmZt2bW7cVnR4pLsA is answered and print its state",
                )])
                .effects(Effects::read_only())
                .document(WAIT),
            Leaf::new(&["withdraw"])
                .examples(&[Example::new(
                    &["Hk3x9QmZt2bW7cVnR4pLsA"],
                    "End pending request Hk3x9QmZt2bW7cVnR4pLsA",
                )])
                .effects(Effects::destructive())
                .document(WITHDRAW),
            Leaf::new(&["commands", "list"])
                .examples(&[
                    Example::new(&[], "List every command"),
                    Example::new(
                        &["request", "--json", "--full"],
                        "Print request with its arguments and examples as JSON",
                    ),
                ])
                .effects(Effects::read_only())
                .document(COMMANDS_LIST),
            Leaf::new(&["schemas", "list"])
                .examples(&[Example::new(
                    &[],
                    "List every document that countersign prints",
                )])
                .effects(Effects::read_only())
                .document(SCHEMAS_LIST),
            Leaf::new(&["schemas", "show"])
                .examples(&[Example::new(
                    &["countersign/request/v1"],
                    "Print the JSON Schema of the document that request prints",
                )])
                .effects(Effects::read_only())
                .document(SCHEMAS_SHOW),
            crumbkit_usage::self_usage_leaf!(
                &["self", "usage"],
                "countersign",
                "COUNTERSIGN_USAGE_LOG"
            )
            .examples(&[
                Example::new(&[], "Report the findings of the last 7 days"),
                Example::new(&["--since", "1d"], "Report the findings of the last day"),
            ]),
            Leaf::new(&["self", "figures", "list"])
                .examples(&[Example::new(
                    &[],
                    "Print the figures of each command over the last 7 days",
                )])
                .effects(Effects::read_only())
                .document(SELF_FIGURES_LIST),
            Leaf::new(&["self", "runs", "list"])
                .examples(&[Example::new(
                    &[],
                    "Print each run of the last 7 days, grouped by session",
                )])
                .effects(Effects::read_only())
                .document(SELF_RUNS_LIST),
            Leaf::new(&["self", "runs", "export"])
                .examples(&[Example::new(
                    &["--json"],
                    "Print every line of the usage log as JSON",
                )])
                .effects(Effects::read_only())
                .stream(SELF_RUNS_EXPORT),
        ]),
);

/// The commands of countersign.
#[derive(Debug, Subcommand)]
pub(crate) enum Resource {
    /// Ask the owner for a credential, wait for the answer and print it.
    Request(RequestArgs),
    /// Wait until a request is no longer pending and print its state.
    Wait(RequestIdArgs),
    /// End a request that is still pending.
    Withdraw(RequestIdArgs),
    /// List countersign's commands.
    Commands {
        /// What to do with the commands.
        #[command(subcommand)]
        command: crumbkit::Lazy<CommandsCommand>,
    },
    /// Show the schemas of the documents that countersign prints.
    Schemas {
        /// What to do with the schemas.
        #[command(subcommand)]
        command: crumbkit::Lazy<SchemasCommand>,
    },
    /// Report how countersign has been used on this machine.
    #[command(name = "self")]
    SelfCommand {
        /// What to report.
        #[command(subcommand)]
        command: crumbkit::Lazy<SelfCommand>,
    },
}

/// The commands for countersign's commands.
#[derive(Debug, Subcommand)]
pub(crate) enum CommandsCommand {
    /// List the commands, with their arguments and examples.
    List(CommandsList),
}

/// The commands for schemas.
#[derive(Debug, Subcommand)]
pub(crate) enum SchemasCommand {
    /// List the documents that countersign prints.
    List(SchemasList),
    /// Print the JSON Schema of one document.
    Show(SchemasShow),
}

/// The commands for countersign's own usage.
#[derive(Debug, Subcommand)]
pub(crate) enum SelfCommand {
    /// Report what the usage log shows about how countersign is used.
    Usage(SelfUsage),
    /// The figures of each command.
    Figures {
        /// What to do with the figures.
        #[command(subcommand)]
        command: FiguresCommand,
    },
    /// The runs in the usage log.
    Runs {
        /// What to do with the runs.
        #[command(subcommand)]
        command: RunsCommand,
    },
}

/// The commands for figures.
#[derive(Debug, Subcommand)]
pub(crate) enum FiguresCommand {
    /// Print the figures of each command.
    List(SelfFigures),
}

/// The commands for runs.
#[derive(Debug, Subcommand)]
pub(crate) enum RunsCommand {
    /// Print the runs, grouped by session.
    List(SelfRuns),
    /// Print every line of the usage log.
    Export(SelfRunsExport),
}

/// Where the countersign server listens and where its requester key is.
#[derive(Debug, Args)]
pub(crate) struct ServerArgs {
    /// The port of the countersign server on localhost
    #[arg(long, default_value_t = 8471)]
    pub(crate) port: u16,

    /// The requester key file [default:
    /// $XDG_STATE_HOME/countersign/requester-key]
    #[arg(long, value_name = "FILE", value_hint = clap::ValueHint::FilePath)]
    pub(crate) key_file: Option<PathBuf>,
}

/// The arguments of `countersign request`.
#[derive(Debug, Args)]
pub(crate) struct RequestArgs {
    /// The name of the credential to ask for
    #[arg(long, value_name = "NAME")]
    pub(crate) credential: String,

    /// Why you ask, in words the owner reads on the approval page
    #[arg(long, value_name = "WORDS")]
    pub(crate) purpose: String,

    /// How long the approval lasts once given, such as 30m or 2h, at most 8h
    #[arg(long = "for", value_name = "DURATION", value_parser = duration)]
    pub(crate) duration: u32,

    /// The agent session that asks, which may hold three pending requests
    #[arg(long, value_name = "NAME", default_value = "default")]
    pub(crate) session: String,

    /// Where the server listens.
    #[command(flatten)]
    pub(crate) server: ServerArgs,
}

/// The arguments of `countersign wait` and `countersign withdraw`.
#[derive(Debug, Args)]
pub(crate) struct RequestIdArgs {
    /// The request's ID, which `request` prints in its link
    // An ID is base64url, so it can start with `-`.
    #[arg(value_name = "ID", allow_hyphen_values = true)]
    pub(crate) id: String,

    /// Where the server listens.
    #[command(flatten)]
    pub(crate) server: ServerArgs,
}

/// Reads a duration such as `90s`, `30m`, `2h` or `1h 30m` as whole
/// seconds, from 1 second to 8 hours.
fn duration(text: &str) -> Result<u32, String> {
    let parsed: SignedDuration = text
        .parse()
        .map_err(|_| format!("{text} is not a duration such as 30m or 2h"))?;
    let seconds = parsed.as_secs();
    if parsed.subsec_nanos() != 0 || seconds < 1 || seconds > i64::from(MAX_DURATION_SECONDS) {
        return Err(format!(
            "{text} is not a whole number of seconds from 1s to 8h"
        ));
    }
    u32::try_from(seconds).map_err(|_| format!("{text} is longer than 8h"))
}

#[cfg(test)]
mod tests;
