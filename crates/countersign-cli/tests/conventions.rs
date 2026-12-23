//! countersign's convention tests, which hold its command tree, tool
//! record, help pages and examples to crumbkit's conventions with
//! crumbkit-test. `SNAPSHOTS=overwrite cargo test` writes, rewrites and
//! deletes the golden files under `tests/golden/`.

use clap::{Command, CommandFactory as _};
use crumbkit::Tool;
use crumbkit_test::{Allow, Check, Examples, PathBudgets, Rule, Suite};

/// The reason that the examples of `request`, `wait` and `withdraw` do not
/// run here.
const NEEDS_SERVER: &str = "it calls a countersign server with an enrolled passkey; tests/end_to_end.rs runs it against one";

/// The reason that the examples of `self usage`, `self figures list` and
/// `self runs list` are not compared with golden files.
const DAILY: &str = "the output names the day the report starts, which changes every day, and tests/usage_log.rs checks the log without the day";

/// countersign's opt-outs from crumbkit's conventions.
const ALLOW: &[Allow] = &[
    Allow::new(Rule::Examples, "request", NEEDS_SERVER),
    Allow::new(Rule::Examples, "wait", NEEDS_SERVER),
    Allow::new(Rule::Examples, "withdraw", NEEDS_SERVER),
    Allow::new(Rule::Examples, "self usage", DAILY),
    Allow::new(Rule::Examples, "self figures list", DAILY),
    Allow::new(Rule::Examples, "self runs list", DAILY),
    Allow::new(
        Rule::Yes,
        "withdraw",
        "withdraw ends only a pending request that the same requester made, which the owner could refuse on the page anyway, so a confirmation protects nothing",
    ),
];

/// The budget of the paths through countersign's help.
const PATH_BUDGETS: PathBudgets<'_> = PathBudgets::new("tests/golden/examples").path(
    6_000,
    "countersign's longest path reads under 6,000 bytes, so the budget catches a page or an output that grows by much.",
);

/// The built binary, run with its state directory in a fresh copy of a
/// fixture whose usage log is empty, so the examples of `self` read no real
/// log, and with the log turned off, so the examples write none.
const EXAMPLES: Examples<'_> =
    Examples::new(env!("CARGO_BIN_EXE_countersign"), "tests/golden/examples")
        .fresh_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/state"))
        .env(&[("COUNTERSIGN_USAGE_LOG", "off"), ("XDG_STATE_HOME", ".")])
        .allow(ALLOW);

fn tool() -> (Command, Tool) {
    (countersign_cli::Cli::command(), countersign_cli::TOOL)
}

/// The reason that the recovery and twin checks are skipped.
const CODES_NEED_SERVER: &str = "every code but a usage refusal comes from a call to a countersign server, so tests/end_to_end.rs provokes them against a real server";

const SUITE: Suite<'_> = Suite::new(tool)
    .allow(ALLOW)
    .verbs(&["request", "wait", "withdraw", "export", "usage"])
    .goldens("tests/golden")
    .path_budgets(PATH_BUDGETS)
    .examples(EXAMPLES)
    .skip(Check::Recoveries, CODES_NEED_SERVER)
    .skip(Check::Twins, CODES_NEED_SERVER);

crumbkit_test::conventions!(SUITE);
