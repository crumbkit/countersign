//! The `countersign` binary, which runs the tool that the countersign-cli
//! library holds.

use std::process::ExitCode;

fn main() -> ExitCode {
    // The guard writes this run's line to countersign's usage log when
    // `main` returns, after the output is flushed. The line holds the
    // command's words and its exit, never a released value.
    let _log = crumbkit_usage::start();
    countersign_cli::run()
}
