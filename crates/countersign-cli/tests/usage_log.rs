//! countersign's usage log (KIT-8): each run appends one line to
//! `$XDG_STATE_HOME/countersign/usage.jsonl`, and `self runs export` and
//! `self usage` read the lines back.

#![expect(
    clippy::unwrap_used,
    reason = "an integration test fails by panicking, and clippy's test allowances cover only #[test] functions, not their helpers"
)]

use std::process::{Command, Output, Stdio};

fn countersign(state: &std::path::Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_countersign"))
        .args(args)
        .env("XDG_STATE_HOME", state)
        .env_remove("COUNTERSIGN_USAGE_LOG")
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the test reads the usage log that the runs wrote"
)]
fn each_run_appends_one_line_that_self_runs_export_prints() {
    let folder = tempfile::tempdir().unwrap();
    let log = folder.path();
    let listed = countersign(log, &["schemas", "list"]);
    assert!(listed.status.success());
    let refused = countersign(log, &["request", "--credential", "COUNTERSIGN_DUMMY"]);
    assert!(
        !refused.status.success(),
        "a request without --purpose is refused"
    );
    let written = std::fs::read_to_string(log.join("countersign/usage.jsonl")).unwrap();
    assert_eq!(written.lines().count(), 2, "{written}");

    let exported = countersign(log, &["self", "runs", "export", "--json"]);
    assert!(exported.status.success());
    let exported = String::from_utf8(exported.stdout).unwrap();
    assert!(exported.contains("schemas list"), "{exported}");
    assert!(exported.contains("request"), "{exported}");
}

#[test]
fn self_usage_reports_the_runs_in_the_log() {
    let folder = tempfile::tempdir().unwrap();
    let log = folder.path();
    assert!(countersign(log, &["schemas", "list"]).status.success());
    let usage = countersign(log, &["self", "usage", "--json"]);
    assert!(
        usage.status.success(),
        "{}",
        String::from_utf8_lossy(&usage.stdout)
    );
    let usage: serde_json::Value = serde_json::from_slice(&usage.stdout).unwrap();
    assert_eq!(usage["schema"], "countersign/self-usage/v1", "{usage}");
    assert_eq!(usage["summary"]["runs"], 1, "{usage}");
}
