//! The schema file of each contract type, by name, as `examples/schema.rs`
//! writes it and `tests/schema.rs` compares it.

use countersign_contract::{NewRequest, Problem, Release, RequestStatus};

/// Each schema file's name and text.
pub(crate) fn all() -> Vec<(&'static str, String)> {
    vec![
        ("new-request.json", text::<NewRequest>()),
        ("request-status.json", text::<RequestStatus>()),
        ("release.json", text::<Release>()),
        ("problem.json", text::<Problem>()),
    ]
}

fn text<T: schemars::JsonSchema>() -> String {
    let schema = schemars::schema_for!(T);
    let mut text = serde_json::to_string_pretty(&schema).unwrap_or_default();
    text.push('\n');
    text
}
