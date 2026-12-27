//! The committed schema files under `schema/` match the contract types.
//! `cargo run -p countersign-contract --example schema` rewrites them.

#![cfg_attr(test, allow(clippy::disallowed_methods, reason = "BASE-5: test code"))]

use std::path::Path;

#[path = "schemas/all.rs"]
mod schemas;

#[test]
fn each_committed_schema_matches_its_type() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schema");
    for (name, text) in schemas::all() {
        let committed = std::fs::read_to_string(dir.join(name)).unwrap_or_default();
        assert_eq!(
            committed, text,
            "schema/{name} differs; run the schema example"
        );
    }
}
