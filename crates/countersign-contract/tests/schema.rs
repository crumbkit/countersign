//! The committed schema files under `schema/` match the contract types.
//! `cargo run -p countersign-contract --example schema` rewrites them.

use std::path::Path;

#[path = "schemas/all.rs"]
mod schemas;

#[test]
fn each_committed_schema_matches_its_type() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schema");
    for (name, text) in schemas::all() {
        #[expect(
            clippy::disallowed_methods,
            reason = "the test reads the committed schema files"
        )]
        let committed = std::fs::read_to_string(dir.join(name)).unwrap_or_default();
        assert_eq!(
            committed, text,
            "schema/{name} differs; run the schema example"
        );
    }
}
