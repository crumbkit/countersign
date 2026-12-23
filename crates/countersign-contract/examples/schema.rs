//! Writes the JSON Schema of each contract type to `schema/` at the
//! repository's root: `cargo run -p countersign-contract --example schema`.
//! `tests/schema.rs` fails when a committed file differs.

use std::path::Path;

fn main() -> std::io::Result<()> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schema");
    for (name, text) in countersign_contract_schemas::all() {
        #[expect(
            clippy::disallowed_methods,
            reason = "this example writes the committed schema files, and only it does"
        )]
        std::fs::write(dir.join(name), text)?;
    }
    Ok(())
}

#[path = "../tests/schemas/all.rs"]
mod countersign_contract_schemas;
