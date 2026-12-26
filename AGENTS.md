# Working on countersign

The rules are the Rust standards that
[rust-standards.toml](rust-standards.toml) adopts and the rules of crumbkit's
standard that [crumbkit-standards.toml](crumbkit-standards.toml) adopts. A
change is ready when every step of the shared lane passes with
`CARGO_BUILD_WARNINGS=deny`: format, debug profile, deny, shear, clippy,
tests, rebuild, doctests, rustdoc and `cargo hack clippy --each-feature`.

- Write the test first, named as a sentence (BASE-36).
- Give each new dependency a reason in `Cargo.toml` (BASE-23).
- A new store calls every function of the contract suites in
  `countersign_core::testing` from its own tests.
- Tests use webauthn-rs's software passkey. No test touches a real passkey
  or the Keychain.
- Only the dummy credential's value is printed.

## Writing

Docs, comments and commit messages use plain declarative sentences with a
named subject. A stated limit says what it counts and what happens when it
is hit. Commit messages describe changed behaviour.
