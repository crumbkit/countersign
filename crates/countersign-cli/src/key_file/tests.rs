use std::path::PathBuf;

use secrecy::ExposeSecret as _;

use super::{Environment, read};
use crate::failure::CommandError;

#[test]
fn the_default_key_file_is_under_the_state_directory() {
    let environment = Environment {
        state_home: Some(PathBuf::from("/state")),
        home: Some(PathBuf::from("/home/owner")),
    };
    assert_eq!(
        environment.default_key_file(),
        Some(PathBuf::from("/state/countersign/requester-key"))
    );
    let environment = Environment {
        state_home: None,
        home: Some(PathBuf::from("/home/owner")),
    };
    assert_eq!(
        environment.default_key_file(),
        Some(PathBuf::from(
            "/home/owner/.local/state/countersign/requester-key"
        ))
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the test writes the key file that the server would write"
)]
fn a_key_file_is_read_without_its_line_break() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("requester-key");
    std::fs::write(&path, "abc123\n").unwrap();
    let key = read(Some(&path), &Environment::default()).unwrap();
    assert_eq!(key.expose_secret(), "abc123");
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the test writes an oversized key file"
)]
fn a_missing_or_oversized_key_file_and_no_state_directory_are_refused() {
    let folder = tempfile::tempdir().unwrap();
    let missing = folder.path().join("missing");
    assert!(matches!(
        read(Some(&missing), &Environment::default()),
        Err(CommandError::UnreadableKeyFile { .. })
    ));
    let large = folder.path().join("large");
    std::fs::write(&large, vec![b'a'; 2048]).unwrap();
    assert!(matches!(
        read(Some(&large), &Environment::default()),
        Err(CommandError::UnreadableKeyFile { .. })
    ));
    assert!(matches!(
        read(None, &Environment::default()),
        Err(CommandError::NoStateDirectory)
    ));
}
