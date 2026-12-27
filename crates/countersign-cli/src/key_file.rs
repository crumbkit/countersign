//! The requester key file, which the countersign server writes at start.
//! Each tool call sends the key's name and a MAC of the call under the key
//! in its headers, and never the key itself. This module is the one place
//! where the countersign command reads a file.

use std::path::{Path, PathBuf};

use secrecy::SecretString;

use crate::failure::CommandError;

/// The most bytes that a key file holds. The server writes 43.
const MOST_BYTES: u64 = 1024;

/// The part of the environment that countersign reads, which the entry
/// point takes once.
#[derive(Debug, Clone, Default)]
pub struct Environment {
    /// `XDG_STATE_HOME`, when set.
    pub state_home: Option<PathBuf>,
    /// `HOME`, when set.
    pub home: Option<PathBuf>,
}

impl Environment {
    /// The key file's default path:
    /// `$XDG_STATE_HOME/countersign/requester-key`, or
    /// `~/.local/state/countersign/requester-key` without `XDG_STATE_HOME`.
    #[must_use]
    pub fn default_key_file(&self) -> Option<PathBuf> {
        let state = self
            .state_home
            .clone()
            .or_else(|| self.home.as_ref().map(|home| home.join(".local/state")))?;
        Some(state.join("countersign").join("requester-key"))
    }
}

/// Reads the requester key from `given`, or from the default path.
pub(crate) fn read(
    given: Option<&Path>,
    environment: &Environment,
) -> Result<SecretString, CommandError> {
    let path = match given {
        Some(path) => path.to_path_buf(),
        None => environment
            .default_key_file()
            .ok_or(CommandError::NoStateDirectory)?,
    };
    let unreadable = |error| CommandError::UnreadableKeyFile {
        path: path.display().to_string(),
        error,
    };
    let length = path.metadata().map_err(unreadable)?.len();
    if length > MOST_BYTES {
        return Err(unreadable(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the file is longer than a requester key",
        )));
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "BASE-5: this module owns the one file read, the requester key"
    )]
    let text = std::fs::read_to_string(&path).map_err(unreadable)?;
    Ok(SecretString::from(text.trim().to_owned()))
}

#[cfg(test)]
mod tests;
