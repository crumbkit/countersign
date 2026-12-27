//! The single-use setup code that enrols the first passkey.

use secrecy::{ExposeSecret as _, SecretString};

use crate::ids::{Digest, RandomError, random};

/// The letters of a setup code: no 0, 1, I, L, O or U, so it reads back
/// without mistakes.
const ALPHABET: &[u8; 30] = b"ABCDEFGHJKMNPQRSTVWXYZ23456789";

/// A setup code, which the example prints once to its terminal. Its Debug
/// prints a placeholder.
#[derive(Debug)]
pub struct SetupCode(SecretString);

impl SetupCode {
    /// Returns a new code of 16 letters in four groups, which holds about
    /// 78.5 random bits. Each letter is one random byte modulo 30, so 16 of
    /// the 30 letters of the alphabet come up with chance 9/256 and the
    /// other 14 with chance 8/256. That gives each letter 4.9044 bits of
    /// Shannon entropy, and the code 16 x 4.9044 = 78.47 bits.
    ///
    /// # Errors
    ///
    /// [`RandomError`] when the operating system gives no random bytes.
    pub fn new() -> Result<Self, RandomError> {
        let bytes = random::<16>()?;
        let mut text = String::with_capacity(19);
        for (index, byte) in bytes.iter().enumerate() {
            if index > 0 && index % 4 == 0 {
                text.push('-');
            }
            let letter = ALPHABET
                .get(usize::from(byte % 30))
                .copied()
                .unwrap_or(b'A');
            text.push(char::from(letter));
        }
        Ok(Self(SecretString::from(text)))
    }

    /// The code, for the one line that shows it to the owner.
    #[must_use]
    pub const fn secret(&self) -> &SecretString {
        &self.0
    }

    /// The digest that the store keeps in place of the code.
    #[must_use]
    pub fn digest(&self) -> Digest {
        #[expect(
            clippy::disallowed_methods,
            reason = "BASE-24: setup.rs reads a setup code to digest it"
        )]
        let code = self.0.expose_secret();
        digest(code)
    }
}

/// Returns the digest of a code as the owner typed it: letters in any case,
/// with spaces and dashes left out.
#[must_use]
pub fn digest(typed: &str) -> Digest {
    let normal: String = typed
        .chars()
        .filter(|letter| !letter.is_whitespace() && *letter != '-')
        .map(|letter| letter.to_ascii_uppercase())
        .collect();
    Digest::of(normal.as_bytes())
}

#[cfg(test)]
mod tests;
