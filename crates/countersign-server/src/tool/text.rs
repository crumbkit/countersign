//! The refusal of a purpose or session that holds a character the page
//! would not show.

use crate::problem::{self, Refusal};

/// Whether `code` is a format character, which a page shows as nothing or
/// uses to reorder the text around it.
const fn is_hidden(code: u32) -> bool {
    matches!(
        code,
        0x00AD
            | 0x061C
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0xE0000..=0xE007F
    )
}

/// The refusal of a `field` that holds a format character, which names
/// the first one.
pub(super) fn hidden_text(field: &str, text: &str) -> Result<(), Refusal> {
    match text.chars().map(u32::from).find(|code| is_hidden(*code)) {
        Some(code) => Err(problem::HIDDEN_TEXT.saying(format!(
            "the {field} holds U+{code:04X}, a character that the page would not show; send it without that character"
        ))),
        None => Ok(()),
    }
}
