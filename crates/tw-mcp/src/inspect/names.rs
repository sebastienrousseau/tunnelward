// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tool names, and the key two names are compared by.

/// Longest tool name, in bytes.
pub const MAX_NAME: usize = 128;

/// The key a tool name is compared by: ASCII lowercase, with `-`, `.`
/// and `/` read as `_`. `get-user`, `Get_User` and `get.user` share the
/// key `get_user`, so a gateway or connector holding one refuses the
/// others: an agent could not tell them apart.
///
/// # Errors
///
/// Why the name is refused: empty, longer than [`MAX_NAME`] bytes, or
/// holding a character other than ASCII letters, digits, `_`, `-`, `.`
/// and `/`. Restricting names to ASCII rules out look-alike letters from
/// other scripts without a confusables table.
pub fn name_key(name: &str) -> Result<String, String> {
    if name.is_empty() {
        return Err("the name is empty".into());
    }
    if name.len() > MAX_NAME {
        return Err(format!("the name is {} bytes, over {MAX_NAME}", name.len()));
    }
    if let Some(c) = name.chars().find(|c| !allowed(*c)) {
        return Err(format!(
            "the name holds {}: names are ASCII letters, digits and _ - . /",
            super::quoted(&c.to_string(), 1)
        ));
    }
    Ok(name
        .chars()
        .map(|c| match c {
            '-' | '.' | '/' => '_',
            c => c.to_ascii_lowercase(),
        })
        .collect())
}

const fn allowed(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/')
}
