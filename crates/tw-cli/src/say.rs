// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Printing that cannot panic. `println!` panics when stdout is closed,
//! as when `tunnelward gateway | head -1` exits or a supervisor closes
//! the pipe; these drop the line instead. Declared first in `main.rs`, so
//! every module can use them.

/// `println!` that cannot panic: when stdout is closed (a pipe whose
/// reader left), the line is dropped, since that is the reader's choice.
macro_rules! say {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _said = writeln!(std::io::stdout(), $($arg)*);
    }};
}

/// `print!` that cannot panic, as [`say!`].
macro_rules! show {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _shown = write!(std::io::stdout(), $($arg)*);
    }};
}

/// `eprintln!` that cannot panic, as [`say!`].
macro_rules! say_err {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _said = writeln!(std::io::stderr(), $($arg)*);
    }};
}
