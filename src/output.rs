//! Fallible stdout output.
//!
//! `println!` panics when the reader of stdout closes the pipe. Every command
//! writes through these helpers instead, so a closed pipe travels back as an
//! ordinary error that `main` treats as a normal end of output.

use std::fmt::Arguments;
use std::io::{self, ErrorKind, Write};

pub fn line(arguments: Arguments<'_>) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    stdout.write_fmt(arguments)?;
    stdout.write_all(b"\n")
}

pub fn text(arguments: Arguments<'_>) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    stdout.write_fmt(arguments)?;
    stdout.flush()
}

/// Writes a diagnostic line; a closed stderr must not abort the command.
pub fn error(arguments: Arguments<'_>) {
    let mut stderr = io::stderr().lock();
    let _ = stderr.write_fmt(arguments);
    let _ = stderr.write_all(b"\n");
}

/// True when the reader closed the pipe; that is not an error.
pub fn closed(error: &(dyn std::error::Error + 'static)) -> bool {
    error
        .downcast_ref::<io::Error>()
        .is_some_and(|error| error.kind() == ErrorKind::BrokenPipe)
}
