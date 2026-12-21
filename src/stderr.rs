//! scratchsmith's own lines on standard error. `eprintln!` panics on a failed write, and the
//! release build aborts on a panic (exit 134). Here a line that cannot be written is lost, and
//! the exit code still tells how the run ended (decision-128).

use std::io::Write;

/// Write `text` and a line break with one write call, so another writer's text does not land
/// inside a line that the kernel takes whole (a pipe: up to `PIPE_BUF` bytes). What a failed write
/// leaves is dropped, and the next line is tried again.
pub fn line(text: std::fmt::Arguments) {
    let _ = std::io::stderr().write_all(format!("{text}\n").as_bytes());
}
