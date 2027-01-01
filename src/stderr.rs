//! scratchsmith's own lines on standard error. `eprintln!` panics on a failed write, and the
//! release build aborts on a panic (exit 134). Here a line that cannot be written is lost, and
//! the exit code still tells how the run ended (decision-128).

use std::cell::RefCell;
use std::collections::HashSet;
use std::io::Write;

/// Write `text` and a line break with one write call, so another writer's text does not land
/// inside a line that the kernel takes whole (a pipe: up to `PIPE_BUF` bytes). What a failed write
/// leaves is dropped, and the next line is tried again.
pub fn line(text: std::fmt::Arguments) {
    let _ = std::io::stderr().write_all(format!("{text}\n").as_bytes());
}

thread_local! {
    static SAID: RefCell<HashSet<String>> = RefCell::default();
}

/// Forget what [`once`] and [`first_of`] wrote. Each pack starts with this, so each round of `--watch` warns again.
pub fn new_run() {
    SAID.take();
}

/// [`line()`], but once per run: a pack can stage twice, and a deprecation has to be a single line.
pub fn once(text: std::fmt::Arguments) {
    let text = text.to_string();
    if SAID.with_borrow_mut(|said| said.insert(text.clone())) {
        line(format_args!("{text}"));
    }
}

/// What [`once`] wrote in this run, and each `kind` of [`first_of`]. For the fuzz targets, which check the
/// warnings that `pack` does not return.
#[must_use]
pub fn said() -> Vec<String> {
    SAID.with_borrow(|said| said.iter().cloned().collect())
}

/// [`line()`], but only the first one with this `kind` in a run.
pub fn first_of(kind: &str, text: std::fmt::Arguments) {
    if SAID.with_borrow_mut(|said| said.insert(kind.to_owned())) {
        line(text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn said_holds_the_lines_of_this_run() {
        new_run();
        once(format_args!("warning: a"));
        once(format_args!("warning: a"));
        assert_eq!(said(), ["warning: a"]);
        new_run();
        assert_eq!(said(), [""; 0]);
    }
}
