//! scratchsmith's own lines on standard error. `eprintln!` panics on a failed write, and the
//! release build aborts on a panic (exit 134). Here a line that cannot be written is lost, and
//! the exit code still tells how the run ended (decision-128).

use std::cell::RefCell;
use std::collections::HashSet;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

/// Write `text` and a line break with one write call, so another writer's text does not land
/// inside a line that the kernel takes whole (a pipe: up to `PIPE_BUF` bytes). What a failed write
/// leaves is dropped, and the next line is tried again.
pub fn line(text: std::fmt::Arguments) {
    let text = format!("{text}\n");
    note_warning(&text);
    let _ = std::io::stderr().write_all(text.as_bytes());
}

thread_local! {
    static SAID: RefCell<HashSet<String>> = RefCell::default();
}

// Of the whole process, as a helper thread can warn too.
static WARNED: AtomicBool = AtomicBool::new(false);

// Each warning of scratchsmith starts with this, and no other line does.
fn note_warning(text: &str) {
    if text.starts_with("warning: ") {
        WARNED.store(true, Relaxed);
    }
}

/// Whether scratchsmith had a warning to write since [`new_round`], also one that [`once`] or [`first_of`] dropped.
#[must_use]
pub fn warned() -> bool {
    WARNED.load(Relaxed)
}

/// Forget the warnings of the last round of `--watch`. Not in [`new_run`]: the first pack also counts what came
/// before it, such as a warning about the download of its program.
pub fn new_round() {
    WARNED.store(false, Relaxed);
}

/// Forget what [`once`] and [`first_of`] wrote. Each pack starts with this, so each round of `--watch` warns again.
pub fn new_run() {
    SAID.take();
}

/// [`line()`], but once per run: a pack can stage twice, and a deprecation has to be a single line.
pub fn once(text: std::fmt::Arguments) {
    let text = text.to_string();
    note_warning(&text);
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
    let text = text.to_string();
    note_warning(&text);
    if SAID.with_borrow_mut(|said| said.insert(kind.to_owned())) {
        line(format_args!("{text}"));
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

    #[test]
    fn a_warning_counts_until_the_next_round_also_if_it_is_dropped() {
        // On its own, as the tests of other modules warn too.
        const CHILD: &str = "SCRATCHSMITH_TEST_WARNED";
        if std::env::var_os(CHILD).is_none() {
            let test = "stderr::tests::a_warning_counts_until_the_next_round_also_if_it_is_dropped";
            crate::test_support::rerun(test, [(CHILD, "1")]).unwrap();
            return;
        }
        let warns = |write: &dyn Fn()| {
            new_round();
            write();
            warned()
        };
        assert!(!warns(&|| line(format_args!("note: a warning: b"))));
        assert!(warns(&|| line(format_args!("warning: a"))));
        for _ in 0..2 {
            assert!(warns(&|| once(format_args!("warning: b"))));
            assert!(warns(&|| first_of("kind", format_args!("warning: c"))));
        }
        new_run();
        assert!(warned());
        assert!(warns(&|| {
            std::thread::spawn(|| line(format_args!("warning: d")))
                .join()
                .unwrap();
        }));
    }
}
