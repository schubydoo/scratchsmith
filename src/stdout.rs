//! scratchsmith's own writes to standard output. `println!` panics on a failed write, and the
//! release build aborts on a panic (exit 134), so a full stdout or a closed pipe (`| head`)
//! ended outside the 0/1/2 exit codes. [`Stdout`] records the first error instead and drops
//! the output after it. `main` then says so and exits 1, as under GitHub Actions, where
//! [`crate::actions::Routed::finish`] reports it.

use std::io::Write;
use std::sync::Mutex;

static FAILED: Mutex<Option<std::io::Error>> = Mutex::new(None);

/// Standard output that never fails a write: the first error is kept for [`finish`], and
/// later output is dropped, so a partial report is not continued past a gap.
pub struct Stdout;

impl Write for Stdout {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut failed = lock();
        if failed.is_none() {
            *failed = std::io::stdout().lock().write_all(buf).err();
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let mut failed = lock();
        if failed.is_none() {
            *failed = std::io::stdout().lock().flush().err();
        }
        Ok(())
    }
}

fn lock() -> std::sync::MutexGuard<'static, Option<std::io::Error>> {
    FAILED.lock().unwrap_or_else(|e| e.into_inner())
}

/// Flush, and take the first failed write to standard output, if any.
pub fn take_failed() -> Option<std::io::Error> {
    let _ = Stdout.flush();
    lock().take()
}

/// The stderr line for a failed write to standard output.
pub(crate) fn failed_line(err: &std::io::Error) -> String {
    format!("error: writing stdout failed: {err}\n")
}

/// A failed write to standard output is a failure (1), but a usage error (2) stays.
pub(crate) fn failed_code(code: u8) -> u8 {
    code.max(1)
}

/// Outside GitHub Actions, the end of the run: after a failed write to standard output, say
/// so on standard error and return the code for a failure. Otherwise `code`.
pub fn finish(code: u8) -> u8 {
    let Some(err) = take_failed() else {
        return code;
    };
    // Standard error can fail too, and the exit code still tells.
    let _ = std::io::stderr().write_all(failed_line(&err).as_bytes());
    failed_code(code)
}
