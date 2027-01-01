//! scratchsmith's own writes to standard output. `println!` panics on a failed write, and the
//! release build aborts on a panic (exit 134), so a full stdout or a closed pipe (`| head`)
//! ended outside the 0/1/2 exit codes. [`Stdout`] records the first error instead and drops
//! the output after it. `main` then says so and exits 1, as under GitHub Actions, where
//! [`crate::actions::Routed::finish`] reports it.

use std::io::Write;
use std::os::fd::{AsFd, BorrowedFd};
use std::sync::Mutex;

static STATE: Mutex<State> = Mutex::new(State {
    checked: false,
    failed: None,
});

#[derive(Default)]
struct State {
    // Whether the stream was found open for writing.
    checked: bool,
    failed: Option<std::io::Error>,
}

impl State {
    // std takes EBADF from standard output as a success, so a report to `1< file` was lost and the
    // run exited 0. So the first write checks the stream itself.
    fn write(&mut self, buf: &[u8], to: &mut impl Write, writable: impl FnOnce() -> bool) {
        if self.failed.is_some() || buf.is_empty() {
            return;
        }
        self.checked = self.checked || writable();
        self.failed = if self.checked {
            to.write_all(buf).err()
        } else {
            Some(rustix::io::Errno::BADF.into())
        };
    }

    fn flush(&mut self, to: &mut impl Write) {
        if self.failed.is_none() {
            self.failed = to.flush().err();
        }
    }
}

/// Standard output that never fails a write: the first error is kept for [`finish`], and
/// later output is dropped, so a partial report is not continued past a gap. Once the error is
/// taken, output goes on: std's buffer can still hold text of the failed report, which then goes
/// out first if the stream takes writes again.
pub struct Stdout;

impl Write for Stdout {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut state = lock();
        let stdout = std::io::stdout();
        state.write(buf, &mut stdout.lock(), || writable(stdout.as_fd()));
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        lock().flush(&mut std::io::stdout().lock());
        Ok(())
    }
}

fn lock() -> std::sync::MutexGuard<'static, State> {
    STATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Whether `fd` is open for writing. Access mode 3 allows only ioctl.
pub(crate) fn writable(fd: BorrowedFd) -> bool {
    use rustix::fs::OFlags;
    rustix::fs::fcntl_getfl(fd)
        .is_ok_and(|f| ![OFlags::RDONLY, OFlags::ACCMODE].contains(&(f & OFlags::ACCMODE)))
}

/// Flush, and take the first failed write to standard output, if any.
#[must_use]
pub fn take_failed() -> Option<std::io::Error> {
    let _ = Stdout.flush();
    std::mem::take(&mut *lock()).failed
}

/// The stderr line for a failed write to standard output.
pub(crate) fn failed_line(err: &std::io::Error) -> String {
    format!("error: writing stdout failed: {err}\n")
}

/// A failed write to standard output is a failure (1), but a usage error (2) stays.
pub(crate) fn failed_code(code: u8) -> u8 {
    code.max(1)
}

/// After a failed write to standard output, say so on standard error, and let later output
/// through again. Says whether one failed. Under GitHub Actions the output filter holds the
/// error until the end of the run, so this finds none.
pub(crate) fn report_failed() -> bool {
    let Some(err) = take_failed() else {
        return false;
    };
    // Standard error can fail too, and the exit code still tells.
    let _ = std::io::stderr().write_all(failed_line(&err).as_bytes());
    true
}

/// Outside GitHub Actions, the end of the run: after a failed write to standard output, say
/// so on standard error and return the code for a failure. Otherwise `code`.
#[must_use]
pub fn finish(code: u8) -> u8 {
    crate::proc::leave_exit_to_signal();
    if report_failed() {
        failed_code(code)
    } else {
        code
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fails its first write, then accepts.
    #[derive(Default)]
    struct FailsOnce {
        failed: bool,
        got: Vec<u8>,
    }

    impl Write for FailsOnce {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if !std::mem::replace(&mut self.failed, true) {
                return Err(std::io::ErrorKind::StorageFull.into());
            }
            self.got.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn the_first_error_is_kept_and_output_is_dropped_until_it_is_taken() {
        let (mut state, mut to) = (State::default(), FailsOnce::default());
        state.write(b"lost", &mut to, || true);
        state.write(b"dropped", &mut to, || true);
        state.flush(&mut to);
        assert_eq!(to.got, b"", "output went on past the gap");
        let err = std::mem::take(&mut state).failed.expect("the first error");
        assert_eq!(err.kind(), std::io::ErrorKind::StorageFull);

        state.write(b"next", &mut to, || true);
        assert_eq!(to.got, b"next");
        assert!(state.failed.is_none());
    }

    #[test]
    fn a_stream_not_open_for_writing_fails_the_first_write_with_text() {
        let (mut state, mut to) = (State::default(), Vec::new());
        state.write(b"", &mut to, || panic!("an empty write needs no check"));
        state.write(b"text", &mut to, || false);
        assert_eq!(to, b"");
        let err = state.failed.expect("the write must fail");
        assert_eq!(err.raw_os_error(), Some(libc::EBADF));
    }

    #[test]
    fn only_a_mode_that_allows_a_write_counts_as_writable() {
        for (mode, expected) in [
            (libc::O_RDONLY, false),
            (libc::O_WRONLY, true),
            (libc::O_RDWR, true),
            (libc::O_ACCMODE, false),
        ] {
            let fd = rustix::fs::open(
                "/dev/null",
                rustix::fs::OFlags::from_bits_retain(mode.cast_unsigned()),
                rustix::fs::Mode::empty(),
            )
            .unwrap();
            assert_eq!(writable(fd.as_fd()), expected, "mode {mode}");
        }
    }
}
