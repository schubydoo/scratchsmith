//! GitHub Actions workflow commands in scratchsmith's output (TASK-404, F84).
//!
//! The runner reads a step's output line by line and acts on `::name::value` at the start of a
//! line (after leading whitespace) and on the legacy `##[` anywhere in a line. scratchsmith's
//! output carries names that the packed binary's supplier chose, and its hooks and tools write
//! to the same streams, so such a name could mask a value, forge an annotation or set state.
//! When `GITHUB_ACTIONS` is `true`, `main` routes standard output and standard error through
//! [`Neutraliser`], which rewrites both forms so the runner ignores them.
//!
//! `::add-mask::` at a line start passes through, whole line unchanged (TASK-432). A hook that
//! masks a secret needs it. A mask hides its value in the log, and the runner also drops a job
//! output that holds the value. It sets no output, state or annotation.
//!
//! The rewrite keeps `--format json` valid and equal: `##[` only occurs inside a JSON string,
//! where `#\u0023[` decodes to the same text, and no JSON line starts with `::`.

use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::sync::mpsc;
use std::time::Duration;

/// Streaming rewrite of workflow commands. Bytes go in through [`Neutraliser::feed`] in chunks
/// of any size, and come out the same as for one whole chunk.
#[derive(Debug)]
pub struct Neutraliser {
    // In a line's leading whitespace, where `::` starts a command.
    start: bool,
    // Bytes that may still turn into a command, held until the next byte settles it.
    held: Vec<u8>,
    // In an `::add-mask::` line, which passes through unchanged up to its end.
    mask: bool,
}

impl Default for Neutraliser {
    fn default() -> Self {
        Neutraliser {
            start: true,
            held: Vec::new(),
            mask: false,
        }
    }
}

const LEGACY: &[u8] = b"##[";
const MASK: &[u8] = b"::add-mask::";

impl Neutraliser {
    /// Rewrite `input`, appending what is settled to `out`.
    pub fn feed(&mut self, input: &[u8], out: &mut Vec<u8>) {
        for &b in input {
            self.held.push(b);
            self.settle(out, false);
        }
    }

    /// Flush the bytes held at the end of the stream. A partial command there is no command.
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        self.settle(out, true);
        out.append(&mut self.held);
    }

    fn settle(&mut self, out: &mut Vec<u8>, end: bool) {
        while let Some(&first) = self.held.first() {
            // .NET's ReadLine, which the runner uses, ends a line at `\r` as well as `\n`.
            if first == b'\r' || first == b'\n' {
                out.push(first);
                self.held.remove(0);
                self.start = true;
                self.mask = false;
                continue;
            }
            if self.mask {
                out.push(first);
                self.held.remove(0);
                continue;
            }
            if self.start {
                match leading_space(&self.held) {
                    Space::Char(len) => {
                        out.extend(self.held.drain(..len));
                        continue;
                    }
                    Space::Incomplete if !end => return,
                    _ => {}
                }
                if self.held.starts_with(MASK) {
                    out.append(&mut self.held);
                    self.mask = true;
                    self.start = false;
                    continue;
                }
                if MASK.starts_with(&self.held) && self.held.len() > 1 && !end {
                    return;
                }
                if self.held.starts_with(b"::") {
                    out.extend_from_slice(b":\\u003a");
                    self.held.drain(..2);
                    self.start = false;
                    continue;
                }
                if self.held == b":" && !end {
                    return;
                }
                self.start = false;
            }
            if self.held.starts_with(LEGACY) {
                out.extend_from_slice(b"#\\u0023[");
                self.held.drain(..LEGACY.len());
                continue;
            }
            if LEGACY.starts_with(&self.held) && !end {
                return;
            }
            out.push(first);
            self.held.remove(0);
        }
    }
}

enum Space {
    Char(usize),
    Incomplete,
    Other,
}

// The whitespace that .NET's TrimStart removes is Unicode White_Space, as Rust's is_whitespace.
fn leading_space(bytes: &[u8]) -> Space {
    let head = &bytes[..bytes.len().min(4)];
    let valid = match std::str::from_utf8(head) {
        Ok(s) => s,
        Err(e) if e.error_len().is_none() && e.valid_up_to() == 0 => return Space::Incomplete,
        Err(e) => std::str::from_utf8(&head[..e.valid_up_to()]).unwrap_or_default(),
    };
    match valid.chars().next() {
        Some(c) if c.is_whitespace() && c != '\r' && c != '\n' => Space::Char(c.len_utf8()),
        _ => Space::Other,
    }
}

/// Rewrite one whole buffer.
pub fn neutralise(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut n = Neutraliser::default();
    n.feed(input, &mut out);
    n.finish(&mut out);
    out
}

/// Standard output and standard error, routed through [`Neutraliser`] until this drops.
pub struct Routed {
    originals: [OwnedFd; 2],
    done: mpsc::Receiver<()>,
}

/// In GitHub Actions, route standard output and standard error through [`Neutraliser`], for
/// scratchsmith and every child it starts. Elsewhere, or if a pipe cannot be made, `None`.
pub fn route_if_actions() -> Option<Routed> {
    if std::env::var_os("GITHUB_ACTIONS").is_none_or(|v| v != "true") {
        return None;
    }
    route().ok()
}

fn route() -> std::io::Result<Routed> {
    let originals = [
        std::io::stdout().as_fd().try_clone_to_owned()?,
        std::io::stderr().as_fd().try_clone_to_owned()?,
    ];
    let (tx, done) = mpsc::channel();
    for (i, original) in originals.iter().enumerate() {
        let (reader, writer) = std::io::pipe()?;
        let to = std::fs::File::from(original.try_clone()?);
        let tx = tx.clone();
        std::thread::spawn(move || {
            pump(reader, to);
            let _ = tx.send(());
        });
        match i {
            0 => rustix::stdio::dup2_stdout(&writer)?,
            _ => rustix::stdio::dup2_stderr(&writer)?,
        }
    }
    // The build aborts on a panic, which would lose a message still in the pipe, so the
    // message goes straight to the real standard error, rewritten the same way.
    // It says what the default hook says: the thread, the message and, as RUST_BACKTRACE
    // asks, a backtrace.
    let stderr = std::fs::File::from(originals[1].try_clone()?);
    std::panic::set_hook(Box::new(move |info| {
        let thread = std::thread::current();
        let name = thread.name().unwrap_or("<unnamed>");
        let trace = std::backtrace::Backtrace::capture();
        let text = match trace.status() {
            std::backtrace::BacktraceStatus::Captured => {
                format!("thread '{name}' {info}\nstack backtrace:\n{trace}\n")
            }
            _ => format!("thread '{name}' {info}\n"),
        };
        let _ = (&stderr).write_all(&neutralise(text.as_bytes()));
    }));
    Ok(Routed { originals, done })
}

fn pump(mut from: std::io::PipeReader, mut to: std::fs::File) {
    let mut n = Neutraliser::default();
    let mut buf = [0u8; 8192];
    let mut out = Vec::new();
    loop {
        match from.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(len) => n.feed(&buf[..len], &mut out),
        }
        if to.write_all(&out).is_err() {
            return;
        }
        out.clear();
    }
    n.finish(&mut out);
    let _ = to.write_all(&out);
}

impl Drop for Routed {
    fn drop(&mut self) {
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
        // Putting the real streams back closes the pipes' last write ends, unless a child
        // that outlived the pack still holds one, so the wait for the rest has a limit.
        let _ = rustix::stdio::dup2_stdout(&self.originals[0]);
        let _ = rustix::stdio::dup2_stderr(&self.originals[1]);
        for _ in 0..2 {
            if self.done.recv_timeout(Duration::from_secs(5)).is_err() {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::neutralise;

    fn n(s: &str) -> String {
        String::from_utf8(neutralise(s.as_bytes())).unwrap()
    }

    #[test]
    fn a_command_at_a_line_start_or_a_legacy_one_anywhere_is_rewritten() {
        assert_eq!(n("::error::x"), ":\\u003aerror::x");
        assert_eq!(n("a\r::warning::w"), "a\r:\\u003awarning::w");
        assert_eq!(n("\u{a0}\u{3000}::x::"), "\u{a0}\u{3000}:\\u003ax::");
        assert_eq!(n("lib ##[error]x"), "lib #\\u0023[error]x");
        assert_eq!(n("###["), "##\\u0023[");
    }

    #[test]
    fn an_add_mask_line_passes_through_whole() {
        // TASK-432 (F1): a hook's mask keeps its secret out of the job log.
        for s in [
            "::add-mask::s",
            "ok\n  \t::add-mask::s ##[error]x\n",
            "a\r::add-mask::",
        ] {
            assert_eq!(n(s), s);
        }
        // Only the mask: the next line, another name or a cut-off one is rewritten.
        assert_eq!(
            n("::add-mask::s\n::error::x"),
            "::add-mask::s\n:\\u003aerror::x"
        );
        assert_eq!(n("::add-masks::s"), ":\\u003aadd-masks::s");
        assert_eq!(n("::ADD-MASK::s"), ":\\u003aADD-MASK::s");
        assert_eq!(n("::add-mask:s"), ":\\u003aadd-mask:s");
        assert_eq!(n("::add-mask"), ":\\u003aadd-mask");
        assert_eq!(n("x ::add-mask::s ##[e]"), "x ::add-mask::s #\\u0023[e]");
    }

    #[test]
    fn other_text_is_kept() {
        for s in [
            "",
            "a::b",
            "x ::y",
            ":",
            "#",
            "##",
            "# [",
            "warning: a: b\n",
            "é::",
        ] {
            assert_eq!(n(s), s);
        }
    }

    #[test]
    fn json_stays_equal() {
        let v = serde_json::json!({ "tag": "##[error]x", "name": "::error::y\r::z" });
        for text in [v.to_string(), serde_json::to_string_pretty(&v).unwrap()] {
            let back: serde_json::Value =
                serde_json::from_slice(&neutralise(text.as_bytes())).unwrap();
            assert_eq!(back, v);
        }
    }

    #[test]
    fn chunks_of_any_size_give_the_same_output() {
        let input = "a\r\n \u{2003}::e::x ##[y] #\n::add-mask::m ##[z]\r::add-m\n::".as_bytes();
        let whole = neutralise(input);
        for size in 1..input.len() {
            let mut n = super::Neutraliser::default();
            let mut out = Vec::new();
            for chunk in input.chunks(size) {
                n.feed(chunk, &mut out);
            }
            n.finish(&mut out);
            assert_eq!(out, whole, "chunks of {size}");
        }
    }
}
