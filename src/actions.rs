//! GitHub Actions workflow commands in scratchsmith's output (TASK-404, F84).
//!
//! The runner reads a step's output line by line and acts on `::name::value` at the start of a
//! line (after leading whitespace) and on the legacy `##[` anywhere in a line. scratchsmith's
//! output carries names that the packed binary's supplier chose, and its hooks and tools write
//! to the same streams, so such a name could mask a value, forge an annotation or set state.
//! When `GITHUB_ACTIONS` is `true`, `main` routes standard output and standard error through
//! [`Neutraliser`], which rewrites both forms so the runner ignores them.
//!
//! A hook's output has its own filter, which lets a line-leading `::add-mask::` through, whole line
//! unchanged (TASK-432): a hook that masks a secret needs it. scratchsmith's own output keeps no
//! command at all, the mask included, because a mask matches any part of a value: a name that
//! printed `::add-mask::sha256:` would make the runner drop every job output that holds a digest.
//! Both filters write whole lines to the real streams under one lock, so a hook's line and
//! scratchsmith's never run into one line that the runner reads.
//!
//! The rewrite keeps `--format json` valid and equal: `##[` only occurs inside a JSON string,
//! where `#\u0023[` decodes to the same text, and no JSON line starts with `::`.
//!
//! An archive that `pack --oci-archive /dev/stdout` writes is not text, and a rewrite would
//! break it, so it goes to the real standard output past the filter, through
//! [`direct_stdout`] (TASK-654).

use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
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
    // Let a line-leading `::add-mask::` through: a hook's output only.
    allow_mask: bool,
}

impl Default for Neutraliser {
    fn default() -> Self {
        Neutraliser {
            start: true,
            held: Vec::new(),
            mask: false,
            allow_mask: false,
        }
    }
}

const LEGACY: &[u8] = b"##[";
const MASK: &[u8] = b"::add-mask::";

impl Neutraliser {
    /// The filter for a hook's output, which lets a line-leading `::add-mask::` through.
    pub fn for_hooks() -> Self {
        Neutraliser {
            allow_mask: true,
            ..Neutraliser::default()
        }
    }

    // A line ended, in the stream or by the writer, so what follows is a new line for the runner.
    fn break_line(&mut self) {
        self.start = true;
        self.mask = false;
    }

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
                self.break_line();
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
                if self.allow_mask && self.held.starts_with(MASK) {
                    out.append(&mut self.held);
                    self.mask = true;
                    self.start = false;
                    continue;
                }
                if self.allow_mask && MASK.starts_with(&self.held) && self.held.len() > 1 && !end {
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

/// Rewrite one whole buffer of scratchsmith's own output.
pub fn neutralise(input: &[u8]) -> Vec<u8> {
    run_whole(Neutraliser::default(), input)
}

/// Rewrite one whole buffer of a hook's output, which keeps a line-leading `::add-mask::`.
pub fn neutralise_hook(input: &[u8]) -> Vec<u8> {
    run_whole(Neutraliser::for_hooks(), input)
}

fn run_whole(mut n: Neutraliser, input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    n.feed(input, &mut out);
    n.finish(&mut out);
    out
}

// Every write to the real streams takes this lock and holds whole lines, so a line from one
// filter never continues a line from the other. The flag is set while the last write left its
// line open, which only a filter's last write can do: the next write, from another filter,
// then starts on a new line.
static WRITE: Mutex<bool> = Mutex::new(false);

// The real standard error, which a hook's filter writes to, past scratchsmith's own filter.
// Set while scratchsmith's output is routed.
static HOOK_SINK: OnceLock<OwnedFd> = OnceLock::new();

// Standard output's filter, set while scratchsmith's output is routed. Its pump can be
// replaced, which is how [`direct_stdout`] waits for it to write out what came before.
struct StdoutRoute {
    original: OwnedFd,
    failed: Arc<Mutex<Option<std::io::Error>>>,
    // Sent when the current pump has written all it read.
    done: mpsc::Receiver<()>,
}

static STDOUT_ROUTE: Mutex<Option<StdoutRoute>> = Mutex::new(None);

// A line held this long without its end is ended by the writer, so a stream with no line break
// cannot grow without limit. The filter then reads what follows as a new line.
const LONGEST_LINE: usize = 64 * 1024;

// Writes only whole lines, under [`WRITE`], and holds a partial line until its end comes.
struct Lines<W: Write> {
    to: W,
    pending: Vec<u8>,
}

impl<W: Write> Lines<W> {
    fn new(to: W) -> Self {
        Lines {
            to,
            pending: Vec::new(),
        }
    }

    fn write(&mut self, out: &[u8], n: &mut Neutraliser) -> std::io::Result<()> {
        self.pending.extend_from_slice(out);
        if let Some(i) = self.pending.iter().rposition(|&b| b == b'\r' || b == b'\n') {
            let rest = self.pending.split_off(i + 1);
            write_locked(&mut self.to, &self.pending)?;
            self.pending = rest;
        }
        if self.pending.len() > LONGEST_LINE {
            self.pending.push(b'\n');
            write_locked(&mut self.to, &self.pending)?;
            self.pending.clear();
            n.break_line();
        }
        Ok(())
    }

    fn finish(&mut self) -> std::io::Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let last = std::mem::take(&mut self.pending);
        write_locked(&mut self.to, &last)
    }
}

fn write_locked(to: &mut impl Write, bytes: &[u8]) -> std::io::Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    let mut open = WRITE.lock().unwrap_or_else(|e| e.into_inner());
    if *open {
        to.write_all(b"\n")?;
    }
    *open = false;
    to.write_all(bytes)?;
    *open = !matches!(bytes.last(), Some(b'\r' | b'\n'));
    to.flush()
}

/// Where a hook's standard output and standard error go while scratchsmith's output is routed:
/// one pipe, read by the hook filter, which writes to the real standard error.
pub struct HookOutput {
    writer: std::io::PipeWriter,
    done: mpsc::Receiver<()>,
}

impl HookOutput {
    /// The pipe for the hook's standard output and standard error.
    pub fn stdio(&self) -> std::io::Result<(std::process::Stdio, std::process::Stdio)> {
        Ok((
            self.writer.try_clone()?.into(),
            self.writer.try_clone()?.into(),
        ))
    }

    /// Close this end of the pipe and wait for the filter to write the rest. A process the hook
    /// left running may still hold the pipe, so the wait has a limit.
    pub fn finish(self) {
        let HookOutput { writer, done } = self;
        drop(writer);
        let _ = done.recv_timeout(Duration::from_secs(5));
    }
}

/// The pipe for a hook's output, in GitHub Actions. `None` when scratchsmith's output is not
/// routed, and the hook then writes to scratchsmith's standard error as any child does.
pub fn hook_output() -> std::io::Result<Option<HookOutput>> {
    let Some(sink) = HOOK_SINK.get() else {
        return Ok(None);
    };
    let (reader, writer) = std::io::pipe()?;
    let to = std::fs::File::from(sink.try_clone()?);
    let (tx, done) = mpsc::channel();
    // Must not read the environment: see the thread rule on `registry::registry_clients`.
    std::thread::spawn(move || {
        pump(reader, to, Neutraliser::for_hooks(), None);
        let _ = tx.send(());
    });
    Ok(Some(HookOutput { writer, done }))
}

/// Standard output and standard error, routed through [`Neutraliser`] until
/// [`Routed::finish`], or until this drops.
pub struct Routed {
    originals: [OwnedFd; 2],
    // Standard error's pump. Standard output's is in [`STDOUT_ROUTE`].
    done: mpsc::Receiver<()>,
    // The first failed write to the real standard output, set when it happens.
    stdout_failed: Arc<Mutex<Option<std::io::Error>>>,
    restored: bool,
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
    // Only a failed write to standard output fails the run.
    let stdout_failed: Arc<Mutex<Option<std::io::Error>>> = Arc::default();
    let stdout_done = pump_stdout(&originals[0], &stdout_failed)?;
    *STDOUT_ROUTE.lock().unwrap_or_else(|e| e.into_inner()) = Some(StdoutRoute {
        original: originals[0].try_clone()?,
        failed: Arc::clone(&stdout_failed),
        done: stdout_done,
    });
    let (reader, writer) = std::io::pipe()?;
    let to = std::fs::File::from(originals[1].try_clone()?);
    let (tx, done) = mpsc::channel();
    // Must not read the environment: see the thread rule on `registry::registry_clients`.
    std::thread::spawn(move || {
        pump(reader, to, Neutraliser::default(), None);
        let _ = tx.send(());
    });
    rustix::stdio::dup2_stderr(&writer)?;
    // The build aborts on a panic, which would lose a message still in the pipe, so the
    // message goes straight to the real standard error, rewritten the same way.
    // It says what the default hook says: the thread, the message and, as RUST_BACKTRACE
    // asks, a backtrace.
    let _ = HOOK_SINK.set(originals[1].try_clone()?);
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
        let _ = write_locked(&mut &stderr, &neutralise(text.as_bytes()));
    }));
    Ok(Routed {
        originals,
        done,
        stdout_failed,
        restored: false,
    })
}

// A new pipe on standard output, with a pump that filters it to `original`. Putting the pipe
// on fd 1 closes the last write end of the pipe before it, if any.
fn pump_stdout(
    original: &OwnedFd,
    failed: &Arc<Mutex<Option<std::io::Error>>>,
) -> std::io::Result<mpsc::Receiver<()>> {
    let (reader, writer) = std::io::pipe()?;
    let to = std::fs::File::from(original.try_clone()?);
    let failed = Arc::clone(failed);
    let (tx, done) = mpsc::channel();
    // Must not read the environment: see the thread rule on `registry::registry_clients`.
    std::thread::spawn(move || {
        pump(reader, to, Neutraliser::default(), Some(&failed));
        let _ = tx.send(());
    });
    rustix::stdio::dup2_stdout(&writer)?;
    Ok(done)
}

/// The file to write exact bytes into, such as an archive, at a path the user named. While
/// scratchsmith's output is routed, a path to standard output (`/dev/stdout`) opens the
/// filter's pipe, and the filter would rewrite the bytes (TASK-654). For that pipe this returns
/// the real standard output, once the filter has written out all that came before, so a
/// report printed earlier stays ahead of the bytes. Any other file comes back unchanged.
pub fn direct_stdout(file: std::fs::File) -> std::io::Result<std::fs::File> {
    let mut route = STDOUT_ROUTE.lock().unwrap_or_else(|e| e.into_inner());
    let Some(route) = route.as_mut() else {
        return Ok(file);
    };
    if !same_file(file.as_fd(), std::io::stdout().as_fd())? {
        return Ok(file);
    }
    // The file holds the pipe open too, and the pump ends only once every write end closes.
    drop(file);
    let mut stdout = std::io::stdout().lock();
    let _ = stdout.flush();
    let old = std::mem::replace(
        &mut route.done,
        pump_stdout(&route.original, &route.failed)?,
    );
    // As in `Routed::restore`, a child that outlived its step may still hold the old pipe.
    let _ = old.recv_timeout(Duration::from_secs(5));
    Ok(std::fs::File::from(route.original.try_clone()?))
}

fn same_file(a: std::os::fd::BorrowedFd, b: std::os::fd::BorrowedFd) -> std::io::Result<bool> {
    let (a, b) = (rustix::fs::fstat(a)?, rustix::fs::fstat(b)?);
    Ok((a.st_dev, a.st_ino) == (b.st_dev, b.st_ino))
}

// Without `failed`, the pump stops at a write error, and the pipe closes, as before TASK-602.
// With it, the pump puts the first write error there when it happens, then reads on to the end
// and drops what it reads, so a writer to the pipe never meets a closed pipe. Only standard
// output's pump drains (decision-119).
fn pump(
    mut from: std::io::PipeReader,
    to: std::fs::File,
    mut n: Neutraliser,
    failed: Option<&Mutex<Option<std::io::Error>>>,
) {
    let mut to = Lines::new(to);
    let mut buf = [0u8; 8192];
    let mut out = Vec::new();
    let mut ok = true;
    loop {
        match from.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(_) if !ok => continue,
            Ok(len) => n.feed(&buf[..len], &mut out),
        }
        if let Err(err) = to.write(&out, &mut n) {
            let Some(failed) = failed else {
                return;
            };
            record(failed, err);
            ok = false;
        }
        out.clear();
    }
    if ok {
        n.finish(&mut out);
        match failed {
            Some(failed) => {
                if let Err(err) = to.write(&out, &mut n).and_then(|()| to.finish()) {
                    record(failed, err);
                }
            }
            None => {
                let _ = to.write(&out, &mut n);
                let _ = to.finish();
            }
        }
    }
}

fn record(failed: &Mutex<Option<std::io::Error>>, err: std::io::Error) {
    failed
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_or_insert(err);
}

// A failed write to standard output is a failure (1), but a usage error (2) stays.
fn failed_code(code: u8) -> u8 {
    code.max(1)
}

impl Routed {
    /// Put the real streams back and wait for the filters to write the rest. After a failed
    /// write to the real standard output, say so on standard error and return the exit code
    /// for a failure: 1, unless `code` is already 2.
    pub fn finish(mut self, code: u8) -> u8 {
        self.restore();
        // Read after the timed wait, which a child that outlived the pack can cut short.
        let failed = self
            .stdout_failed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let Some(err) = failed else {
            return code;
        };
        let line = format!("error: writing stdout failed: {err}\n");
        // The real standard error can fail too, and the exit code still tells.
        let _ = write_locked(&mut std::io::stderr(), &neutralise(line.as_bytes()));
        failed_code(code)
    }

    fn restore(&mut self) {
        if std::mem::replace(&mut self.restored, true) {
            return;
        }
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
        // Putting the real streams back closes the pipes' last write ends, unless a child
        // that outlived the pack still holds one, so the wait for the rest has a limit.
        let _ = rustix::stdio::dup2_stdout(&self.originals[0]);
        let _ = rustix::stdio::dup2_stderr(&self.originals[1]);
        let stdout = STDOUT_ROUTE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(route) = stdout {
            if route.done.recv_timeout(Duration::from_secs(5)).is_err() {
                return;
            }
        }
        let _ = self.done.recv_timeout(Duration::from_secs(5));
    }
}

impl Drop for Routed {
    fn drop(&mut self) {
        self.restore();
    }
}

#[cfg(test)]
mod tests {
    use super::{failed_code, neutralise, neutralise_hook, pump, Lines, Neutraliser, LONGEST_LINE};

    fn n(s: &str) -> String {
        String::from_utf8(neutralise(s.as_bytes())).unwrap()
    }

    fn h(s: &str) -> String {
        String::from_utf8(neutralise_hook(s.as_bytes())).unwrap()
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
    fn a_hook_add_mask_line_passes_through_whole() {
        // TASK-432 (F1): a hook's mask keeps its secret out of the job log.
        for s in [
            "::add-mask::s",
            "ok\n  \t::add-mask::s ##[error]x\n",
            "a\r::add-mask::",
        ] {
            assert_eq!(h(s), s);
        }
        // Only the mask: the next line, another name or a cut-off one is rewritten.
        assert_eq!(
            h("::add-mask::s\n::error::x"),
            "::add-mask::s\n:\\u003aerror::x"
        );
        assert_eq!(h("::add-masks::s"), ":\\u003aadd-masks::s");
        assert_eq!(h("::ADD-MASK::s"), ":\\u003aADD-MASK::s");
        assert_eq!(h("::add-mask:s"), ":\\u003aadd-mask:s");
        assert_eq!(h("::add-mask"), ":\\u003aadd-mask");
        assert_eq!(h("x ::add-mask::s ##[e]"), "x ::add-mask::s #\\u0023[e]");
        assert_eq!(h("::stop-commands::t"), ":\\u003astop-commands::t");
    }

    #[test]
    fn scratchsmith_own_output_keeps_no_add_mask() {
        // TASK-432 (F1): a mask matches any part of a value, so a supplier's name that printed
        // `::add-mask::sha256:` would blank every job output holding a digest.
        assert_eq!(n("::add-mask::s"), ":\\u003aadd-mask::s");
        assert_eq!(
            n("ok\n  \t::add-mask::sha256:\n"),
            "ok\n  \t:\\u003aadd-mask::sha256:\n"
        );
        assert_eq!(n("a\r::add-mask::"), "a\r:\\u003aadd-mask::");
        // Rewritten the same way in a hook's mode, the rest of what both filters share.
        for s in ["::error::x", " ::set-output name=a::b", "x ##[error]y"] {
            assert_eq!(n(s), h(s));
        }
    }

    #[test]
    fn lines_go_out_whole_and_a_long_line_is_ended() {
        // The only test that writes through the shared lock, so its open-line flag is not
        // changed by another test running at the same time.
        let mut f = Neutraliser::default();
        let mut a = Lines::new(Vec::new());
        a.write(b"ab", &mut f).unwrap();
        assert!(a.to.is_empty(), "a partial line is held");
        a.write(b"c\rd\ne", &mut f).unwrap();
        assert_eq!(a.to, b"abc\rd\n");

        // A line longer than the limit is ended by the writer, and the filter reads what follows
        // as a new line, where `::` is rewritten.
        let mut long = Lines::new(Vec::new());
        let mut f = Neutraliser::for_hooks();
        let mut out = Vec::new();
        f.feed(&vec![b'a'; LONGEST_LINE + 1], &mut out);
        long.write(&out, &mut f).unwrap();
        assert_eq!(long.to.len(), LONGEST_LINE + 2);
        assert_eq!(long.to.last(), Some(&b'\n'));
        out.clear();
        f.feed(b"::error::x\n", &mut out);
        assert_eq!(out, b":\\u003aerror::x\n");

        // The limit is 64 KiB, and a line of exactly that length is still held whole.
        assert_eq!(LONGEST_LINE, 65_536);
        let mut held = Lines::new(Vec::new());
        held.write(&vec![b'a'; 65_536], &mut Neutraliser::for_hooks())
            .unwrap();
        assert!(held.to.is_empty(), "a line at the limit is not ended");

        // A filter's last partial line goes out, and the next write, from another filter,
        // starts on a new line, so the two never make one line for the runner.
        a.finish().unwrap();
        assert_eq!(a.to, b"abc\rd\ne");
        let mut b = Lines::new(Vec::new());
        b.write(b":error::x\n", &mut Neutraliser::default())
            .unwrap();
        assert_eq!(b.to, b"\n:error::x\n");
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
        for (whole, mode) in [
            (
                neutralise(input),
                Neutraliser::default as fn() -> Neutraliser,
            ),
            (neutralise_hook(input), Neutraliser::for_hooks),
        ] {
            for size in 1..input.len() {
                let mut n = mode();
                let mut out = Vec::new();
                for chunk in input.chunks(size) {
                    n.feed(chunk, &mut out);
                }
                n.finish(&mut out);
                assert_eq!(out, whole, "chunks of {size}");
            }
        }
    }

    #[test]
    fn without_a_slot_the_pump_stops_at_a_write_error() {
        use std::io::Write as _;
        let (reader, mut writer) = std::io::pipe().unwrap();
        let full = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .expect("open /dev/full");
        writer.write_all(b"a line\n").unwrap();
        // The writer stays open, so a pump that drained would never return.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            pump(reader, full, Neutraliser::default(), None);
            let _ = tx.send(());
        });
        assert!(
            rx.recv_timeout(std::time::Duration::from_secs(5)).is_ok(),
            "the stderr and hook pumps stop at a write error, as before TASK-602"
        );
        drop(writer);
    }

    #[test]
    fn the_pump_keeps_a_write_error_and_still_drains_its_pipe() {
        use std::io::Write as _;
        let (reader, mut writer) = std::io::pipe().unwrap();
        let full = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .expect("open /dev/full");
        // Many times a pipe's buffer: the write fails with a closed pipe unless the pump reads on.
        let feeder =
            std::thread::spawn(move || writer.write_all("a line\n".repeat(1 << 19).as_bytes()));
        let failed = std::sync::Mutex::new(None);
        pump(reader, full, Neutraliser::default(), Some(&failed));
        assert_eq!(
            failed.into_inner().unwrap().map(|e| e.kind()),
            Some(std::io::ErrorKind::StorageFull)
        );
        feeder
            .join()
            .unwrap()
            .expect("the pipe stayed open to its end");
    }

    #[test]
    fn a_failed_stdout_write_exits_1_and_a_usage_error_keeps_2() {
        assert_eq!(failed_code(0), 1);
        assert_eq!(failed_code(1), 1);
        assert_eq!(failed_code(2), 2);
    }
}
