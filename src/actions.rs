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
//! where `#\u0023[` decodes to the same text, and no JSON line starts with `::`. A report with a
//! line that the filter would end goes out by `print_json`, whole.
//!
//! An archive that `pack --oci-archive /dev/stdout` writes is not text, and a rewrite would
//! break it, so it goes to the real stream past the filter, through [`raw_output`]: as it is to
//! a regular file or the null device, and to any other stream only while it holds no command
//! (TASK-654).

use std::io::{Read, Seek, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard, OnceLock, PoisonError};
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
    #[must_use]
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
#[must_use]
pub fn neutralise(input: &[u8]) -> Vec<u8> {
    run_whole(Neutraliser::default(), input)
}

/// Rewrite one whole buffer of a hook's output, which keeps a line-leading `::add-mask::`.
#[must_use]
pub fn neutralise_hook(input: &[u8]) -> Vec<u8> {
    run_whole(Neutraliser::for_hooks(), input)
}

fn run_whole(mut n: Neutraliser, input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    n.feed(input, &mut out);
    n.finish(&mut out);
    out
}

// Every write of a filter to the real streams takes this lock, by [`lock_write`], and holds whole
// lines, so a line from one filter never continues a line from the other. The panic hook takes it
// too, but not on a thread that holds it already. Each real stream has its own state, found by
// its device and inode, so standard output and standard error on one pipe (`2>&1`) share it.
// `open` is set while the last write left the stream's line open, which only a filter's last
// write can do: the next write, from another filter, then starts on a new line. The count of
// writes lets a check of raw bytes ([`Check`]) see that another writer put text between two of
// its writes.
static WRITE: Mutex<Vec<Written>> = Mutex::new(Vec::new());

std::thread_local!(static HOLDS_WRITE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });

// [`WRITE`], locked by this thread, which `HOLDS_WRITE` tells the panic hook.
struct WriteGuard(MutexGuard<'static, Vec<Written>>);

fn lock_write() -> WriteGuard {
    let all = WRITE.lock().unwrap_or_else(PoisonError::into_inner);
    HOLDS_WRITE.set(true);
    WriteGuard(all)
}

impl Drop for WriteGuard {
    fn drop(&mut self) {
        HOLDS_WRITE.set(false);
    }
}

struct Written {
    stream: StreamKey,
    open: bool,
    count: u64,
}

// A real stream's device and inode.
type StreamKey = (u64, u64);

// The key of a writer that is not a real stream, such as a test's buffer.
const NO_STREAM: StreamKey = (0, 0);

fn stream_key(fd: std::os::fd::BorrowedFd) -> StreamKey {
    rustix::fs::fstat(fd).map_or(NO_STREAM, |st| (st.st_dev, st.st_ino))
}

fn written(all: &mut Vec<Written>, stream: StreamKey) -> &mut Written {
    let i = if let Some(i) = all.iter().position(|w| w.stream == stream) {
        i
    } else {
        all.push(Written {
            stream,
            open: false,
            count: 0,
        });
        all.len() - 1
    };
    &mut all[i]
}

// The real standard error, which a hook's filter writes to, past scratchsmith's own filter.
// Set while scratchsmith's output is routed.
static HOOK_SINK: OnceLock<OwnedFd> = OnceLock::new();

// The filter of standard output (0) and of standard error (1), set while scratchsmith's output
// is routed. A pump can be replaced, which is how [`raw_output`] waits for it to write out what
// came before.
struct StreamRoute {
    original: OwnedFd,
    // Standard output's only: a failed write there fails the run.
    failed: Option<Arc<Mutex<Option<std::io::Error>>>>,
    pump: Pump,
    // Earlier pumps that did not drain, a hook's included: a process still holds their pipes.
    // The next archive and the end of the run wait for each again, unless it stayed silent since
    // or text of that process already came, and the archive watches them while it is written.
    undrained: Vec<Pump>,
}

// A filter's pump thread.
struct Pump {
    // Sent when it has written all it read.
    done: mpsc::Receiver<()>,
    progress: Arc<Progress>,
    // The pump's own pipe, only to look at.
    pipe: Arc<std::io::PipeReader>,
    // Its reads when a wait for it ended with no progress.
    waited: Option<u64>,
}

impl Pump {
    fn ended(&self) -> bool {
        matches!(
            self.done.try_recv(),
            Ok(()) | Err(mpsc::TryRecvError::Disconnected)
        )
    }

    // A process still holds the pipe, and nothing came since a wait for this pump ended, so it
    // needs no second one. The look at the pipe comes first: once the last holder closes it, the
    // pump may not have ended yet, and its last line is still to come. The pump is busy from before
    // it empties the pipe until it has counted the read, so `busy` comes before the count.
    fn still_silent(&self) -> bool {
        use rustix::event::{poll, PollFd, PollFlags, Timespec};
        let mut pipe = [PollFd::new(&self.pipe, PollFlags::IN)];
        let now = Timespec::default();
        self.waited.is_some()
            && poll(&mut pipe, Some(&now)).is_ok_and(|ready| ready == 0)
            && !self.progress.busy.load(Ordering::SeqCst)
            && self.waited == Some(self.progress.reads.load(Ordering::SeqCst))
    }

    // The pipe is empty, and the pump wrote out what it read, but for a line that has no end yet.
    // The look at the pipe comes first: the pump is busy from before the read that empties it. A
    // failed look counts as empty, so the start of a hook never hangs on it.
    fn caught_up(&self) -> bool {
        caught_up(&self.pipe, &self.progress)
    }

    // Wait until the pump wrote out all that is in its pipe now, however long a slow reader takes.
    // It needs no end of the pipe, so a silent process that holds it costs no wait. One that keeps
    // writing can keep the pipe full, so text past what was there also ends the wait.
    fn catch_up(&self) {
        let past = past_the_text(&self.pipe, &self.progress);
        while !self.caught_up()
            && self.progress.bytes.load(Ordering::SeqCst) < past
            && !self.ended()
        {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

fn caught_up(pipe: &std::io::PipeReader, progress: &Progress) -> bool {
    !rustix::io::ioctl_fionread(pipe).is_ok_and(|n| n > 0) && !progress.busy.load(Ordering::SeqCst)
}

// The count of bytes at which a pump has written out all that is in its pipe now.
fn past_the_text(pipe: &std::io::PipeReader, progress: &Progress) -> u64 {
    let read = progress.bytes.load(Ordering::SeqCst);
    let there = rustix::io::ioctl_fionread(pipe).unwrap_or(0);
    // One read may be under way and not counted yet. The last read counted may not be written
    // out yet, so it must be one that starts past the text.
    read + there + 2 * READ_MAX as u64
}

// The pumps that run, for `drain_filters`, which cannot take `STREAMS`: a thread holds that one
// while it waits for a slow reader. This one is held only to look at the list or change it.
type Running = (Arc<std::io::PipeReader>, Arc<Progress>);
static PUMPS: Mutex<Vec<Running>> = Mutex::new(Vec::new());

fn pumps() -> MutexGuard<'static, Vec<Running>> {
    PUMPS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Before a signal ends scratchsmith: wait until each filter wrote out what is in its pipe now, a
/// last line with no line break too, if nothing holds the pipe. Until `until` at most, as the
/// reader can be stuck.
pub(crate) fn drain_filters(until: std::time::Instant) {
    let mut left: Vec<(Running, u64)> = pumps()
        .iter()
        .map(|(pipe, progress)| {
            let past = past_the_text(pipe, progress);
            ((Arc::clone(pipe), Arc::clone(progress)), past)
        })
        .collect();
    loop {
        left.retain(|((pipe, progress), past)| {
            // The start of a line that a process never ends costs the rest of the time.
            let wrote = caught_up(pipe, progress) && !progress.held.load(Ordering::SeqCst);
            let ended = progress.ended.load(Ordering::SeqCst);
            !(ended || wrote || progress.bytes.load(Ordering::SeqCst) >= *past)
        });
        if left.is_empty() || std::time::Instant::now() >= until {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

// What a pump shows of its progress, for the drain.
#[derive(Default)]
struct Progress {
    // Counts its reads that got text, and their bytes.
    reads: AtomicU64,
    bytes: AtomicU64,
    // Set from before each read until its text is written to the real stream, where a slow reader
    // can hold it. The read at the pipe's end sets it too, and it then stays set.
    busy: AtomicBool,
    // Counts its writes to the real stream, bumped under `WRITE` before each one.
    writes: AtomicU64,
    // Set once its pipe is no longer on the stream's fd, with the bytes read by then.
    swapped: AtomicBool,
    swapped_bytes: AtomicU64,
    // Set once it found its pipe empty after that, with the reads by then.
    emptied: AtomicBool,
    emptied_reads: AtomicU64,
    // Set while it holds the start of a line whose end has not come.
    held: AtomicBool,
    // A hook's pump: all its text is the hook's, or of a process that the hook left behind.
    hook: bool,
    // Set once it wrote out all it read, to the end of its pipe.
    ended: AtomicBool,
}

// After the swap, scratchsmith's own text left in the pipe fits in the largest pipe (1 MiB by
// default), with one read in flight.
const OWN_TEXT_MAX: u64 = (1 << 20) + (64 << 10);

impl Progress {
    fn mark_swap(&self) {
        self.swapped_bytes
            .store(self.bytes.load(Ordering::SeqCst), Ordering::SeqCst);
        self.swapped.store(true, Ordering::SeqCst);
    }

    // Text read after the swap that scratchsmith cannot have written: any after the pipe was
    // found empty, or more than its own text can be. It comes from a process that still holds
    // the pipe, and a holder that keeps writing must not hold the drain for good.
    fn holder_text(&self) -> bool {
        let after_empty = self.emptied.load(Ordering::SeqCst)
            && self.reads.load(Ordering::SeqCst) > self.emptied_reads.load(Ordering::SeqCst);
        let too_much = self.swapped.load(Ordering::SeqCst)
            && self
                .bytes
                .load(Ordering::SeqCst)
                .saturating_sub(self.swapped_bytes.load(Ordering::SeqCst))
                > OWN_TEXT_MAX;
        after_empty || too_much
    }

    // Text it read and never wrote, for a pump whose wait ended: the start of a line whose end
    // never came. After holder text, that start may be the holder's, so it does not count,
    // except in a hook's output, where a process that the hook left behind counts too.
    fn unsent(&self) -> bool {
        self.held.load(Ordering::SeqCst) && (self.hook || !self.holder_text())
    }
}

// The most that a pump reads at once.
const READ_MAX: usize = 8192;

static STREAMS: Mutex<[Option<StreamRoute>; 2]> = Mutex::new([None, None]);

// A line held this long without its end is ended by the writer, so a stream with no line break
// cannot grow without limit. The filter then reads what follows as a new line.
#[doc(hidden)]
pub const LONGEST_LINE: usize = 64 * 1024;

// Writes only whole lines, under [`WRITE`], and holds a partial line until its end comes.
struct Lines<W: Write> {
    to: W,
    stream: StreamKey,
    pending: Vec<u8>,
    // The pump's progress, for a pump that an archive can watch.
    progress: Option<Arc<Progress>>,
}

impl<W: Write> Lines<W> {
    fn new(to: W, stream: StreamKey) -> Self {
        Lines {
            to,
            stream,
            pending: Vec::new(),
            progress: None,
        }
    }

    fn write(&mut self, out: &[u8], n: &mut Neutraliser) -> std::io::Result<()> {
        self.pending.extend_from_slice(out);
        if let Some(i) = self.pending.iter().rposition(|&b| b == b'\r' || b == b'\n') {
            let rest = self.pending.split_off(i + 1);
            write_counted(
                &mut self.to,
                self.stream,
                &self.pending,
                self.progress.as_deref(),
            )?;
            self.pending = rest;
        }
        if self.pending.len() > LONGEST_LINE {
            self.pending.push(b'\n');
            write_counted(
                &mut self.to,
                self.stream,
                &self.pending,
                self.progress.as_deref(),
            )?;
            self.pending.clear();
            n.break_line();
        }
        if let Some(progress) = &self.progress {
            // `n` can hold back a last `:` or `#` that is no command yet.
            progress.held.store(
                !(self.pending.is_empty() && n.held.is_empty()),
                Ordering::SeqCst,
            );
        }
        Ok(())
    }

    fn finish(&mut self) -> std::io::Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let last = std::mem::take(&mut self.pending);
        write_counted(&mut self.to, self.stream, &last, self.progress.as_deref())
    }
}

fn write_locked(to: &mut impl Write, stream: StreamKey, bytes: &[u8]) -> std::io::Result<()> {
    write_counted(to, stream, bytes, None)
}

fn write_counted(
    to: &mut impl Write,
    stream: StreamKey,
    bytes: &[u8],
    progress: Option<&Progress>,
) -> std::io::Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    let mut all = lock_write();
    if let Some(progress) = progress {
        progress.writes.fetch_add(1, Ordering::SeqCst);
    }
    let state = written(&mut all.0, stream);
    state.count += 1;
    if state.open {
        to.write_all(b"\n")?;
    }
    // Open until the bytes are out, so a write cut off part way leaves the line open.
    state.open = true;
    to.write_all(bytes)?;
    state.open = !matches!(bytes.last(), Some(b'\r' | b'\n'));
    to.flush()
}

/// Where a hook's standard output and standard error go while scratchsmith's output is routed:
/// one pipe, read by the hook filter, which writes to the real standard error.
pub struct HookOutput {
    // `None` once closed.
    writer: Option<std::io::PipeWriter>,
    pump: Pump,
}

impl HookOutput {
    /// The pipe for the hook's standard output and standard error.
    ///
    /// # Errors
    ///
    /// Fails when the pipe's file descriptor cannot be duplicated, or after [`HookOutput::close`].
    pub fn stdio(&self) -> std::io::Result<(std::process::Stdio, std::process::Stdio)> {
        let writer = self.writer.as_ref().ok_or(std::io::ErrorKind::BrokenPipe)?;
        Ok((writer.try_clone()?.into(), writer.try_clone()?.into()))
    }

    /// Close this end of the pipe, once the hook has its copies.
    pub fn close(&mut self) {
        self.writer = None;
    }

    /// Close this end of the pipe and wait for the filter to write the rest, for as long as a
    /// slow reader takes (TASK-664). A process the hook left running may still hold the pipe, so
    /// the wait for its text has a limit. The end of the run then waits for the filter again,
    /// unless it stayed silent since or text of that process already came, and warns about a last
    /// line that it could not write.
    pub fn finish(self) {
        self.finish_within(DRAIN_WAIT);
    }

    fn finish_within(self, wait: Duration) {
        let Some(pump) = self.end(wait) else {
            return;
        };
        let mut streams = STREAMS.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(stderr) = &mut streams[1] {
            // Hooks that ended since then leave nothing to look at.
            stderr.undrained.retain(|p| !p.ended());
            stderr.undrained.push(pump);
        }
    }

    // The pump back when it does not end. Its holder's text can still be the hook's last words
    // (TASK-443), so that gets the rest of `wait`, and no more, or a heartbeat has no end.
    fn end(self, wait: Duration) -> Option<Pump> {
        let HookOutput { writer, pump } = self;
        drop(writer);
        pump.progress.mark_swap();
        let start = std::time::Instant::now();
        let pump = undrained(vec![pump], wait).pop()?;
        let rest = wait.saturating_sub(start.elapsed());
        match pump.done.recv_timeout(rest) {
            Err(mpsc::RecvTimeoutError::Timeout) => Some(pump),
            _ => None,
        }
    }
}

/// The pipe for a hook's output, in GitHub Actions. `None` when scratchsmith's output is not
/// routed, and the hook then writes to scratchsmith's standard error as any child does. The hook's
/// output has its own filter, so this first waits until scratchsmith's own filter has written out
/// what came before on standard error, such as the line that names the hook (TASK-679).
///
/// # Errors
///
/// Fails when the pipe cannot be made, or a file descriptor cannot be duplicated.
pub fn hook_output() -> std::io::Result<Option<HookOutput>> {
    let Some(sink) = HOOK_SINK.get() else {
        return Ok(None);
    };
    let streams = STREAMS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(stderr) = &streams[1] {
        stderr.pump.catch_up();
    }
    drop(streams);
    let (writer, pump) = start_filter(sink, true, None)?;
    let writer = Some(writer);
    Ok(Some(HookOutput { writer, pump }))
}

/// Standard output and standard error, routed through [`Neutraliser`] until
/// [`Routed::finish`], or until this drops.
pub struct Routed {
    originals: [OwnedFd; 2],
    // The first failed write to the real standard output, set when it happens.
    stdout_failed: Arc<Mutex<Option<std::io::Error>>>,
    restored: bool,
}

/// In GitHub Actions, route standard output and standard error through [`Neutraliser`], for
/// scratchsmith and every child it starts. Elsewhere `None`, and also, with a warning, if the
/// filter cannot start.
#[must_use]
pub fn route_if_actions() -> Option<Routed> {
    if std::env::var_os("GITHUB_ACTIONS").is_none_or(|v| v != "true") {
        return None;
    }
    route()
        .map_err(|e| {
            crate::stderr::line(format_args!(
                "warning: the output filter for GitHub Actions cannot start: {e}. So the runner acts \
                 on a workflow command in this output"
            ));
        })
        .ok()
}

/// Print a finished JSON report and a line break to standard output. The filter ends a line that is
/// longer than [`LONGEST_LINE`], which would break a JSON string, so a report with such a line goes
/// to the real stream past the filter, already rewritten. A failed write there counts as the
/// filter's own.
pub(crate) fn print_json(json: &str) {
    let text = format!("{json}\n");
    let streams = STREAMS.lock().unwrap_or_else(PoisonError::into_inner);
    let routed = streams[0].as_ref();
    let rewritten = routed.map(|route| (route, neutralise(text.as_bytes())));
    match rewritten {
        Some((route, bytes)) if bytes.split(|&b| b == b'\n').any(|l| l.len() > LONGEST_LINE) => {
            print_past_the_filter(route, &bytes);
        }
        _ => {
            drop(streams);
            let _ = crate::stdout::Stdout.write_all(text.as_bytes());
        }
    }
}

fn print_past_the_filter(route: &StreamRoute, bytes: &[u8]) {
    let _ = crate::stdout::Stdout.flush();
    route.pump.catch_up();
    let failed = route.failed.as_deref();
    // No text goes on past a gap.
    if failed.is_some_and(|f| f.lock().unwrap_or_else(PoisonError::into_inner).is_some()) {
        return;
    }
    let to = route.original.try_clone().map(std::fs::File::from);
    let wrote = to.and_then(|mut to| {
        let stream = stream_key(to.as_fd());
        write_locked(&mut to, stream, bytes)
    });
    if let (Err(err), Some(failed)) = (wrote, failed) {
        record(failed, err);
    }
}

fn route() -> std::io::Result<Routed> {
    let originals = [
        std::io::stdout().as_fd().try_clone_to_owned()?,
        std::io::stderr().as_fd().try_clone_to_owned()?,
    ];
    // Only a failed write to standard output fails the run.
    let stdout_failed: Arc<Mutex<Option<std::io::Error>>> = Arc::default();
    let hook_sink = originals[1].try_clone()?;
    let stderr = std::fs::File::from(originals[1].try_clone()?);
    // Everything that can fail comes before the first dup2, except the second dup2, which undoes
    // the first. A failure then leaves both streams as they were.
    let mut routes = Vec::with_capacity(2);
    for (i, original) in originals.iter().enumerate() {
        let failed = (i == 0).then(|| Arc::clone(&stdout_failed));
        let (writer, pump) = start_pump(original, failed.clone())?;
        let route = StreamRoute {
            original: original.try_clone()?,
            failed,
            pump,
            undrained: Vec::new(),
        };
        routes.push((writer, route));
    }
    rustix::stdio::dup2_stdout(&routes[0].0)?;
    if let Err(err) = rustix::stdio::dup2_stderr(&routes[1].0) {
        let _ = rustix::stdio::dup2_stdout(&originals[0]);
        return Err(err.into());
    }
    let mut streams = STREAMS.lock().unwrap_or_else(PoisonError::into_inner);
    for (i, (_, route)) in routes.into_iter().enumerate() {
        streams[i] = Some(route);
    }
    drop(streams);
    // The build aborts on a panic, which would lose a message still in the pipe, so the
    // message goes straight to the real standard error, rewritten the same way.
    // It says what the default hook says: the thread, the message and, as RUST_BACKTRACE
    // asks, a backtrace.
    let _ = HOOK_SINK.set(hook_sink);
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
        let text = neutralise(text.as_bytes());
        // A thread that holds `WRITE`, as it does while an archive goes to another path of a
        // stream, would wait for itself, so its message goes out without the lock, on a new line.
        // Any other thread waits: a message inside a filter's write would split a line, and the
        // rest of that line could then start with a command.
        let _ = if HOLDS_WRITE.get() {
            (&stderr).write_all(&[b"\n", &text[..]].concat())
        } else {
            write_locked(&mut &stderr, stream_key(stderr.as_fd()), &text)
        };
    }));
    Ok(Routed {
        originals,
        stdout_failed,
        restored: false,
    })
}

// A new pipe, with a pump that filters it to `original`. The caller puts the write end on its
// fd, which closes the last write end of the pipe before it, if any.
fn start_pump(
    original: &OwnedFd,
    failed: Option<Arc<Mutex<Option<std::io::Error>>>>,
) -> std::io::Result<(std::io::PipeWriter, Pump)> {
    start_filter(original, false, failed)
}

fn start_filter(
    original: &OwnedFd,
    hook: bool,
    failed: Option<Arc<Mutex<Option<std::io::Error>>>>,
) -> std::io::Result<(std::io::PipeWriter, Pump)> {
    let n = if hook {
        Neutraliser::for_hooks()
    } else {
        Neutraliser::default()
    };
    let (reader, writer) = std::io::pipe()?;
    let pipe = Arc::new(reader.try_clone()?);
    let to = std::fs::File::from(original.try_clone()?);
    let (tx, done) = mpsc::channel();
    let progress = Arc::new(Progress {
        hook,
        ..Progress::default()
    });
    let shown = Arc::clone(&progress);
    // Locked until it is in the list, so a pump that ends at once finds itself there.
    let mut running = pumps();
    std::thread::Builder::new().spawn(move || {
        pump(reader, to, n, failed.as_deref(), &shown);
        shown.ended.store(true, Ordering::SeqCst);
        pumps().retain(|(_, progress)| !Arc::ptr_eq(progress, &shown));
        let _ = tx.send(());
    })?;
    running.push((Arc::clone(&pipe), Arc::clone(&progress)));
    drop(running);
    let pump = Pump {
        done,
        progress,
        pipe,
        waited: None,
    };
    Ok((writer, pump))
}

fn dup2_stream(i: usize, writer: &std::io::PipeWriter) -> std::io::Result<()> {
    match i {
        0 => rustix::stdio::dup2_stdout(writer)?,
        _ => rustix::stdio::dup2_stderr(writer)?,
    }
    Ok(())
}

/// Where to write exact bytes, such as an archive, that go to a path the user named. Made by
/// [`raw_output`]; call [`RawOutput::finish`] after the last write.
pub struct RawOutput(Raw);

enum Raw {
    Exact(Exact),
    // Another path to a real stream that a runner may read: no check until v3.0 (TASK-662).
    Unchecked(Exact),
    // Another path to the regular file of a real stream (TASK-662).
    Apart(Exact, Behind),
    Checked(Checked<std::fs::File>),
}

struct Exact<W: Write = std::fs::File> {
    file: W,
    late: Late,
    // A write failed, so nothing more goes out, as for `Check`.
    failed: bool,
}

impl<W: Write> Exact<W> {
    fn new(file: W, late: Late) -> Self {
        Exact {
            file,
            late,
            failed: false,
        }
    }

    fn send(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let _all = self.late.watched().then(lock_write);
        self.late.check()?;
        self.file.write(buf)
    }

    fn finish(&mut self) -> std::io::Result<()> {
        if self.failed {
            return Err(stopped());
        }
        // Late text from here on comes after the last byte, so it breaks nothing (decision-128).
        self.file.flush()
    }
}

impl<W: Write> Write for Exact<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.failed {
            return Err(stopped());
        }
        let sent = self.send(buf);
        // `write_all` tries again after an interrupted write.
        self.failed = sent
            .as_ref()
            .is_err_and(|e| e.kind() != std::io::ErrorKind::Interrupted);
        sent
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

// The real streams that go to the file which gets the bytes. The bytes have an offset of their own
// and start the file, so text at a stream's offset would overwrite them. Holds [`WRITE`] from
// before the first byte, so a filter's text waits until the streams are past the last one.
struct Behind {
    streams: Vec<OwnedFd>,
    _all: WriteGuard,
}

impl Behind {
    // An offset past `end` stays, as going back could overwrite text.
    fn move_to(&self, end: u64) -> std::io::Result<()> {
        use rustix::fs::{seek, tell, SeekFrom};
        for stream in &self.streams {
            if tell(stream)? < end {
                seek(stream, SeekFrom::Start(end))?;
            }
        }
        Ok(())
    }
}

fn stopped() -> std::io::Error {
    std::io::Error::other(
        "an earlier write of these bytes failed, so nothing more goes to this stream",
    )
}

// How long [`raw_output`] and the end of the run wait for a filter that gets no text and writes
// none.
const DRAIN_WAIT: Duration = Duration::from_secs(5);

const UNDRAINED: &[u8] = b"warning: before the archive, the output filter got text from a process \
    that scratchsmith started, or it got no text and wrote none for 5 seconds. So that process \
    still holds the stream open. The archive goes out now. If that process writes to the stream \
    before the archive ends, the pack fails. Name a file path for --oci-archive to avoid this\n";

const LATE_TEXT: &str = "a process that scratchsmith started wrote to the stream while \
     scratchsmith wrote the archive there, so the archive is broken. Name a file path for \
     --oci-archive";

// The pumps that did not drain, and their count of writes to the real stream at the first
// byte. A write of theirs between it and the last byte lands inside the bytes, so each send of
// bytes checks for one first. Checked under `WRITE`, which their writes take too.
#[derive(Default)]
struct Late {
    pumps: Vec<Arc<Progress>>,
    start: Option<u64>,
    broken: bool,
}

impl Late {
    fn watch(&mut self, pumps: &[Pump]) {
        self.pumps
            .extend(pumps.iter().map(|p| Arc::clone(&p.progress)));
    }

    fn watched(&self) -> bool {
        !self.pumps.is_empty()
    }

    // Call with `WRITE` held.
    fn check(&mut self) -> std::io::Result<()> {
        if !self.watched() {
            return Ok(());
        }
        let now: u64 = self
            .pumps
            .iter()
            .map(|p| p.writes.load(Ordering::SeqCst))
            .sum();
        if self.broken || *self.start.get_or_insert(now) != now {
            self.broken = true;
            return Err(std::io::Error::other(LATE_TEXT));
        }
        Ok(())
    }
}

/// The writer for exact bytes at a path the user named, opened as `file`. While scratchsmith's
/// output is routed, a path to standard output or standard error (`/dev/stdout`) opens the
/// filter's pipe, and the filter would rewrite the bytes (TASK-654). That pipe is found by its
/// device and inode. For it, this waits for the filter to write out all that came before, then
/// writes to the real stream past the filter. With `2>&1`, both filters write to that stream, so
/// it waits for both. For the null device it does not wait, as no text there can break the bytes.
/// A real stream that is a regular file or the null device gets the bytes as they are. Any other
/// stream, such as the runner's log, gets them through [`Checked`] (decision-126). A filter that
/// does not drain gets a warning, and the write fails only if it writes to the stream while the
/// bytes go out. Any other file is written as it is, with no wait. That includes another path to
/// the real stream (TASK-662). When that stream is a regular file, [`RawOutput::finish`] moves its
/// offset past the bytes, so the text after them does not overwrite them. When a runner may read
/// it, [`RawOutput::unchecked`] tells.
///
/// # Errors
///
/// Fails when a stream cannot be looked at or duplicated, or the filter cannot get a new pipe. A
/// filter that does not drain is no error here.
pub fn raw_output(file: std::fs::File) -> std::io::Result<RawOutput> {
    raw_output_within(file, DRAIN_WAIT)
}

// A regular file, open for writing and not for append, which writes at the file's end anyway.
fn plain_file(fd: std::os::fd::BorrowedFd) -> bool {
    use rustix::fs::{fcntl_getfl, fstat, FileType, OFlags};
    fstat(fd).is_ok_and(|st| FileType::from_raw_mode(st.st_mode) == FileType::RegularFile)
        && fcntl_getfl(fd).is_ok_and(|flags| !flags.contains(OFlags::APPEND))
        && crate::stdout::writable(fd)
}

fn raw_output_within(file: std::fs::File, wait: Duration) -> std::io::Result<RawOutput> {
    let mut streams = STREAMS.lock().unwrap_or_else(PoisonError::into_inner);
    let (stdout, stderr) = (std::io::stdout(), std::io::stderr());
    let fds = [stdout.as_fd(), stderr.as_fd()];
    let mut found = None;
    let mut unchecked = false;
    let mut apart = Vec::new();
    for (i, (slot, fd)) in streams.iter().zip(fds).enumerate() {
        let Some(route) = slot else { continue };
        let real = route.original.as_fd();
        if same_file(file.as_fd(), fd)? {
            found = Some(i);
        }
        if same_file(file.as_fd(), real)? {
            unchecked |= !exact_stream(&real)?;
            if plain_file(real) {
                apart.push(route.original.try_clone()?);
            }
        }
    }
    let Some((i, route)) = found.and_then(|i| Some((i, streams.get(i)?.as_ref()?))) else {
        let exact = Exact::new(file, Late::default());
        return Ok(RawOutput(if unchecked {
            Raw::Unchecked(exact)
        } else if apart.is_empty() {
            Raw::Exact(exact)
        } else {
            let behind = Behind {
                streams: apart,
                _all: lock_write(),
            };
            Raw::Apart(exact, behind)
        }));
    };
    let to = std::fs::File::from(route.original.try_clone()?);
    if null_device(&rustix::fs::fstat(&to)?) {
        return Ok(RawOutput(Raw::Exact(Exact::new(to, Late::default()))));
    }
    // The file holds the pipe open too, and the pump ends only once every write end closes.
    drop(file);
    let mut stdout = stdout.lock();
    let _ = stdout.flush();
    let mut late = Late::default();
    for (j, slot) in streams.iter_mut().enumerate() {
        let Some(route) = slot else { continue };
        if j != i && !same_file(route.original.as_fd(), to.as_fd())? {
            continue;
        }
        let (writer, pump) = start_pump(&route.original, route.failed.clone())?;
        dup2_stream(j, &writer)?;
        let old = std::mem::replace(&mut route.pump, pump);
        old.progress.mark_swap();
        let mut waiting = std::mem::take(&mut route.undrained);
        waiting.push(old);
        route.undrained = undrained(waiting, wait);
        late.watch(&route.undrained);
    }
    if late.watched() {
        // The warning is no reason to fail the pack.
        let real_stderr = streams.get(1).and_then(Option::as_ref).map(|r| &r.original);
        if let Some(Ok(stderr)) = real_stderr.map(OwnedFd::try_clone) {
            let _ = warn_undrained(&mut std::fs::File::from(stderr));
        }
    }
    Ok(RawOutput(if exact_stream(&to)? {
        Raw::Exact(Exact::new(to, late))
    } else {
        let stream = stream_key(to.as_fd());
        let mut checked = Checked::for_stream(to, stream);
        checked.check.late = late;
        Raw::Checked(checked)
    }))
}

fn warn_undrained(to: &mut std::fs::File) -> std::io::Result<()> {
    let stream = stream_key(to.as_fd());
    write_locked(to, stream, UNDRAINED)
}

// Wait for the pumps of `waiting` to end, and return those that do not. While one gets its text,
// or writes to the real stream where a slow reader holds it, the wait goes on as any write
// would. A process still holds the pipe of a pump that gets no text and writes none for `wait`,
// one limit for all, or that reads text that process wrote, so the wait for it ends there. A
// pump that already had that wait, and is still silent, gets no second one.
fn undrained(waiting: Vec<Pump>, wait: Duration) -> Vec<Pump> {
    let step = wait.min(Duration::from_millis(100));
    let mut waiting: Vec<(Pump, u64)> = waiting
        .into_iter()
        .map(|p| {
            let reads = p.progress.reads.load(Ordering::SeqCst);
            (p, reads)
        })
        .collect();
    let mut left = Vec::new();
    let mut since = std::time::Instant::now();
    loop {
        let mut moved = false;
        let mut still = Vec::new();
        for (pump, reads) in waiting {
            if pump.ended() {
                continue;
            }
            if pump.progress.holder_text() || pump.still_silent() {
                left.push(pump);
                continue;
            }
            let now = pump.progress.reads.load(Ordering::SeqCst);
            moved |= now != reads || pump.progress.busy.load(Ordering::SeqCst);
            still.push((pump, now));
        }
        waiting = still;
        let Some((first, _)) = waiting.first() else {
            return left;
        };
        if moved {
            since = std::time::Instant::now();
        } else if since.elapsed() >= wait {
            left.extend(waiting.into_iter().map(|(mut pump, reads)| {
                pump.waited = Some(reads);
                pump
            }));
            return left;
        }
        // Wakes at once when the first one ends. This takes its one message, and its thread can
        // still hold the channel open, so the next look would miss the end.
        let ended = first.done.recv_timeout(step);
        if !matches!(ended, Err(mpsc::RecvTimeoutError::Timeout)) {
            waiting.remove(0);
        }
    }
}

// A regular file or the null device, which no runner reads as a log.
fn exact_stream(file: &impl AsFd) -> std::io::Result<bool> {
    use rustix::fs::FileType;
    let stat = rustix::fs::fstat(file)?;
    Ok(match FileType::from_raw_mode(stat.st_mode) {
        FileType::RegularFile => true,
        _ => null_device(&stat),
    })
}

// By its number, as `/dev/null` can be another file on a broken host.
fn null_device(stat: &rustix::fs::Stat) -> bool {
    rustix::fs::FileType::from_raw_mode(stat.st_mode) == rustix::fs::FileType::CharacterDevice
        && stat.st_rdev == rustix::fs::makedev(1, 3)
}

fn same_file(a: std::os::fd::BorrowedFd, b: std::os::fd::BorrowedFd) -> std::io::Result<bool> {
    let (a, b) = (rustix::fs::fstat(a)?, rustix::fs::fstat(b)?);
    Ok((a.st_dev, a.st_ino) == (b.st_dev, b.st_ino))
}

impl Write for RawOutput {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match &mut self.0 {
            Raw::Exact(exact) | Raw::Unchecked(exact) | Raw::Apart(exact, _) => exact.write(buf),
            Raw::Checked(checked) => checked.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match &mut self.0 {
            Raw::Exact(exact) | Raw::Unchecked(exact) | Raw::Apart(exact, _) => exact.flush(),
            Raw::Checked(checked) => checked.flush(),
        }
    }
}

impl RawOutput {
    /// Whether the bytes go to the real standard output or standard error by a path that skips the
    /// check, where a runner may read them.
    #[must_use]
    pub fn unchecked(&self) -> bool {
        matches!(self.0, Raw::Unchecked(_))
    }

    /// Write the bytes still held for the check, and move a stream whose file they went to past
    /// them.
    ///
    /// # Errors
    ///
    /// Fails when the last bytes cannot be written or are refused, as in [`Checked::finish`], and
    /// when an earlier write failed.
    pub fn finish(mut self) -> std::io::Result<()> {
        match &mut self.0 {
            Raw::Exact(exact) | Raw::Unchecked(exact) => exact.finish(),
            Raw::Apart(exact, behind) => {
                exact.finish()?;
                behind.move_to(exact.file.stream_position()?)
            }
            Raw::Checked(checked) => checked.finish(),
        }
    }
}

/// Sends bytes on to `to` as they are, but only while the output filter would leave them
/// unchanged. At the first byte it would rewrite, the write fails, so no workflow command
/// reaches a stream that the runner may read. What the filter has not settled yet waits for the
/// next write, so no part of a command that spans two writes goes out. Public for the fuzz
/// target; scratchsmith makes one through [`raw_output`].
#[doc(hidden)]
pub struct Checked<W: Write> {
    to: W,
    check: Check,
}

impl<W: Write> Checked<W> {
    /// A check for a sink that no other output reaches, so no other writer's text counts.
    pub fn new(to: W) -> Self {
        Checked {
            to,
            check: Check::default(),
        }
    }

    fn for_stream(to: W, stream: StreamKey) -> Self {
        let mut all = lock_write();
        let seen = written(&mut all.0, stream).count;
        Checked {
            to,
            check: Check {
                stream: Some(stream),
                seen,
                ..Check::default()
            },
        }
    }

    /// Check and send the bytes still held. A cut-off command at the end is no command.
    ///
    /// # Errors
    ///
    /// Fails when the bytes still held cannot be written, when a filter that did not drain wrote
    /// to the stream between the first byte and them, and when an earlier write failed or was
    /// refused.
    pub fn finish(&mut self) -> std::io::Result<()> {
        let Checked { to, check } = self;
        check.take(None, to)?;
        to.flush()
    }

    /// What the bytes went to.
    pub fn sink(&self) -> &W {
        &self.to
    }
}

impl<W: Write> Write for Checked<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let Checked { to, check } = self;
        check.take(Some(buf), to)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.to.flush()
    }
}

// The filter's own rewrite, run only to see whether it changes anything.
#[derive(Default)]
struct Check {
    n: Neutraliser,
    // Bytes taken but not yet sent.
    unsent: Vec<u8>,
    // What the filter settled from them.
    out: Vec<u8>,
    // The length of the line open at the end of what was sent.
    line: usize,
    // The real stream the bytes go to (none for a sink that no other output reaches), and its
    // count of writes after this check's last send.
    stream: Option<StreamKey>,
    seen: u64,
    // A send was made.
    started: bool,
    // The filters that did not drain, which must not write while these bytes go out.
    late: Late,
    // A send was refused or failed, so nothing more goes out: tar writes its end after a failed
    // write, and a cut-off write must not start again from its beginning.
    failed: bool,
}

impl Check {
    // Take `buf`, or the end of the bytes for `None`, and send what is settled unchanged.
    fn take(&mut self, buf: Option<&[u8]>, to: &mut dyn Write) -> std::io::Result<()> {
        if self.failed {
            return Err(stopped());
        }
        let sent = self.send(buf, to);
        self.failed = sent.is_err();
        sent
    }

    // Each send holds `WRITE`, as the filters' writes do, so no line of theirs lands inside a
    // send. Nothing that runs under it takes `WRITE` again, or waits on a pump.
    fn send(&mut self, buf: Option<&[u8]>, to: &mut dyn Write) -> std::io::Result<()> {
        if buf.is_none() && self.unsent.is_empty() {
            // The last byte is out, so late text breaks nothing (decision-128).
            return Ok(());
        }
        let mut all = lock_write();
        self.late.check()?;
        let mut state = self.stream.map(|stream| written(&mut all.0, stream));
        // Only a write to this same real stream matters here: a filter's text since the last
        // send, or any text before the first. If that left the stream's line open, a line break
        // first keeps these bytes off it, as `write_locked` does: its `#` and these `#[` would
        // read as `##[`. The stream already holds other text there, so the break costs no
        // exactness. After such text, the runner reads what follows as a new line.
        let first = !std::mem::replace(&mut self.started, true);
        if first || state.as_ref().is_some_and(|w| w.count != self.seen) {
            if let Some(w) = state.as_deref_mut().filter(|w| w.open) {
                to.write_all(b"\n")?;
                w.open = false;
            }
            self.n.break_line();
            self.line = 0;
        }
        match buf {
            Some(buf) => {
                self.n.feed(buf, &mut self.out);
                self.unsent.extend_from_slice(buf);
            }
            None => self.n.finish(&mut self.out),
        }
        // A rewrite always changes the second byte of what it replaces, so a rewritten
        // command never reads as the bytes it came from.
        if !self.unsent.starts_with(&self.out) {
            return Err(std::io::Error::other(
                "in GitHub Actions, the bytes hold text that the runner would read as a \
                 workflow command, so scratchsmith stopped writing them to this stream. Name a \
                 file path for --oci-archive",
            ));
        }
        if !self.out.is_empty() {
            // Set before the write, so a write cut off part way still counts and leaves the
            // line open. The next filtered text starts on a new line, so it never joins these
            // bytes, a cut-off `:` or `#` included, into a command.
            if let Some(w) = state.as_deref_mut() {
                w.open = true;
                w.count += 1;
                self.seen = w.count;
            }
            to.write_all(&self.out)?;
            if let Some(w) = state {
                w.open = !matches!(self.out.last(), Some(b'\r' | b'\n'));
            }
        }
        self.unsent.drain(..self.out.len());
        // The filter ends a line held this long, so this checks what follows as a line start,
        // as the filter would rewrite it. That is for the same verdict as the filter (2.6.0 to
        // 2.6.4 broke such an archive too), not for the runner, which sees no line end there.
        self.line = match self.out.iter().rposition(|&b| b == b'\r' || b == b'\n') {
            Some(i) => self.out.len() - i - 1,
            None => self.line + self.out.len(),
        };
        if self.line > LONGEST_LINE {
            self.line = 0;
            self.n.break_line();
        }
        self.out.clear();
        Ok(())
    }
}

// After a write error, the pump reads on to the end and drops what it reads, so a writer to the
// pipe never meets a closed pipe, and a child gets no SIGPIPE. It puts the first error in
// `failed` when it happens. Only standard output's pump has one: a failed write to standard
// error does not fail the run (decision-128).
fn pump(
    mut from: std::io::PipeReader,
    to: std::fs::File,
    mut n: Neutraliser,
    failed: Option<&Mutex<Option<std::io::Error>>>,
    progress: &Arc<Progress>,
) {
    use rustix::event::{poll, PollFd, PollFlags};
    let stream = stream_key(to.as_fd());
    let mut to = Lines::new(to, stream);
    to.progress = Some(Arc::clone(progress));
    let mut buf = [0u8; READ_MAX];
    let mut out = Vec::new();
    let mut ok = true;
    loop {
        if progress.swapped.load(Ordering::SeqCst)
            && !progress.emptied.load(Ordering::SeqCst)
            && rustix::io::ioctl_fionread(&from).is_ok_and(|n| n == 0)
        {
            progress
                .emptied_reads
                .store(progress.reads.load(Ordering::SeqCst), Ordering::SeqCst);
            progress.emptied.store(true, Ordering::SeqCst);
        }
        // Wait here and not in the read, so `busy` is set before the text leaves the pipe.
        let mut ready = [PollFd::new(&from, PollFlags::IN)];
        let is_ready = rustix::io::retry_on_intr(|| poll(&mut ready, None)).is_ok();
        progress.busy.store(is_ready, Ordering::SeqCst);
        let len = match from.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(len) => len,
        };
        progress.reads.fetch_add(1, Ordering::SeqCst);
        progress.bytes.fetch_add(len as u64, Ordering::SeqCst);
        if !ok {
            progress.busy.store(false, Ordering::SeqCst);
            continue;
        }
        n.feed(&buf[..len], &mut out);
        let wrote = to.write(&out, &mut n);
        progress.busy.store(false, Ordering::SeqCst);
        if let Err(err) = wrote {
            if let Some(failed) = failed {
                record(failed, err);
            }
            // What it held is dropped with the rest, and is no last line that a holder keeps.
            progress.held.store(false, Ordering::SeqCst);
            ok = false;
        }
        out.clear();
    }
    if ok {
        n.finish(&mut out);
        if let Some(failed) = failed {
            if let Err(err) = to.write(&out, &mut n).and_then(|()| to.finish()) {
                record(failed, err);
            }
        } else {
            let _ = to.write(&out, &mut n);
            let _ = to.finish();
        }
    }
}

fn record(failed: &Mutex<Option<std::io::Error>>, err: std::io::Error) {
    failed
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get_or_insert(err);
}

impl Routed {
    /// Put the real streams back and wait for the filters to write the rest. After a failed
    /// write to the real standard output, or when its filter could not write the end of it,
    /// say so on standard error and return the exit code for a failure: 1, unless `code` is
    /// already 2. A lost end of standard error only gets a warning and keeps `code`.
    #[must_use]
    pub fn finish(mut self, code: u8) -> u8 {
        // scratchsmith's own failed write to the pipe, kept by crate::stdout. Taken first, as its
        // flush must reach the pipe before the swap. One line reports either failure.
        let own = crate::stdout::take_failed();
        let lost = self.restore();
        // A filter that ended has also ended a signal handler that ran on it. One whose pipe a
        // leftover process holds can still run.
        crate::proc::leave_exit_to_signal();
        // Read after the wait, which a child that outlived the pack can cut short.
        let failed = self
            .stdout_failed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .or(own);
        let Some((line, code)) = verdict(failed, lost, code) else {
            return code;
        };
        // The real standard error can fail too, and the exit code still tells.
        let stream = stream_key(std::io::stderr().as_fd());
        let _ = write_locked(&mut std::io::stderr(), stream, &neutralise(line.as_bytes()));
        code
    }

    // Whether each stream's filter was left holding text it never wrote.
    fn restore(&mut self) -> [bool; 2] {
        if std::mem::replace(&mut self.restored, true) {
            return [false; 2];
        }
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
        // Putting the real streams back closes the pipes' last write ends, unless a child
        // that outlived the pack still holds one.
        let _ = rustix::stdio::dup2_stdout(&self.originals[0]);
        let _ = rustix::stdio::dup2_stderr(&self.originals[1]);
        let streams = std::mem::take(&mut *STREAMS.lock().unwrap_or_else(PoisonError::into_inner));
        let mut pumps = Vec::new();
        for (i, route) in streams.into_iter().enumerate() {
            let Some(route) = route else { continue };
            route.pump.progress.mark_swap();
            pumps.extend(route.undrained.into_iter().map(|p| (i, p)));
            pumps.push((i, route.pump));
        }
        end_pumps(pumps, DRAIN_WAIT)
    }
}

// The line to print at the end, if any, and the exit code. Only standard output's loss fails
// the run, as only its failed write does.
fn verdict(failed: Option<std::io::Error>, lost: [bool; 2], code: u8) -> Option<(String, u8)> {
    Some(match failed {
        Some(err) => (
            crate::stdout::failed_line(&err),
            crate::stdout::failed_code(code),
        ),
        None if lost[0] => (
            format!("error: {}\n", lost_end("stdout")),
            crate::stdout::failed_code(code),
        ),
        None if lost[1] => (format!("warning: {}\n", lost_end("stderr")), code),
        None => return None,
    })
}

fn lost_end(stream: &str) -> String {
    format!(
        "the output filter could not write the end of {stream}: a process that scratchsmith \
         started still holds the stream open, and the last line has no line break"
    )
}

// Wait for the filters to write the rest, by the drain's rule (TASK-655): as long as one writes
// to a slow reader, and up to `wait` with no progress for a process that holds a pipe. Each
// stream's flag says whether a filter it was left with holds text it never wrote.
fn end_pumps(pumps: Vec<(usize, Pump)>, wait: Duration) -> [bool; 2] {
    let shown: Vec<(usize, Arc<Progress>)> = pumps
        .iter()
        .map(|(i, p)| (*i, Arc::clone(&p.progress)))
        .collect();
    let left = undrained(pumps.into_iter().map(|(_, p)| p).collect(), wait);
    let mut lost = [false; 2];
    for (i, progress) in shown {
        if left.iter().any(|p| Arc::ptr_eq(&p.progress, &progress)) && progress.unsent() {
            lost[i] = true;
        }
    }
    lost
}

impl Drop for Routed {
    fn drop(&mut self) {
        self.restore();
    }
}

#[cfg(test)]
mod tests {
    use super::{
        neutralise, neutralise_hook, pump, start_pump, write_locked, written, Checked, Exact, Late,
        Lines, Neutraliser, Raw, RawOutput, StreamKey, LONGEST_LINE, NO_STREAM, WRITE,
    };
    use crate::stdout::failed_code;
    use crate::test_support::one_page_pipe;
    use std::io::{Read, Seek, Write};
    use std::os::fd::{AsFd, OwnedFd};
    use std::sync::atomic::Ordering;
    use std::sync::{Mutex, PoisonError};
    use std::time::Duration;

    // Another real stream than the checked one.
    const OTHER: StreamKey = (1, 1);

    // The tests that write through the shared `WRITE` lock, or read its state, run one at a
    // time, each from no state, so another test's write does not change what they see.
    static SERIAL: Mutex<()> = Mutex::new(());

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        let guard = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        WRITE.lock().unwrap_or_else(PoisonError::into_inner).clear();
        guard
    }

    fn open(stream: StreamKey) -> bool {
        written(&mut WRITE.lock().unwrap(), stream).open
    }

    // A sink that two writers share, as two filters share one real stream.
    #[derive(Clone, Default)]
    struct Shared(std::sync::Arc<Mutex<Vec<u8>>>);

    impl Write for Shared {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Shared {
        fn bytes(&self) -> Vec<u8> {
            self.0.lock().unwrap().clone()
        }
    }

    // Write `chunks` through the check, and return each write's outcome and what reached the
    // stream.
    fn checked(chunks: &[&[u8]]) -> (Vec<bool>, Vec<u8>) {
        let _serial = serial();
        let mut out = Checked::new(Vec::new());
        let mut wrote: Vec<bool> = chunks.iter().map(|c| out.write_all(c).is_ok()).collect();
        wrote.push(out.finish().is_ok());
        (wrote, out.sink().clone())
    }

    #[test]
    fn a_line_from_another_writer_makes_the_next_checked_bytes_a_line_start() {
        // `2>&1`: the other stream's filter puts a whole line between two sends, so the runner
        // reads the next send as a line start.
        let _serial = serial();
        let mut out = Checked::for_stream(Vec::new(), NO_STREAM);
        out.write_all(b"ab").unwrap();
        // The send leaves the line open, so the other writer's line starts on a new line.
        assert!(open(NO_STREAM));
        write_locked(&mut Vec::new(), NO_STREAM, b"text\n").unwrap();
        assert!(out.write_all(b"::x").is_err());
        assert_eq!(out.sink(), b"ab");
        // With no other write between them, `::` there is mid-line.
        let mut out = Checked::for_stream(Vec::new(), NO_STREAM);
        out.write_all(b"ab").unwrap();
        out.write_all(b"::x").unwrap();
        out.finish().unwrap();
        assert_eq!(out.sink(), b"ab::x");
        // A cut-off `:` at the end leaves the line open for the next filtered text.
        let mut out = Checked::for_stream(Vec::new(), NO_STREAM);
        out.write_all(b"ok\n:").unwrap();
        out.finish().unwrap();
        assert!(open(NO_STREAM));
    }

    #[test]
    fn a_check_for_no_stream_ignores_every_other_writer() {
        // The fuzz target found this: a line left open by an earlier check made the next one
        // start with a line break, which is not its input.
        let _serial = serial();
        write_locked(&mut Vec::new(), NO_STREAM, b"lib #").unwrap();
        let mut out = Checked::new(Vec::new());
        out.write_all(b"#[x").unwrap();
        out.finish().unwrap();
        assert_eq!(out.sink(), b"#[x");
        assert!(open(NO_STREAM));
    }

    #[test]
    fn a_write_to_another_stream_leaves_the_checked_bytes_alone() {
        // Standard error's text, even a line left open, says nothing about standard output.
        let _serial = serial();
        let mut out = Checked::for_stream(Vec::new(), NO_STREAM);
        out.write_all(b"ab").unwrap();
        write_locked(&mut Vec::new(), OTHER, b"text\nopen #").unwrap();
        assert!(open(OTHER));
        out.write_all(b"::x").unwrap();
        out.finish().unwrap();
        assert_eq!(out.sink(), b"ab::x");
    }

    #[test]
    fn an_open_line_from_another_writer_does_not_join_the_checked_bytes() {
        // The other writer's line ends in `#` and stays open, and the archive goes on with `#[`.
        // Joined, the runner would read `##[`. The same holds before the first send.
        let _serial = serial();
        for before in [false, true] {
            let sink = Shared::default();
            if before {
                write_locked(&mut sink.clone(), NO_STREAM, b"lib #").unwrap();
            }
            let mut out = Checked::for_stream(sink.clone(), NO_STREAM);
            if !before {
                out.write_all(b"ab\n").unwrap();
                write_locked(&mut sink.clone(), NO_STREAM, b"lib #").unwrap();
            }
            let _ = out.write_all(b"#[x");
            let _ = out.finish();
            let sent = sink.bytes();
            assert!(
                !sent.windows(3).any(|w| w == b"##["),
                "{:?}",
                String::from_utf8_lossy(&sent)
            );
        }
    }

    #[test]
    fn after_a_failed_write_the_check_sends_nothing() {
        // The sink takes part of a write and then fails, as a closed pipe does.
        struct FailOnce(Vec<u8>, bool);
        impl Write for FailOnce {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if self.1 && buf.len() > 1 {
                    self.1 = false;
                    self.0.extend_from_slice(&buf[..1]);
                    return Ok(1);
                }
                if !self.1 && self.0.len() == 1 {
                    self.0.push(b'!');
                    return Err(std::io::Error::other("closed"));
                }
                self.0.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let _serial = serial();
        let mut out = Checked::new(FailOnce(Vec::new(), true));
        assert!(out.write_all(b"abc").is_err());
        let after = out.sink().0.clone();
        assert!(out.write_all(b"def").is_err());
        assert!(out.finish().is_err());
        assert_eq!(out.sink().0, after, "a write after the failure sent bytes");
        // A refusal is as final.
        let mut out = Checked::new(Vec::new());
        assert!(out.write_all(b"::x\n").is_err());
        assert!(out.write_all(b"clean").is_err());
        assert!(out.finish().is_err());
        assert_eq!(out.sink(), b"");
        // The cut-off write left the stream's line open, so the next filtered text starts on
        // a new line.
        let mut out = Checked::for_stream(FailOnce(Vec::new(), true), NO_STREAM);
        assert!(out.write_all(b"ab#").is_err());
        assert!(open(NO_STREAM));
    }

    // A pump with no thread, and an empty pipe that no process holds.
    fn hand_made(done: std::sync::mpsc::Receiver<()>) -> super::Pump {
        super::Pump {
            done,
            progress: std::sync::Arc::default(),
            pipe: std::io::pipe().unwrap().0.into(),
            waited: None,
        }
    }

    fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !done() {
            assert!(std::time::Instant::now() < deadline, "never: {what}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    // Ok when `pump` drains, or the pump back when it does not.
    fn drain(pump: super::Pump, wait: Duration) -> Result<(), super::Pump> {
        match super::undrained(vec![pump], wait).pop() {
            None => Ok(()),
            Some(pump) => Err(pump),
        }
    }

    #[test]
    fn a_drain_that_does_not_end_says_so() {
        let _serial = serial();
        // A process still holds the old pipe's write end, so the pump never reaches its end.
        let sink = tempfile::tempfile().unwrap();
        let (writer, pump) = start_pump(&std::os::fd::OwnedFd::from(sink), None).unwrap();
        let held = writer.try_clone().unwrap();
        drop(writer);
        let pump = drain(pump, Duration::from_millis(50)).unwrap_err();
        // Once the last write end closes, the pump ends and the drain succeeds.
        drop(held);
        assert!(drain(pump, Duration::from_secs(5)).is_ok());
    }

    #[test]
    fn a_silent_holder_gets_no_second_wait() {
        let _serial = serial();
        let (writer, left) = held_pump(b"no end");
        let progress = std::sync::Arc::clone(&left[0].progress);
        let start = std::time::Instant::now();
        let pumps = left.into_iter().map(|p| (1, p)).collect();
        let lost = super::end_pumps(pumps, Duration::from_secs(60));
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(lost, [false, true]);
        assert!(!progress.holder_text());
        drop(writer);
    }

    #[test]
    fn a_pump_whose_holder_moved_since_its_wait_gets_a_new_one() {
        // Each of these pumps ends a moment later, so a skipped wait loses its last text.
        let _serial = serial();
        for case in ["closed", "unread", "read", "busy"] {
            let (tx, done) = std::sync::mpsc::channel();
            let mut pump = hand_made(done);
            let (reader, writer) = std::io::pipe().unwrap();
            pump.pipe = reader.into();
            pump.waited = Some(0);
            let mut held = Some(writer);
            match case {
                "closed" => drop(held.take()),
                "unread" => held.as_mut().unwrap().write_all(b"x").unwrap(),
                "read" => pump.progress.reads.store(1, Ordering::SeqCst),
                _ => pump.progress.busy.store(true, Ordering::SeqCst),
            }
            let thread = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(200));
                let _ = tx.send(());
            });
            assert!(drain(pump, Duration::from_secs(30)).is_ok(), "{case}");
            thread.join().unwrap();
        }
    }

    #[test]
    fn a_process_that_a_hook_left_writing_does_not_hold_the_hooks_end() {
        // TASK-664: its text can be the hook's last words, so it gets the wait's limit, and no
        // more. The filter then holds text that it never wrote, whose loss gets a warning.
        let _serial = serial();
        let sink = std::os::fd::OwnedFd::from(tempfile::tempfile().unwrap());
        let (writer, pump) = super::start_filter(&sink, true, None).unwrap();
        let beat = Beat::start(writer.try_clone().unwrap(), b"beat");
        let writer = Some(writer);
        let hook = super::HookOutput { writer, pump };
        let pump = hook.end(Duration::from_millis(500));
        let pump = pump.expect("the wait went on until the process ended");
        assert!(pump.progress.holder_text() && pump.progress.unsent());
        beat.stop();
    }

    // Whether the filter's pipe takes `len` bytes at once. In a smaller one, the write blocks until
    // the slow reader wakes, so nothing is left to wait for, and a broken wait passes the test.
    fn takes_at_once(filter: &std::io::PipeWriter, len: usize) -> bool {
        let fd = std::os::fd::AsRawFd::as_raw_fd(filter);
        // SAFETY: fcntl on a pipe that `filter` keeps open, with integer arguments only.
        let size = unsafe { libc::fcntl(fd, libc::F_GETPIPE_SZ) };
        let size = usize::try_from(size).unwrap();
        if size < len {
            crate::test_support::skip_required(&format!(
                "the filter's pipe holds {size} bytes, and the slow-reader test needs {len}"
            ));
        }
        size >= len
    }

    #[test]
    fn a_hooks_end_waits_for_a_slow_reader() {
        // TASK-664: what scratchsmith writes next comes after the hook's output.
        let _serial = serial();
        let (mut real_reader, real_writer, size) = one_page_pipe();
        let sink = std::os::fd::OwnedFd::from(real_writer);
        let (mut writer, pump) = super::start_filter(&sink, true, None).unwrap();
        let text = "a line of text\n".repeat(8 * size / 15);
        if !takes_at_once(&writer, text.len()) {
            return;
        }
        let reader = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(1000));
            let mut got = Vec::new();
            real_reader.read_to_end(&mut got).unwrap();
            got
        });
        writer.write_all(text.as_bytes()).unwrap();
        wait_for_writes(&pump, 1);
        let writer = Some(writer);
        let hook = super::HookOutput { writer, pump };
        assert!(hook.end(Duration::from_millis(200)).is_none());
        drop(sink);
        assert!(reader.join().unwrap() == text.as_bytes());
    }

    // Set, this makes `makes_a_hooks_pipe` the stand-in of the test below it.
    const ORDER_STAND_IN: &str = "SCRATCHSMITH_ORDER_STAND_IN";

    #[test]
    fn makes_a_hooks_pipe() {
        if std::env::var_os(ORDER_STAND_IN).is_none() {
            return;
        }
        let routed = super::route_if_actions().expect("the output is not routed");
        let shown = {
            let streams = super::STREAMS.lock().unwrap();
            std::sync::Arc::clone(&streams[1].as_ref().unwrap().pump.progress)
        };
        // Another filter's write holds the lock, so the line below cannot go out at once.
        let (locked, is_locked) = std::sync::mpsc::channel();
        let other = std::thread::spawn(move || {
            let _all = WRITE.lock().unwrap();
            locked.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(300));
        });
        is_locked.recv().unwrap();
        crate::stderr::line(format_args!("running the hook"));
        let hook = super::hook_output().unwrap().unwrap();
        let wrote = shown.writes.load(Ordering::SeqCst);
        hook.finish();
        other.join().unwrap();
        drop(routed);
        assert_eq!(wrote, 1, "the hook can start before the line is out");
    }

    #[test]
    fn a_hooks_pipe_comes_after_the_line_that_names_the_hook() {
        // TASK-679: the two filters are two threads, so the hook's first output could go out first.
        let envs = [(ORDER_STAND_IN, "1"), ("GITHUB_ACTIONS", "true")];
        crate::test_support::rerun("actions::tests::makes_a_hooks_pipe", envs).unwrap();
    }

    #[test]
    fn a_panic_under_the_write_lock_ends_the_process() {
        // TASK-745: the panic hook waited for the lock that its own thread held.
        // When another thread holds the lock, the hook must wait, or it splits that thread's line.
        const STAND_IN: &str = "SCRATCHSMITH_PANIC_STAND_IN";
        let Some(holder) = std::env::var_os(STAND_IN) else {
            let test = "actions::tests::a_panic_under_the_write_lock_ends_the_process";
            for (holder, line) in [("this", ""), ("other", "a line ::error::x\n")] {
                let out = crate::test_support::rerun(test, [(STAND_IN, holder)]).unwrap_err();
                let stderr = String::from_utf8_lossy(&out.stderr);
                assert!(stderr.contains("on purpose #\\u0023[error]x"), "{stderr}");
                assert!(stderr.contains(line), "{stderr}");
            }
            return;
        };
        // The time limit. An abort reports no test result, so `rerun` fails.
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_secs(20));
            std::process::abort();
        });
        let mut real = std::fs::File::from(std::io::stderr().as_fd().try_clone_to_owned().unwrap());
        // Dropped after the lock, as its filters may need the lock to end.
        let _routed = super::route().unwrap();
        let _all = if holder == "this" {
            Some(super::lock_write())
        } else {
            // A lock that this thread gave back does not count.
            drop(super::lock_write());
            let (locked, is_locked) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _all = super::lock_write();
                real.write_all(b"a line").unwrap();
                locked.send(()).unwrap();
                std::thread::sleep(Duration::from_millis(300));
                real.write_all(b" ::error::x\n").unwrap();
            });
            is_locked.recv().unwrap();
            None
        };
        panic!("on purpose ##[error]x");
    }

    #[test]
    fn a_pump_is_busy_before_its_read_empties_the_pipe() {
        // An empty pipe with a pump that is not busy means that the text is written out. A pump
        // that is busy only after the read breaks this for a moment, so one round proves little.
        let _serial = serial();
        let sink = OwnedFd::from(tempfile::tempfile().unwrap());
        let (mut writer, pump) = start_pump(&sink, None).unwrap();
        for round in 1..=20_000 {
            writer.write_all(b"\n").unwrap();
            while !pump.caught_up() {
                std::hint::spin_loop();
            }
            assert_eq!(pump.progress.writes.load(Ordering::SeqCst), round);
        }
    }

    #[test]
    fn a_process_that_holds_the_pipe_does_not_hold_the_start_of_a_hook() {
        // A silent one left the pipe empty, so nothing is left to wait for, a line with no end
        // included.
        let _serial = serial();
        let sink = OwnedFd::from(tempfile::tempfile().unwrap());
        let (mut writer, pump) = start_pump(&sink, None).unwrap();
        writer.write_all(b"no end").unwrap();
        pump.catch_up();
        assert!(pump.caught_up() && pump.progress.unsent());
        // Two pumps whose pipe is never empty: one that ended, and one that reads text without
        // end. A wait that goes on past that text ends only after 10 s, when the pump ends.
        for reads_on in [false, true] {
            let (tx, done) = std::sync::mpsc::channel();
            let (reader, mut held) = std::io::pipe().unwrap();
            held.write_all(b"x").unwrap();
            let mut pump = hand_made(done);
            pump.pipe = reader.into();
            let progress = std::sync::Arc::clone(&pump.progress);
            let waits = std::thread::spawn(move || pump.catch_up());
            if reads_on {
                let start = std::time::Instant::now();
                while !waits.is_finished() && start.elapsed() < Duration::from_secs(10) {
                    progress.bytes.fetch_add(1000, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(5));
                }
                assert!(waits.is_finished(), "the wait goes on past the text");
            }
            drop(tx);
            wait_until("the wait ends", || waits.is_finished());
        }
    }

    #[test]
    fn a_hooks_end_waits_for_the_last_words_of_a_process_it_left() {
        // TASK-443: text after the pipe was empty ends the drain, but not the hook's wait.
        let _serial = serial();
        let sink = std::os::fd::OwnedFd::from(tempfile::tempfile().unwrap());
        let (writer, pump) = super::start_filter(&sink, true, None).unwrap();
        let mut held = writer.try_clone().unwrap();
        let process = std::thread::spawn(move || {
            for _ in 0..4 {
                std::thread::sleep(Duration::from_millis(300));
                held.write_all(b"word ").unwrap();
            }
        });
        let writer = Some(writer);
        let hook = super::HookOutput { writer, pump };
        assert!(hook.end(Duration::from_secs(30)).is_none());
        process.join().unwrap();
        let mut sink = std::fs::File::from(sink);
        let mut got = String::new();
        sink.seek(std::io::SeekFrom::Start(0)).unwrap();
        sink.read_to_string(&mut got).unwrap();
        assert_eq!(got, "word word word word ");
    }

    #[test]
    fn a_drain_waits_while_the_pump_writes() {
        // A pump held in a write to a slow reader is still making progress, so no timeout.
        let _serial = serial();
        let (tx, done) = std::sync::mpsc::channel();
        let pump = hand_made(done);
        // Still busy when it sends its end message, as a real pump is after its last write.
        pump.progress.busy.store(true, Ordering::SeqCst);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            let _ = tx.send(());
        });
        assert!(drain(pump, Duration::from_millis(50)).is_ok());
    }

    #[test]
    fn a_drain_waits_while_text_arrives_and_ends_once_it_stops() {
        // Text with no line end stays in the filter, which writes nothing, but each part is
        // progress. Parts come far faster than the limit, so only a stall of 2 s fails this. No
        // swap here: the rule for text after one is below.
        let _serial = serial();
        let sink = tempfile::tempfile().unwrap();
        let (mut writer, pump) = start_pump(&std::os::fd::OwnedFd::from(sink), None).unwrap();
        let sending = Duration::from_millis(2500);
        let sender = std::thread::spawn(move || {
            let start = std::time::Instant::now();
            while start.elapsed() < sending {
                writer.write_all(b"x").unwrap();
                std::thread::sleep(Duration::from_millis(20));
            }
            // Held open, with no more text.
            writer
        });
        let start = std::time::Instant::now();
        let pump = drain(pump, Duration::from_millis(2000)).unwrap_err();
        assert!(start.elapsed() >= sending, "{:?}", start.elapsed());
        drop(sender.join().unwrap());
        assert!(drain(pump, Duration::from_secs(5)).is_ok());
    }

    // A process that holds the pipe and writes `text` over and over, until `stop`. It gives up
    // after 20 s and closes the pipe, so a wait that it holds ends too, as a drained pump.
    struct Beat(
        std::sync::Arc<std::sync::atomic::AtomicBool>,
        std::thread::JoinHandle<()>,
    );

    impl Beat {
        fn start(mut writer: std::io::PipeWriter, text: &'static [u8]) -> Beat {
            let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let stopped = std::sync::Arc::clone(&stop);
            let beat = std::thread::spawn(move || {
                let start = std::time::Instant::now();
                while !stopped.load(Ordering::SeqCst) && start.elapsed() < Duration::from_secs(20) {
                    writer.write_all(text).unwrap();
                    std::thread::sleep(Duration::from_millis(10));
                }
            });
            Beat(stop, beat)
        }

        fn stop(self) {
            self.0.store(true, Ordering::SeqCst);
            self.1.join().unwrap();
        }
    }

    #[test]
    fn a_holder_that_keeps_writing_after_the_swap_does_not_hold_the_drain() {
        // After the swap, only a holder writes to the pipe. Once it was empty, more text is
        // the holder's, so a heartbeat ends the wait at once instead of holding it for good.
        let _serial = serial();
        let sink = tempfile::tempfile().unwrap();
        let (writer, pump) = start_pump(&std::os::fd::OwnedFd::from(sink), None).unwrap();
        pump.progress.mark_swap();
        let beat = Beat::start(writer, b"beat\n");
        // The wait's own limit is far past the beat's end, so only the holder's text ends it.
        let pump = drain(pump, Duration::from_secs(60));
        let pump = pump.expect_err("the wait went on until the process ended");
        assert!(pump.progress.holder_text());
        beat.stop();
    }

    #[test]
    fn a_drain_that_takes_the_end_message_does_not_wait_for_the_thread() {
        // The pump's thread sends its one message and ends a moment later. Here it stays.
        let _serial = serial();
        let (tx, done) = std::sync::mpsc::channel();
        let pump = hand_made(done);
        let sender = tx.clone();
        let thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(250));
            sender.send(()).unwrap();
        });
        assert!(drain(pump, Duration::from_secs(30)).is_ok());
        thread.join().unwrap();
        drop(tx);
    }

    #[test]
    fn text_after_the_swap_is_the_holders_once_the_pipe_was_empty_or_too_much() {
        let p = super::Progress::default();
        assert!(!p.holder_text());
        p.reads.store(3, Ordering::SeqCst);
        p.emptied_reads.store(3, Ordering::SeqCst);
        p.emptied.store(true, Ordering::SeqCst);
        assert!(!p.holder_text());
        p.reads.store(4, Ordering::SeqCst);
        assert!(p.holder_text());
        // No empty pipe seen, as when a holder writes without a pause.
        let p = super::Progress::default();
        p.bytes.store(10, Ordering::SeqCst);
        p.mark_swap();
        p.bytes.store(10 + super::OWN_TEXT_MAX, Ordering::SeqCst);
        assert!(!p.holder_text());
        p.bytes.store(11 + super::OWN_TEXT_MAX, Ordering::SeqCst);
        assert!(p.holder_text());
    }

    // A pump whose pipe a process still holds, after `before` went in, and the pumps left
    // undrained.
    fn held_pump(before: &[u8]) -> (std::io::PipeWriter, Vec<super::Pump>) {
        let sink = tempfile::tempfile().unwrap();
        let (mut writer, pump) = start_pump(&std::os::fd::OwnedFd::from(sink), None).unwrap();
        writer.write_all(before).unwrap();
        // The wait below ends after 200 ms, which a busy host can take to start the pump.
        wait_until("the pump read", || {
            pump.progress.bytes.load(Ordering::SeqCst) == before.len() as u64
        });
        let left = super::undrained(vec![pump], Duration::from_millis(200));
        assert_eq!(left.len(), 1);
        (writer, left)
    }

    fn watch(left: &[super::Pump]) -> Late {
        let mut late = Late::default();
        late.watch(left);
        late
    }

    fn exact(late: Late) -> RawOutput {
        RawOutput(Raw::Exact(Exact::new(tempfile::tempfile().unwrap(), late)))
    }

    // Wait until the pump wrote `n` times to the real stream.
    fn wait_for_writes(pump: &super::Pump, n: u64) {
        wait_until("the pump wrote", || {
            pump.progress.writes.load(Ordering::SeqCst) >= n
        });
    }

    #[test]
    fn a_filter_that_does_not_drain_and_stays_silent_gets_a_warning_and_exact_bytes() {
        let _serial = serial();
        let (writer, left) = held_pump(b"");
        let mut warned = tempfile::tempfile().unwrap();
        super::warn_undrained(&mut warned).unwrap();
        let mut text = Vec::new();
        warned.seek(std::io::SeekFrom::Start(0)).unwrap();
        warned.read_to_end(&mut text).unwrap();
        assert_eq!(text, super::UNDRAINED);
        let mut out = Checked::new(Vec::new());
        out.check.late = watch(&left);
        out.write_all(b"ab").unwrap();
        out.write_all(b"cd").unwrap();
        out.finish().unwrap();
        assert_eq!(out.sink(), b"abcd");
        let mut exact = exact(watch(&left));
        exact.write_all(b"ab").unwrap();
        exact.finish().unwrap();
        drop(writer);
    }

    #[test]
    fn a_line_from_an_undrained_filter_before_the_first_byte_breaks_nothing() {
        let _serial = serial();
        let (mut writer, left) = held_pump(b"");
        let mut out = Checked::new(Vec::new());
        out.check.late = watch(&left);
        let mut exact = exact(watch(&left));
        writer.write_all(b"early\n").unwrap();
        wait_for_writes(&left[0], 1);
        out.write_all(b"ab").unwrap();
        out.finish().unwrap();
        assert_eq!(out.sink(), b"ab");
        exact.write_all(b"ab").unwrap();
        exact.finish().unwrap();
        drop(writer);
    }

    #[test]
    fn a_filter_that_does_not_drain_and_writes_during_the_bytes_fails_them() {
        let _serial = serial();
        let (mut writer, left) = held_pump(b"");
        let mut out = Checked::new(Vec::new());
        out.check.late = watch(&left);
        let mut exact = exact(watch(&left));
        out.write_all(b"ab").unwrap();
        exact.write_all(b"ab").unwrap();
        writer.write_all(b"late\n").unwrap();
        wait_for_writes(&left[0], 1);
        // Between two writes, so inside the bytes.
        let err = out.write_all(b"cd").unwrap_err();
        assert_eq!(err.to_string(), super::LATE_TEXT);
        assert!(out.finish().is_err());
        assert_eq!(out.sink(), b"ab");
        assert!(exact.write_all(b"cd").is_err());
        assert!(exact.finish().is_err());
    }

    #[test]
    fn a_line_that_an_undrained_filter_holds_and_writes_at_its_end_fails_the_bytes() {
        // The filter holds text with no line end, and writes it out once the pipe closes.
        let _serial = serial();
        let (writer, mut left) = held_pump(b"partial");
        let mut out = Checked::new(Vec::new());
        out.check.late = watch(&left);
        out.write_all(b"ab").unwrap();
        drop(writer);
        assert!(drain(left.remove(0), Duration::from_secs(5)).is_ok());
        assert!(out.write_all(b"cd").is_err());
    }

    #[test]
    fn late_text_after_the_last_byte_fails_nothing() {
        // TASK-666 (decision-128): the bytes are whole by then. A `#` at their end is held back
        // until the end, so text before that lands inside them.
        let _serial = serial();
        for (bytes, held) in [(&b"ab"[..], false), (b"ab#", true)] {
            let (mut writer, left) = held_pump(b"");
            let mut out = Checked::new(Vec::new());
            out.check.late = watch(&left);
            let mut exact = exact(watch(&left));
            out.write_all(bytes).unwrap();
            exact.write_all(bytes).unwrap();
            writer.write_all(b"late\n").unwrap();
            wait_for_writes(&left[0], 1);
            assert_eq!(out.finish().is_err(), held, "{bytes:?}");
            assert_eq!(out.sink(), b"ab");
            exact.finish().unwrap();
        }
    }

    // Set to a case, this makes `writes_past_a_holder` the stand-in of the test below it.
    const HOLDER_STAND_IN: &str = "SCRATCHSMITH_HOLDER_STAND_IN";
    // The file that the stand-in makes at its end. libtest exits 0 when a name matches no test.
    const HOLDER_ENDED: &str = "SCRATCHSMITH_HOLDER_ENDED";

    #[test]
    fn writes_past_a_holder() {
        let Ok(case) = std::env::var(HOLDER_STAND_IN) else {
            return;
        };
        let routed = super::route_if_actions().expect("the output is not routed");
        let wait = Duration::from_millis(200);
        // The write end that a process scratchsmith started still holds, always of standard
        // error's filter or of a hook's, as a child gets no other one.
        let mut holder = if case == "hook" {
            let held_hook = || {
                let hook = super::hook_output().unwrap().unwrap();
                let holder = hook.writer.as_ref().unwrap().try_clone().unwrap();
                hook.finish_within(wait);
                holder
            };
            // The first hook's process ends, so its filter leaves the list.
            drop(held_hook());
            let undrained = || {
                let streams = super::STREAMS.lock().unwrap();
                let pumps = &streams[1].as_ref().unwrap().undrained;
                let shown = pumps.iter().map(|p| std::sync::Arc::clone(&p.progress));
                shown.collect::<Vec<_>>()
            };
            let first = undrained().remove(0);
            // Its thread's own count goes, and this one and the pump's stay.
            wait_until("the first filter ends", || {
                std::sync::Arc::strong_count(&first) == 2
            });
            let holder = held_hook();
            assert_eq!(undrained().len(), 1);
            holder
        } else {
            let stderr = std::io::stderr();
            let fd = std::os::fd::AsFd::as_fd(&stderr).try_clone_to_owned();
            std::io::PipeWriter::from(fd.unwrap())
        };
        let path = match case.as_str() {
            "shared" | "apart" => "/dev/stdout",
            _ => "/dev/stderr",
        };
        let file = std::fs::File::options().write(true).open(path).unwrap();
        let mut out = super::raw_output_within(file, wait).unwrap();
        out.write_all(b"ab").unwrap();
        holder.write_all(b"late\n").unwrap();
        {
            let streams = super::STREAMS.lock().unwrap();
            let stderr = streams[1].as_ref().unwrap();
            // Not swapped out where standard error goes elsewhere, so the live one reads it.
            wait_for_writes(stderr.undrained.first().unwrap_or(&stderr.pump), 1);
        }
        let wrote = out.write_all(b"cd").and_then(|()| out.finish());
        drop(holder);
        drop(routed);
        match case.as_str() {
            "apart" | "null" => wrote.unwrap(),
            _ => assert_eq!(wrote.unwrap_err().to_string(), super::LATE_TEXT),
        }
        std::fs::write(std::env::var_os(HOLDER_ENDED).unwrap(), "").unwrap();
    }

    #[test]
    fn text_of_a_process_left_on_the_archives_stream_fails_it() {
        // TASK-663, TASK-666: `raw_output` watches each filter that writes to the archive's own
        // stream and did not drain: that stream's, a hook's, and with `2>&1` the other one's. Text
        // on another stream, or in the null device, breaks no archive.
        let dir = crate::tempdir::private_tempdir(".tmp").unwrap();
        for case in ["stderr", "pipe", "hook", "shared", "apart", "null"] {
            let null = || {
                let null = std::fs::File::options().write(true).open("/dev/null");
                null.unwrap()
            };
            let (mut got, to) = if case == "pipe" {
                let (reader, writer) = std::io::pipe().unwrap();
                let [got, to] = [reader.into(), writer.into()].map(|fd: OwnedFd| fd.into());
                (got, to)
            } else {
                let file = tempfile::tempfile().unwrap();
                (file.try_clone().unwrap(), file)
            };
            let (stdout, stderr) = match case {
                "shared" => (to.try_clone().unwrap(), to),
                "apart" => (tempfile::tempfile().unwrap(), to),
                "null" => (null(), null()),
                _ => (null(), to),
            };
            let ended = dir.path().join(case);
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["actions::tests::writes_past_a_holder", "--exact"])
                .env(HOLDER_STAND_IN, case)
                .env(HOLDER_ENDED, &ended)
                .env("GITHUB_ACTIONS", "true")
                .stdin(std::process::Stdio::null())
                .stdout(stdout)
                .stderr(stderr)
                .status()
                .unwrap();
            let mut text = Vec::new();
            // A pipe has no start to go back to.
            let _ = got.seek(std::io::SeekFrom::Start(0));
            got.read_to_end(&mut text).unwrap();
            let text = String::from_utf8_lossy(&text);
            assert!(status.success(), "{case}: {text}");
            assert!(ended.exists(), "{case}: the child ran no test: {text}");
        }
    }

    #[test]
    fn a_pipe_that_cannot_be_looked_at_counts_as_empty() {
        // A hook's start waits until the filter has caught up, so a failed look must not hold it.
        let _serial = serial();
        let sink = OwnedFd::from(tempfile::tempfile().unwrap());
        let (_writer, mut pump) = start_pump(&sink, None).unwrap();
        let null = OwnedFd::from(std::fs::File::open("/dev/null").unwrap());
        pump.pipe = std::sync::Arc::new(null.into());
        assert!(rustix::io::ioctl_fionread(&pump.pipe).is_err());
        assert!(pump.caught_up());
    }

    #[test]
    fn text_in_a_filter_waits_behind_bytes_at_another_path_to_its_file() {
        // TASK-662: standard error's text would go to its old offset, inside the bytes.
        const FILE: &str = "SCRATCHSMITH_APART_FILE";
        let Some(path) = std::env::var_os(FILE) else {
            let dir = crate::tempdir::private_tempdir(".tmp").unwrap();
            let path = dir.path().join("f");
            let test =
                "actions::tests::text_in_a_filter_waits_behind_bytes_at_another_path_to_its_file";
            crate::test_support::rerun(test, [(FILE, &path)]).unwrap();
            let got = std::fs::read(&path).unwrap();
            let want = [&[b'a'; 512][..], &[b'b'; 512], b"late\n"].concat();
            assert!(got == want, "{}", String::from_utf8_lossy(&got));
            return;
        };
        let (stdout, stderr) = (std::io::stdout(), std::io::stderr());
        let saved = [
            stdout.as_fd().try_clone_to_owned().unwrap(),
            stderr.as_fd().try_clone_to_owned().unwrap(),
        ];
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(b"text").unwrap();
        rustix::stdio::dup2_stdout(&file).unwrap();
        rustix::stdio::dup2_stderr(&file).unwrap();
        let routed = super::route().unwrap();
        let mut out = super::raw_output(std::fs::File::create(&path).unwrap()).unwrap();
        out.write_all(&[b'a'; 512]).unwrap();
        crate::stderr::line(format_args!("late"));
        wait_until("the filter reads", || {
            let streams = super::STREAMS.lock().unwrap();
            let progress = &streams[1].as_ref().unwrap().pump.progress;
            progress.reads.load(Ordering::SeqCst) == 1
        });
        // Time for a write that does not wait.
        std::thread::sleep(Duration::from_millis(50));
        out.write_all(&[b'b'; 512]).unwrap();
        out.finish().unwrap();
        drop(routed);
        rustix::stdio::dup2_stdout(&saved[0]).unwrap();
        rustix::stdio::dup2_stderr(&saved[1]).unwrap();
    }

    #[test]
    fn only_a_regular_file_and_the_null_device_get_exact_bytes() {
        use super::exact_stream;
        let open = |path: &str| std::fs::OpenOptions::new().write(true).open(path).unwrap();
        assert!(exact_stream(&tempfile::tempfile().unwrap()).unwrap());
        assert!(exact_stream(&open("/dev/null")).unwrap());
        for path in ["/dev/zero", "/dev/full"] {
            assert!(!exact_stream(&open(path)).unwrap(), "{path}");
        }
        let (_reader, writer) = std::io::pipe().unwrap();
        let pipe = std::fs::File::from(std::os::fd::OwnedFd::from(writer));
        assert!(!exact_stream(&pipe).unwrap());
    }

    #[test]
    fn an_interrupted_write_of_exact_bytes_goes_on() {
        struct InterruptedOnce(Vec<u8>, bool);
        impl Write for InterruptedOnce {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if !std::mem::replace(&mut self.1, true) {
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                self.0.write(buf)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut out = Exact::new(InterruptedOnce(Vec::new(), false), Late::default());
        out.write_all(b"abc").unwrap();
        out.finish().unwrap();
        assert_eq!(out.file.0, b"abc");
    }

    #[test]
    fn after_a_failed_write_exact_bytes_stop_too() {
        // tar writes its trailer after a failed write. A full pipe that does not block fails
        // one, and has room again once it is read.
        let (mut reader, writer) = std::io::pipe().unwrap();
        rustix::fs::fcntl_setfl(&writer, rustix::fs::OFlags::NONBLOCK).unwrap();
        let file = std::fs::File::from(std::os::fd::OwnedFd::from(writer));
        let mut out = RawOutput(Raw::Exact(Exact::new(file, Late::default())));
        let err = out.write_all(&vec![b'a'; 2 << 20]).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
        assert!(reader.read(&mut [0; 16384]).unwrap() > 0);
        assert!(out.write_all(b"trailer").is_err());
        assert!(out.finish().is_err());
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).unwrap();
        assert!(rest.iter().all(|&b| b == b'a'), "the trailer went out");
    }

    #[test]
    fn checked_bytes_go_out_as_they_are_until_a_command() {
        // TASK-654 (decision-126): bytes the filter would leave alone go out unchanged.
        let clean: &[&[u8]] = &[b"a::b ##", b" [x\n", b" :x: #[\0\xff"];
        assert_eq!(checked(clean), (vec![true; 4], clean.concat()));
        // A command fails the write before any part of it goes out, also across two writes,
        // and nothing after it is sent.
        for (chunks, sent) in [
            (&[b"ok\n:" as &[u8], b":error::x"][..], &b"ok\n"[..]),
            (&[b"ok\n  ::error::x\n"], b""),
            (&[b"lib #", b"#[error]"], b"lib "),
            (&[b"ok\r", b"::x"], b"ok\r"),
        ] {
            let (wrote, out) = checked(chunks);
            assert!(wrote.contains(&false), "{chunks:?}");
            assert_eq!(out, sent, "{chunks:?}");
            assert!(!out.windows(3).any(|w| w == b"##["));
        }
        // A cut-off command at the end is no command, as for the filter.
        assert_eq!(checked(&[b"ok\n:"]), (vec![true, true], b"ok\n:".to_vec()));
    }

    #[test]
    fn checked_bytes_after_a_long_line_start_a_line() {
        // The filter ends a line held past LONGEST_LINE, so it would rewrite a `::` that follows.
        let long = vec![b'a'; LONGEST_LINE + 1];
        let (wrote, out) = checked(&[&long, b"::x"]);
        assert_eq!(wrote, [true, false, false]);
        assert_eq!(out, long);
        let short = vec![b'a'; LONGEST_LINE];
        let (wrote, _) = checked(&[&short, b"::x"]);
        assert_eq!(wrote, [true, true, true]);
    }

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

    // TASK-660: the runner tests for `::` after TrimStart, which removes what .NET 8's
    // Char.IsWhiteSpace calls whitespace. These are the code points a .NET 8 run listed (the
    // runner targets net8.0). A Rust Unicode update that moves is_whitespace fails this test.
    #[test]
    fn the_leading_space_is_dotnet_whitespace() {
        const DOTNET: [u32; 25] = [
            0x9, 0xA, 0xB, 0xC, 0xD, 0x20, 0x85, 0xA0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003,
            0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200A, 0x2028, 0x2029, 0x202F, 0x205F,
            0x3000,
        ];
        // A line end starts a new line, and `:` makes the `::` itself.
        for c in (0..=0x10_FFFF).filter_map(char::from_u32) {
            if matches!(c, '\r' | '\n' | ':') {
                continue;
            }
            let rewritten = n(&format!("{c}::x")).contains(":\\u003ax");
            assert_eq!(
                rewritten,
                DOTNET.contains(&u32::from(c)),
                "U+{:04X}",
                u32::from(c)
            );
        }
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
        // Writes through the shared lock, so it runs alone among the tests that use it.
        let _serial = serial();
        let mut f = Neutraliser::default();
        let mut a = Lines::new(Vec::new(), NO_STREAM);
        a.write(b"ab", &mut f).unwrap();
        assert!(a.to.is_empty(), "a partial line is held");
        a.write(b"c\rd\ne", &mut f).unwrap();
        assert_eq!(a.to, b"abc\rd\n");

        // A line longer than the limit is ended by the writer, and the filter reads what follows
        // as a new line, where `::` is rewritten.
        let mut long = Lines::new(Vec::new(), NO_STREAM);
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
        let mut held = Lines::new(Vec::new(), NO_STREAM);
        held.write(&vec![b'a'; 65_536], &mut Neutraliser::for_hooks())
            .unwrap();
        assert!(held.to.is_empty(), "a line at the limit is not ended");

        // A filter's last partial line goes out, and the next write, from another filter,
        // starts on a new line, so the two never make one line for the runner.
        a.finish().unwrap();
        assert_eq!(a.to, b"abc\rd\ne");
        let mut b = Lines::new(Vec::new(), NO_STREAM);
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
    fn before_an_end_by_a_signal_the_filters_write_out_what_they_hold() {
        let _serial = serial();
        let (mut stderr, to, _) = one_page_pipe();
        let to = OwnedFd::from(to);
        let within = |limit: Duration| {
            let start = std::time::Instant::now();
            super::drain_filters(start + limit);
            start.elapsed()
        };
        // A last line with no line break comes once the pipe has no writer.
        let (mut writer, _pump) = start_pump(&to, None).unwrap();
        writer.write_all(b"whole\nno end").unwrap();
        drop(writer);
        // The limit is far off, as the pump of another test can take a while.
        let took = within(Duration::from_secs(60));
        assert!(took < Duration::from_secs(30), "{took:?}");
        let mut got = [0; 64];
        let len = stderr.read(&mut got).unwrap();
        assert_eq!(&got[..len], b"whole\nno end");
        // A reader that reads nothing holds up the end no longer than the limit.
        let (mut writer, _pump) = start_pump(&to, None).unwrap();
        writer.write_all(&b"a line\n".repeat(8192)).unwrap();
        let took = within(Duration::from_millis(300));
        assert!(took >= Duration::from_millis(300), "{took:?}");
        assert!(took < Duration::from_secs(5), "{took:?}");
        // Let the pump end.
        drop((writer, stderr));
    }

    #[test]
    fn without_a_slot_the_pump_still_drains_its_pipe_after_a_write_error() {
        // The stderr and hook pumps. One that stopped closed the pipe, and SIGPIPE ended a child.
        let _serial = serial();
        let (reader, mut writer) = std::io::pipe().unwrap();
        let full = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .expect("open /dev/full");
        let feeder =
            std::thread::spawn(move || writer.write_all("a line\n".repeat(1 << 19).as_bytes()));
        pump(
            reader,
            full,
            Neutraliser::default(),
            None,
            &std::sync::Arc::default(),
        );
        feeder
            .join()
            .unwrap()
            .expect("the pipe stayed open to its end");
    }

    #[test]
    fn after_a_write_error_a_held_line_is_not_a_lost_end() {
        // The line that the filter held went into the failed write, and what follows is dropped.
        let _serial = serial();
        let full = std::fs::File::options()
            .write(true)
            .open("/dev/full")
            .unwrap();
        let (mut writer, pump) = start_pump(&OwnedFd::from(full), None).unwrap();
        writer.write_all(b"held").unwrap();
        wait_until("the filter holds the line", || pump.progress.unsent());
        writer.write_all(b"\n").unwrap();
        wait_until("the write failed", || !pump.progress.unsent());
        drop(writer);
    }

    #[test]
    fn the_pump_keeps_a_write_error_and_still_drains_its_pipe() {
        let _serial = serial();
        let (reader, mut writer) = std::io::pipe().unwrap();
        let full = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .expect("open /dev/full");
        // Many times a pipe's buffer: the write fails with a closed pipe unless the pump reads on.
        let feeder =
            std::thread::spawn(move || writer.write_all("a line\n".repeat(1 << 19).as_bytes()));
        let failed = std::sync::Mutex::new(None);
        pump(
            reader,
            full,
            Neutraliser::default(),
            Some(&failed),
            &std::sync::Arc::default(),
        );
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
    fn the_pump_keeps_a_broken_pipe() {
        let _serial = serial();
        let (reader, mut writer) = std::io::pipe().unwrap();
        // `| head` after head has exited. Rust ignores SIGPIPE, so the write returns the error.
        let (closed, sink) = std::io::pipe().unwrap();
        drop(closed);
        writer.write_all(b"a line\n").unwrap();
        drop(writer);
        let failed = std::sync::Mutex::new(None);
        pump(
            reader,
            std::fs::File::from(std::os::fd::OwnedFd::from(sink)),
            Neutraliser::default(),
            Some(&failed),
            &std::sync::Arc::default(),
        );
        assert_eq!(
            failed.into_inner().unwrap().map(|e| e.kind()),
            Some(std::io::ErrorKind::BrokenPipe)
        );
    }

    #[test]
    fn a_failed_stdout_write_exits_1_and_a_usage_error_keeps_2() {
        assert_eq!(failed_code(0), 1);
        assert_eq!(failed_code(1), 1);
        assert_eq!(failed_code(2), 2);
    }

    #[test]
    fn a_lost_end_of_stdout_exits_1_and_of_stderr_only_warns() {
        use super::verdict;
        assert!(verdict(None, [false; 2], 0).is_none());
        let (line, code) = verdict(None, [true, false], 0).unwrap();
        assert!(
            line.starts_with("error: ") && line.contains("of stdout"),
            "{line}"
        );
        assert_eq!(code, 1);
        assert_eq!(verdict(None, [true, true], 2).unwrap().1, 2);
        let (line, code) = verdict(None, [false, true], 0).unwrap();
        assert!(
            line.starts_with("warning: ") && line.contains("of stderr"),
            "{line}"
        );
        assert_eq!(code, 0);
        let failed = Some(std::io::Error::other("full"));
        let (line, code) = verdict(failed, [true, true], 0).unwrap();
        assert!(
            line.starts_with("error: writing stdout failed: full"),
            "{line}"
        );
        assert_eq!(code, 1);
    }

    #[test]
    fn the_end_waits_for_a_filter_held_by_a_slow_reader() {
        // TASK-655: the reader starts well after the wait's limit, and still gets every byte.
        let _serial = serial();
        let (mut real_reader, real_writer, size) = one_page_pipe();
        let (mut writer, pump) =
            start_pump(&std::os::fd::OwnedFd::from(real_writer), None).unwrap();
        let text = "a line of text\n".repeat(8 * size / 15);
        if !takes_at_once(&writer, text.len()) {
            return;
        }
        let start = std::time::Instant::now();
        let reader = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(1000));
            let mut got = Vec::new();
            real_reader.read_to_end(&mut got).unwrap();
            got
        });
        writer.write_all(text.as_bytes()).unwrap();
        // The wait below ends after 200 ms, which a busy host can take to start the pump.
        wait_for_writes(&pump, 1);
        drop(writer);
        assert_eq!(
            super::end_pumps(vec![(0, pump)], Duration::from_millis(200)),
            [false; 2]
        );
        // The process would exit here, so the end must come only once the reader took all.
        assert!(
            start.elapsed() >= Duration::from_millis(900),
            "{:?}",
            start.elapsed()
        );
        assert!(reader.join().unwrap() == text.as_bytes());
    }

    #[test]
    fn the_end_tells_which_stream_lost_a_line_that_a_holder_kept_from_ending() {
        let _serial = serial();
        // The last one is all held back by the filter, as it can still turn into a command.
        for (before, lost) in [
            (&b"no end"[..], true),
            (b"an end\n", false),
            (b"an end\n##", true),
        ] {
            let sink = tempfile::tempfile().unwrap();
            let (mut writer, pump) = start_pump(&std::os::fd::OwnedFd::from(sink), None).unwrap();
            writer.write_all(before).unwrap();
            // The pump reads the text before the end looks.
            wait_until("the pump read", || {
                pump.progress.reads.load(Ordering::SeqCst) > 0
            });
            pump.progress.mark_swap();
            let start = std::time::Instant::now();
            let got = super::end_pumps(vec![(1, pump)], Duration::from_millis(200));
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "{:?}",
                start.elapsed()
            );
            assert_eq!(got, [false, lost], "{before:?}");
            drop(writer);
        }
    }

    #[test]
    fn a_holder_that_writes_after_the_end_neither_holds_it_nor_counts_as_lost() {
        // Its text has no line break, so the filter always holds some, but that is the
        // holder's, not scratchsmith's.
        let _serial = serial();
        let sink = tempfile::tempfile().unwrap();
        let (writer, pump) = start_pump(&std::os::fd::OwnedFd::from(sink), None).unwrap();
        let progress = std::sync::Arc::clone(&pump.progress);
        progress.mark_swap();
        let beat = Beat::start(writer, b"beat");
        let got = super::end_pumps(vec![(0, pump)], Duration::from_secs(60));
        assert!(
            progress.holder_text(),
            "the wait went on until the process ended"
        );
        assert_eq!(got, [false; 2]);
        beat.stop();
    }
}
