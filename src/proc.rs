//! Run a long external step, such as `go install`, with a time limit. Its output streams to
//! scratchsmith's stderr as it runs, so stdout stays the report. The step runs in a process
//! group of its own, so the limit stops it and every process in that group.

use anyhow::{bail, Context, Result};
use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd, AsRawFd as _};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex, MutexGuard, Once, OnceLock, PoisonError, TryLockError};
use std::time::{Duration, Instant};

/// Run `command` until it exits or `limit` passes. `what` names it in messages, and `hint` says
/// how to get the program when it is not installed. A run past the limit is an error, after
/// its whole process group is killed. A non-zero exit is returned, not an error: the caller
/// knows what the step was for. [`Output`] picks the filter its output passes in GitHub Actions.
///
/// # Errors
///
/// Fails when the program is missing or cannot start, when its output cannot be redirected, and
/// when it runs past `limit`.
pub fn run_streaming(
    command: &mut Command,
    what: &str,
    hint: &str,
    limit: Duration,
    output: Output,
) -> Result<ExitStatus> {
    let mut hook_output = match output {
        Output::Hook => {
            crate::actions::hook_output().context("making a pipe for the hook's output")?
        }
        Output::Step => None,
    };
    // Dropped on every way out, which waits for the rest of the step's output.
    let relay = match output {
        Output::Step => Some(Relay::start().context("starting the copy of the step's output")?),
        Output::Hook => None,
    };
    if let Some(pipe) = &hook_output {
        let (out, err) = pipe.stdio().context("duplicating the hook's pipe")?;
        command.stdout(out).stderr(err);
    } else if let Some(relay) = &relay {
        let (out, err) = relay.stdio().context("duplicating the step's pipe")?;
        command.stdout(out).stderr(err);
    } else {
        let stderr = std::io::stderr()
            .as_fd()
            .try_clone_to_owned()
            .context("duplicating stderr")?;
        command.stdout(Stdio::from(stderr)).stderr(Stdio::inherit());
    }
    command.stdin(Stdio::null());
    own_group(command);
    let mut child = match spawn_watched(command) {
        Ok(child) => child,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            bail!("{what} not found, or its #! interpreter is missing; {hint}")
        }
        Err(e) => return Err(e).with_context(|| format!("running {what}")),
    };
    // The filter writes out a last line with no line break only once every copy of the pipe is
    // closed. The command keeps some, and a signal can end scratchsmith during the wait.
    if let Some(pipe) = &mut hook_output {
        command.stdout(Stdio::null()).stderr(Stdio::null());
        pipe.close();
    }
    let status = wait(&mut child, what, limit);
    if let Some(pipe) = hook_output {
        pipe.finish();
    }
    status
}

/// The GitHub Actions workflow-command filter that a child's output passes. A wrong pick
/// either lets a step's `::add-mask::` through or drops a hook's mask, so there is no default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Output {
    /// The user's own command: the hook filter, which keeps a line-start `::add-mask::`
    /// (TASK-432).
    Hook,
    /// Any other step: scratchsmith's own filter, which rewrites every workflow command. The text
    /// can come from a source that the user did not write, so it goes through [`LiveQuote`]. The
    /// step gets a pipe of its own: a process can open its stdout or stderr again through
    /// /proc/self/fd, and read there what a pipe or a memfd still holds.
    Step,
}

/// The pipe of an `Output::Step` step or of a terminal tool, with a thread that copies it to
/// scratchsmith's stderr through [`LiveQuote`]. The drop waits for the rest of the output.
pub(crate) struct Relay {
    writer: std::io::PipeWriter,
    state: Arc<RelayState>,
    copier: Option<std::thread::JoinHandle<()>>,
}

#[derive(Default)]
struct RelayState {
    // The step has ended, so all its output is in the pipe.
    step_ended: AtomicBool,
    copied: AtomicBool,
}

// The relays that still copy, for `end_by`.
static RELAYS: Mutex<Vec<Arc<RelayState>>> = Mutex::new(Vec::new());

fn relays() -> MutexGuard<'static, Vec<Arc<RelayState>>> {
    RELAYS.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Relay {
    pub(crate) fn start() -> std::io::Result<Self> {
        let (reader, writer) = std::io::pipe()?;
        // What the step leaves running can take text out of the pipe between a look and a read.
        rustix::io::ioctl_fionbio(&reader, true)?;
        let state = Arc::new(RelayState::default());
        let shared = Arc::clone(&state);
        let copier = std::thread::Builder::new()
            .name("relay".into())
            .spawn(move || {
                let mut to = std::io::stderr();
                let mut quote = LiveQuote::default();
                copy_step_output(reader, &shared.step_ended, |bytes| {
                    write_waiting(&mut to, quote.feed(bytes).as_bytes());
                });
                write_waiting(&mut to, quote.finish().as_bytes());
                shared.copied.store(true, Ordering::SeqCst);
            })?;
        relays().push(Arc::clone(&state));
        Ok(Self {
            writer,
            state,
            copier: Some(copier),
        })
    }

    pub(crate) fn stdio(&self) -> std::io::Result<(Stdio, Stdio)> {
        Ok((
            self.writer.try_clone()?.into(),
            self.writer.try_clone()?.into(),
        ))
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.state.step_ended.store(true, Ordering::SeqCst);
        if let Some(copier) = self.copier.take() {
            let _ = copier.join();
        }
        relays().retain(|state| !Arc::ptr_eq(state, &self.state));
        // As in `AtSignal`: the exit is the signal's, not one of scratchsmith's own.
        if ending() {
            park();
        }
    }
}

// Give what comes through `pipe` to `copy` until its end. Once `step_ended` is set, copy only what
// the pipe holds then: later text is from a process that the step left running, which could hold the
// pipe for good.
fn copy_step_output(
    mut pipe: std::io::PipeReader,
    step_ended: &AtomicBool,
    mut copy: impl FnMut(&[u8]),
) {
    use rustix::event::{poll, PollFd, PollFlags, Timespec};
    use std::io::Read as _;
    let tick = Timespec {
        tv_sec: 0,
        tv_nsec: 20_000_000,
    };
    let mut chunk = [0u8; 8192];
    let mut left = None;
    loop {
        if left.is_none() && step_ended.load(Ordering::SeqCst) {
            left = Some(rustix::io::ioctl_fionread(&pipe).unwrap_or(0));
        }
        let most = left.map_or(chunk.len(), |left| {
            usize::try_from(left).map_or(chunk.len(), |left| left.min(chunk.len()))
        });
        if most == 0 {
            return;
        }
        let _ = poll(&mut [PollFd::new(&pipe, PollFlags::IN)], Some(&tick));
        match pipe.read(&mut chunk[..most]) {
            Ok(0) => return,
            Ok(len) => {
                copy(&chunk[..len]);
                left = left.map(|left| left - len as u64);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && left.is_none() => {}
            Err(_) => return,
        }
    }
}

// `write_all` that waits for a slow reader when `to` is non-blocking, as a stderr that scratchsmith
// inherits can be. The wait has no limit, as a blocking stderr has none: `drain_relays` bounds it
// at a signal. A failed write loses its text and stops nothing (decision-128).
fn write_waiting(to: &mut (impl std::io::Write + AsFd), mut bytes: &[u8]) {
    use rustix::event::{poll, PollFd, PollFlags};
    while !bytes.is_empty() {
        match to.write(bytes) {
            Ok(0) => return,
            Ok(len) => bytes = &bytes[len..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                let mut room = [PollFd::new(to, PollFlags::OUT)];
                if rustix::io::retry_on_intr(|| poll(&mut room, None)).is_err() {
                    return;
                }
            }
            Err(_) => return,
        }
    }
}

// Wait until each relay has copied what its ended step wrote, until `until` at most: the reader of
// scratchsmith's stderr can be stuck.
fn drain_relays(until: Instant) {
    let relays = relays().clone();
    for relay in &relays {
        relay.step_ended.store(true, Ordering::SeqCst);
    }
    while Instant::now() < until && relays.iter().any(|r| !r.copied.load(Ordering::SeqCst)) {
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The commands to try for an external tool, in order: the next one only if the start of the one
/// before finds no program (`ErrorKind::NotFound`). The pack and `doctor` both take them from here, so
/// that `doctor` finds no tool that the pack does not (TASK-1102). Two are not looked for here: tini,
/// which has `stager::find_tini` for both, and the compiler that `$CC` names, which `doctor` does not
/// check.
pub(crate) fn tool_commands(name: &str) -> impl Iterator<Item = Command> {
    // Its folder is not always on PATH.
    let more: &[&str] = match name {
        "ldconfig" => &["/usr/sbin/ldconfig", "/sbin/ldconfig"],
        _ => &[],
    };
    std::iter::once(Command::new(name)).chain(more.iter().map(Command::new))
}

/// The command for an external tool that [`tool_commands`] looks for on PATH only.
pub(crate) fn tool(name: &str) -> Command {
    debug_assert!(
        tool_commands(name).count() == 1,
        "{name} has more places: use tool_commands"
    );
    Command::new(name)
}

/// Start `command`'s child in a process group of its own, so `wait_within` can stop it and every
/// process in that group.
pub(crate) fn own_group(command: &mut Command) {
    command.process_group(0);
    // Its own group keeps a terminal's Ctrl-C from reaching the child, so `end_by` passes the
    // signal on, and the kernel stops it if scratchsmith ends another way.
    dies_with_scratchsmith(command);
}

/// Have the kernel kill `command`'s child when scratchsmith ends, however it ends.
pub(crate) fn dies_with_scratchsmith(command: &mut Command) {
    // The signal is sent when the thread that spawned the child exits, so the thread that
    // spawns the child must also wait for it, for example with `wait_within`. It reaches the
    // direct child only: what that child started runs on.
    let parent = rustix::process::getpid();
    // SAFETY: the closure runs in the child between fork and exec, and makes only two raw
    // system calls (prctl and getppid), which allocate nothing and take no lock.
    unsafe {
        command.pre_exec(move || {
            rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::KILL))?;
            // A parent that ended before the call above left the child to init, and no signal
            // will come: stop now rather than run on unwatched.
            if rustix::process::getppid() != Some(parent) {
                return Err(std::io::Error::other(
                    "scratchsmith exited before the step started",
                ));
            }
            Ok(())
        });
    }
}

fn wait(child: &mut std::process::Child, what: &str, limit: Duration) -> Result<ExitStatus> {
    match wait_within(child, what, limit)? {
        Some(status) => Ok(status),
        None => bail!(
            "{what} did not finish within {}, so scratchsmith stopped it and every process in its \
             process group",
            limit_text(limit)
        ),
    }
}

/// Wait for `child` to exit, or for `limit` to pass. Past it, kill the child's process group and
/// the child, and return `None`. While it waits, a SIGINT, SIGTERM, SIGHUP or SIGQUIT to
/// scratchsmith reaches the child's group too, then SIGKILL after the grace. A child that leads
/// no group gets only a SIGTERM or SIGHUP (`end_by`).
pub(crate) fn wait_within(
    child: &mut std::process::Child,
    what: &str,
    limit: Duration,
) -> Result<Option<ExitStatus>> {
    let pid = rustix::process::Pid::from_child(child);
    watch(pid);
    let _unwatch = Unwatch(pid);
    // A limit past what `Instant` can hold (a huge `timeout-secs`) means no deadline.
    let deadline = Instant::now().checked_add(limit);
    // Short at first: ldconfig ends in a few milliseconds, and most packs run it.
    let mut nap = Duration::from_millis(1);
    loop {
        if let Some(status) = try_reap(child).with_context(|| format!("waiting for {what}"))? {
            return Ok(Some(status));
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            // A child without its own group has no group of its pid, so only the direct kill
            // reaches it.
            kill_group(child);
            let _ = child.kill();
            reap(child);
            return Ok(None);
        }
        std::thread::sleep(nap);
        nap = (nap * 2).min(Duration::from_millis(50));
    }
}

// TASK-556. The children that `wait_within` waits on. A child in a group of its own misses a
// terminal's Ctrl-C, so scratchsmith passes the signal on to it.
static WATCHED: Mutex<Vec<rustix::process::Pid>> = Mutex::new(Vec::new());
// The signal that scratchsmith is ending by, or 0. Once it is set, no wait returns any more. The
// signal handler itself sets it, before the signal thread gets to run.
static ENDING: AtomicUsize = AtomicUsize::new(0);
// How long the children have to handle the signal before SIGKILL.
pub(crate) const GRACE: Duration = Duration::from_secs(2);

fn ending() -> bool {
    ENDING.load(Ordering::SeqCst) != 0
}

fn watched() -> MutexGuard<'static, Vec<rustix::process::Pid>> {
    WATCHED.lock().unwrap_or_else(PoisonError::into_inner)
}

// Takes the child out of `WATCHED` on every way out of `wait_within`, an error included.
struct Unwatch(rustix::process::Pid);

impl Drop for Unwatch {
    fn drop(&mut self) {
        watched().retain(|&p| p != self.0);
    }
}

// Held while a watched child starts, so one starts at a time. Not `WATCHED`: an exec can hang, as on
// a FUSE mount that does not answer, and `end_by` needs that lock (TASK-1195).
static SPAWN: Mutex<()> = Mutex::new(());

// A child that starts, in memory that it shares with scratchsmith: `Command::spawn` tells its pid
// only once the exec is done.
struct Starting {
    // 0 with no child, or with one that is not at its `pre_exec` yet.
    pid: AtomicI32,
    // Set at a signal that ends scratchsmith, or when `printed` gives up: a child that is not at its
    // exec yet must not start its program.
    stop: AtomicBool,
}

impl Starting {
    // `None` with no memory for it. It is never given back.
    fn new() -> Option<&'static Self> {
        // SAFETY: a new mapping, which touches no other memory.
        let page = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                std::mem::size_of::<Starting>(),
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        // SAFETY: the mapping is large enough, aligned to a page and never unmapped, and its zeros
        // are a valid `Starting`.
        (page != libc::MAP_FAILED).then(|| unsafe { &*page.cast::<Self>() })
    }

    fn follow(&'static self, command: &mut Command) {
        // SAFETY: the closure runs in the child between fork and exec. It makes one system call, and
        // allocates nothing and takes no lock.
        unsafe {
            command.pre_exec(move || {
                // In this order, and the other way round in `stop` and `kill`: they see the pid, or
                // this sees `stop`.
                self.pid.store(libc::getpid(), Ordering::SeqCst);
                if self.stop.load(Ordering::SeqCst) {
                    return Err(std::io::Error::from_raw_os_error(libc::ECANCELED));
                }
                Ok(())
            });
        }
    }

    fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    // After `stop`. A spawn whose exec fails reaps the child just before `spawn_watched` clears the
    // pid, which the kernel does not give to another process that fast. `printed` clears no pid, but
    // uses each `Starting` for one child.
    fn kill(&self) {
        if let Some(pid) = rustix::process::Pid::from_raw(self.pid.load(Ordering::SeqCst)) {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
        }
    }
}

// The one that `spawn_watched` uses.
fn starting() -> Option<&'static Starting> {
    static STARTING: OnceLock<Option<&'static Starting>> = OnceLock::new();
    *STARTING.get_or_init(Starting::new)
}

/// Spawn `command`'s child and watch it, so that a signal at any moment cannot miss the child:
/// `end_by` finds it in `Starting` until it is in `WATCHED`. `wait_within` also watches a child
/// spawned any other way.
pub(crate) fn spawn_watched(command: &mut Command) -> std::io::Result<std::process::Child> {
    install_handler();
    let starting = starting().ok_or(std::io::ErrorKind::OutOfMemory)?;
    let spawn = SPAWN.lock().unwrap_or_else(PoisonError::into_inner);
    if ending() {
        drop(spawn);
        park();
    }
    starting.follow(command);
    let spawned = command.spawn();
    // Under one lock, so `end_by` finds the child in one of the two.
    let mut watched = watched();
    starting.pid.store(0, Ordering::SeqCst);
    if let Ok(child) = &spawned {
        watched.push(rustix::process::Pid::from_child(child));
    }
    drop(watched);
    drop(spawn);
    // The error can be the one of `stop`.
    if spawned.is_err() && ending() {
        park();
    }
    spawned
}

/// `command.output()` for a watched child.
pub(crate) fn output_watched(command: &mut Command) -> std::io::Result<std::process::Output> {
    use std::io::Read;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = spawn_watched(command)?;
    let drain = |pipe: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut bytes);
            }
            bytes
        })
    };
    let stdout = drain(child.stdout.take().map(|p| Box::new(p) as _));
    let stderr = drain(child.stderr.take().map(|p| Box::new(p) as _));
    let status = loop {
        if let Some(status) = try_reap(&mut child)? {
            break status;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    Ok(std::process::Output {
        status,
        stdout: stdout.join().unwrap_or_default(),
        stderr: stderr.join().unwrap_or_default(),
    })
}

/// `child.try_wait()` for a watched child. The reap runs under the lock, so `send` never
/// signals the child alone by a pid the kernel has handed on. A group id stays taken while any
/// member lives, so the group path needs no such guard, but for one short window: a group that
/// empties during the grace frees its id, and a new group could take it between `end_by`'s last
/// liveness check and its SIGKILL. Once scratchsmith is ending by a
/// signal it does not return: the status would let scratchsmith go on and exit by a code of its
/// own.
pub(crate) fn try_reap(child: &mut std::process::Child) -> std::io::Result<Option<ExitStatus>> {
    let watched = watched();
    let exited = child.try_wait()?;
    if exited.is_some() {
        unwatch_reaped(watched, child);
    }
    Ok(exited)
}

/// `child.wait()` for a watched child that is being killed, as `try_reap` does. It polls, so
/// `end_by` can take the lock between two looks: a killed child can take long to end, as in a
/// read from a hung NFS mount.
pub(crate) fn reap(child: &mut std::process::Child) {
    loop {
        match try_reap(child) {
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Ok(Some(_)) => return,
            Err(_) => return unwatch_reaped(watched(), child),
        }
    }
}

fn unwatch_reaped(
    mut watched: MutexGuard<'static, Vec<rustix::process::Pid>>,
    child: &std::process::Child,
) {
    let pid = rustix::process::Pid::from_child(child);
    watched.retain(|&p| p != pid);
    drop(watched);
    leave_exit_to_signal();
}

fn watch(pid: rustix::process::Pid) {
    install_handler();
    let mut watched = watched();
    if watched.contains(&pid) {
        return;
    }
    watched.push(pid);
}

// Catch `FORWARDED` from the first child on, so until then each keeps its default action.
fn install_handler() {
    static HANDLER: Once = Once::new();
    HANDLER.call_once(|| {
        // A signal scratchsmith inherited as ignored (a `nohup`, a shell's background job) stays
        // ignored, as it was with no handler.
        let caught: Vec<i32> = FORWARDED
            .into_iter()
            .filter(|&signal| !ignored(signal))
            .collect();
        // A child spawned after this returns is covered.
        if let Err(e) = start_signal_thread(&caught) {
            no_handler(&e);
        }
    });
}

// The signal thread: a pipe that wakes it, and its answer that no signal is ending scratchsmith.
static SIGNAL_THREAD: OnceLock<Mutex<(UnixStream, Receiver<()>)>> = OnceLock::new();

// What asks for the answer. The handlers write `X`.
const ASK: [u8; 1] = *b"?";

fn start_signal_thread(caught: &[i32]) -> std::io::Result<()> {
    let (mut woken, wake) = UnixStream::pair()?;
    let fd = wake.as_raw_fd();
    let (answer, answers) = std::sync::mpsc::channel();
    // Before the handlers: with no thread to run `end_by`, a caught signal would be lost.
    std::thread::Builder::new()
        .name("signals".into())
        .spawn(move || {
            let mut byte = [0];
            while woken.read_exact(&mut byte).is_ok() {
                match ENDING.load(Ordering::SeqCst) {
                    0 if byte == ASK => drop(answer.send(())),
                    // From the handler in a child between its fork and its exec, which has this
                    // pipe.
                    0 => {}
                    signal => end_by(i32::try_from(signal).unwrap_or(libc::SIGTERM)),
                }
            }
        })?;
    let _ = SIGNAL_THREAD.set(Mutex::new((wake, answers)));
    for &signal in caught {
        let number = usize::try_from(signal).unwrap_or_default();
        // One action: with two, a signal between their registrations would set `ENDING` and wake no
        // one, and every wait would park for good. The pipe keeps the byte until the thread reads.
        let action = move || {
            // In this order, so the thread that this wakes finds the signal.
            ENDING.store(number, Ordering::SeqCst);
            // SAFETY: a handler may make this system call. `SIGNAL_THREAD` keeps `fd` open.
            unsafe { libc::send(fd, b"X".as_ptr().cast(), 1, libc::MSG_DONTWAIT) };
        };
        // SAFETY: the action only stores to an atomic and makes that system call.
        unsafe { signal_hook::low_level::register(signal, action) }?;
        #[cfg(test)]
        tests::raise_once_caught(signal);
    }
    Ok(())
}

// What scratchsmith passes on to its children before it ends by it: an interrupt, a kill, a
// closed terminal or a dropped ssh session, and a quit.
const FORWARDED: [i32; 4] = [
    signal_hook::consts::SIGINT,
    signal_hook::consts::SIGTERM,
    signal_hook::consts::SIGHUP,
    signal_hook::consts::SIGQUIT,
];

// Without the handler, a signal ends scratchsmith as it did with none, and the parent-death
// signal ends the child alone.
fn no_handler(e: &std::io::Error) {
    crate::stderr::line(format_args!(
        "warning: scratchsmith cannot pass SIGINT, SIGTERM, SIGHUP or SIGQUIT on to its tools \
         and hooks: {e}"
    ));
}

fn ignored(signal: i32) -> bool {
    let mut old = std::mem::MaybeUninit::<libc::sigaction>::zeroed();
    // SAFETY: with no new action, sigaction only writes the current one into `old`.
    let read = unsafe { libc::sigaction(signal, std::ptr::null(), old.as_mut_ptr()) };
    // SAFETY: zeroed is a valid sigaction, and a successful call filled it.
    read == 0 && unsafe { old.assume_init() }.sa_sigaction == libc::SIG_IGN
}

// The commands of the `AtSignal`s that are held.
static AT_SIGNAL: Mutex<Vec<Vec<String>>> = Mutex::new(Vec::new());
// How long `end_by` waits for each. Longer than `GRACE`, for a busy engine.
const AT_SIGNAL_LIMIT: Duration = Duration::from_secs(10);

fn at_signal() -> MutexGuard<'static, Vec<Vec<String>>> {
    AT_SIGNAL.lock().unwrap_or_else(PoisonError::into_inner)
}

/// While held, a signal that ends scratchsmith also runs this command, after the children ended,
/// until it prints something. For what no signal to a child can end: a smoke run's container
/// and the second name of its image belong to the engine.
pub(crate) struct AtSignal(Vec<String>);

impl AtSignal {
    /// `command` is the program and its arguments. A thread of its own starts it, because its exec can
    /// hang. That thread ends at once, so the command must get no parent-death signal.
    pub(crate) fn new(command: Vec<String>) -> Self {
        at_signal().push(command.clone());
        Self(command)
    }
}

impl Drop for AtSignal {
    fn drop(&mut self) {
        at_signal().retain(|command| *command != self.0);
        // `end_by` may still run the command. Do not go on: scratchsmith could exit by a code of
        // its own before the signal ends it.
        if ending() {
            park();
        }
    }
}

// Run `command` until it prints something, as `rm -f` does when it removed the container. Docker's
// daemon can still make the container after its CLI has ended, so an `rm -f` that found none runs
// again, for `GRACE` at most.
fn run_at_signal(command: &[String]) {
    let start = Instant::now();
    while !printed(command, start + AT_SIGNAL_LIMIT) && start.elapsed() < GRACE {
        std::thread::sleep(Duration::from_millis(50));
    }
}

// Whether `command` printed to its standard output. In a group of its own, so a second Ctrl-C
// does not stop it. Past `until` it runs on alone.
fn printed(command: &[String], until: Instant) -> bool {
    let Some((program, args)) = command.split_first() else {
        return true;
    };
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0);
    let Some(starting) = Starting::new() else {
        return true;
    };
    starting.follow(&mut command);
    // On a thread, because the exec can hang.
    let (give, child) = std::sync::mpsc::channel();
    let _ = std::thread::Builder::new().spawn(move || give.send(command.spawn()));
    // A program that cannot start would not start again either.
    let mut child = match child.recv_timeout(GRACE) {
        Ok(Ok(child)) => child,
        Ok(Err(_)) => return true,
        Err(_) => {
            starting.stop();
            starting.kill();
            return true;
        }
    };
    while Instant::now() < until && matches!(child.try_wait(), Ok(None)) {
        std::thread::sleep(Duration::from_millis(20));
    }
    // Not a read, which would block while another process holds the pipe open.
    let out = child.stdout.as_ref();
    out.is_some_and(|out| rustix::io::ioctl_fionread(out).is_ok_and(|n| n > 0))
}

// The directories of the `DirAtSignal`s that are held.
static DIRS: Mutex<Vec<std::path::PathBuf>> = Mutex::new(Vec::new());

fn dirs() -> MutexGuard<'static, Vec<std::path::PathBuf>> {
    DIRS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A temporary directory that a signal which ends scratchsmith removes too, after the children
/// ended. For one that can be large: the copy of a root's package database, a new rpm database, the
/// copy of a release file for cosign, the program of `pack go` or `pack github`, and the download and
/// the root of an image pull.
#[derive(Debug)]
pub(crate) struct DirAtSignal(crate::tempdir::PrivateDir);

impl DirAtSignal {
    /// `make` runs under the lock, so no signal can miss the directory.
    pub(crate) fn new(
        make: impl FnOnce() -> std::io::Result<crate::tempdir::PrivateDir>,
    ) -> std::io::Result<Self> {
        install_handler();
        let mut dirs = dirs();
        if ending() {
            drop(dirs);
            park();
        }
        let dir = make()?;
        dirs.push(dir.path().to_path_buf());
        Ok(Self(dir))
    }

    pub(crate) fn path(&self) -> &std::path::Path {
        self.0.path()
    }
}

impl Drop for DirAtSignal {
    fn drop(&mut self) {
        let mut dirs = dirs();
        // Under the lock, so a signal finds it listed or gone.
        let _ = crate::tempdir::remove(self.path());
        dirs.retain(|dir| dir != self.path());
        drop(dirs);
        // As in `AtSignal`.
        if ending() {
            park();
        }
    }
}

// Again for a while for those that fail: a thread of scratchsmith, or a child that is still ending,
// can make a file in one meanwhile. Each gets a try first, so one that cannot go does not keep the rest.
fn remove_at_signal(mut dirs: Vec<std::path::PathBuf>) {
    let until = Instant::now() + GRACE;
    loop {
        dirs.retain(|dir| {
            crate::tempdir::remove(dir).is_err_and(|e| e.kind() != std::io::ErrorKind::NotFound)
        });
        if dirs.is_empty() || Instant::now() >= until {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

// Remove what is in `DIRS`, once `children` are dead: a SIGKILL takes a moment, and one that still
// runs, such as a build, could make its directory again. On a thread, lock included, so a file system
// that hangs or a large tree cannot hold up the signal for more than `GRACE`. Half of it at most is for
// the children, because an orphan that nobody reaps holds its group.
fn remove_dirs(children: Vec<rustix::process::Pid>) {
    let (done, removed) = std::sync::mpsc::channel::<()>();
    let started = std::thread::Builder::new().spawn(move || {
        let left = dirs().clone();
        let until = Instant::now() + GRACE / 2;
        while !left.is_empty() && Instant::now() < until && children.iter().any(|&pid| alive(pid)) {
            std::thread::sleep(Duration::from_millis(5));
        }
        remove_at_signal(left);
        drop(done);
    });
    if started.is_ok() {
        let _ = removed.recv_timeout(GRACE);
    }
}

// Pass `signal` on to each watched child and its group, give them `GRACE` to end, kill what is
// left, remove the `DirAtSignal`s, write out the rest of what a `Relay` and the filters of GitHub
// Actions hold, for `GRACE` at most in all, run the `AtSignal` commands, then end scratchsmith by
// `signal`, so the exit status is the one it had with no handler.
fn end_by(signal: i32) -> ! {
    let starting = starting();
    if let Some(starting) = starting {
        starting.stop();
    }
    let forward =
        rustix::process::Signal::from_named_raw(signal).unwrap_or(rustix::process::Signal::TERM);
    // A child that leads no group shares scratchsmith's, so a terminal already sent it its
    // Ctrl-C or Ctrl-\. A second one can read as a force-quit.
    let alone = matches!(
        forward,
        rustix::process::Signal::TERM | rustix::process::Signal::HUP
    );
    let until = Instant::now() + GRACE;
    let mut signalled = Vec::new();
    loop {
        // Before the look at the list, which has the child of a spawn that is done. No other
        // spawn starts one now.
        let spawning = matches!(SPAWN.try_lock(), Err(TryLockError::WouldBlock));
        let children = watched().clone();
        for pid in children {
            if !signalled.contains(&pid) {
                send(pid, forward, alone);
                signalled.push(pid);
            }
        }
        if Instant::now() >= until || !(spawning || signalled.iter().any(|&pid| alive(pid))) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let children = watched();
    // An exec that still hangs. A signal before this one would be lost: until its exec, the child
    // has scratchsmith's handlers. It has no database open yet, so the kill leaves no stale lock.
    if let Some(starting) = starting {
        starting.kill();
    }
    // Or an exec that ended since the last look, 20 ms ago at most. Its program gets only the SIGKILL.
    for &pid in children.iter() {
        if !signalled.contains(&pid) {
            signalled.push(pid);
        }
    }
    drop(children);
    for &pid in signalled.iter().filter(|&&pid| alive(pid)) {
        send(pid, rustix::process::Signal::KILL, true);
    }
    remove_dirs(signalled);
    let until = Instant::now() + GRACE;
    drain_relays(until);
    crate::actions::drain_filters(until);
    let commands = at_signal().clone();
    // The newest first, as drops run: a smoke run's container goes before its image.
    for command in commands.iter().rev() {
        run_at_signal(command);
    }
    // SAFETY: plain system calls on a local signal set: restore the default action, unblock the
    // signal and send it to this thread.
    unsafe {
        libc::signal(signal, libc::SIG_DFL);
        let mut set = std::mem::zeroed::<libc::sigset_t>();
        libc::sigemptyset(&raw mut set);
        libc::sigaddset(&raw mut set, signal);
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &raw const set, std::ptr::null_mut());
        libc::raise(signal);
    }
    // Still here: as PID 1 of a pid namespace (a container with no init) the kernel drops a
    // signal left to its default action, so exit with the code a shell gives that signal.
    std::process::exit(128 + signal)
}

// To the child's group, or with `alone` to the child alone when it leads none (a terminal
// tool, or the engine's CLI in a smoke run).
// The child alone is signalled only while still watched, that is not yet reaped.
fn send(pid: rustix::process::Pid, signal: rustix::process::Signal, alone: bool) {
    if rustix::process::kill_process_group(pid, signal).is_err() && alone {
        let watched = watched();
        if watched.contains(&pid) {
            let _ = rustix::process::kill_process(pid, signal);
        }
    }
}

fn alive(pid: rustix::process::Pid) -> bool {
    if watched().contains(&pid) {
        return true;
    }
    // Nothing waits for the child any more, so what `waitpgid` finds in its group is an orphan
    // that scratchsmith adopted, as PID 1 or a subreaper. Ended and unreaped, one would hold the
    // group for the whole grace.
    while let Ok(Some(_)) = rustix::process::waitpgid(pid, rustix::process::WaitOptions::NOHANG) {}
    rustix::process::test_kill_process_group(pid).is_ok()
}

/// Before scratchsmith reports its own result, or goes on after a child: if a signal is ending it,
/// leave the exit to the signal (TASK-1181). A terminal's Ctrl-C also ends the tools in
/// scratchsmith's process group, watched or not, and such a failed tool must not become an exit 1.
///
/// The kernel gives a signal to the main thread, if that thread takes signals. During a spawn it
/// does not, so the signal thread can get it and still be on its way to the handler. An answer from
/// that thread means that any handler on it has ended. Blocking the signals there instead would
/// leave none to take a Ctrl-C while a spawn hangs.
pub fn leave_exit_to_signal() {
    if let Some(thread) = SIGNAL_THREAD.get() {
        let mut thread = thread.lock().unwrap_or_else(PoisonError::into_inner);
        if thread.0.write_all(&ASK).is_ok() {
            // No answer while `end_by` runs.
            let _ = thread.1.recv();
        }
    }
    // For a signal that came after the answer, or an ask that failed.
    if ending() {
        park();
    }
}

/// A thread that reads a tool's pipe and can be left behind. No one waits for it then, so
/// `leave_exit_to_signal` could miss a handler on it, and it takes no signals.
pub(crate) fn spawn_reader<T: Send + 'static>(
    read: impl FnOnce() -> T + Send + 'static,
) -> std::thread::JoinHandle<T> {
    std::thread::spawn(move || {
        take_no_signals();
        read()
    })
}

/// Keep the signals that scratchsmith catches off this thread, as for [`spawn_reader`]. Never on a
/// thread that starts a tool, which would inherit this.
pub(crate) fn take_no_signals() {
    // SAFETY: plain system calls on a local signal set.
    unsafe {
        let mut set = std::mem::zeroed::<libc::sigset_t>();
        libc::sigemptyset(&raw mut set);
        for signal in FORWARDED {
            libc::sigaddset(&raw mut set, signal);
        }
        libc::pthread_sigmask(libc::SIG_BLOCK, &raw const set, std::ptr::null_mut());
    }
}

// Wait for `end_by` to end the process.
fn park() -> ! {
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}

/// Kill the process group that `child` leads, by `own_group` or by `process_group(0)`
/// (`rpm.rs`'s rpmdb on the host's own database, which has no parent-death SIGKILL). The group's
/// id is the child's pid. Call it only while `child` is unreaped, a zombie included: after the reap that pid is free,
/// and the kernel can give it to another process group. A group already gone is fine.
pub(crate) fn kill_group(child: &std::process::Child) {
    let pid = rustix::process::Pid::from_child(child);
    let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
}

pub(crate) fn limit_text(limit: Duration) -> String {
    let secs = limit.as_secs();
    match (secs / 60, secs % 60) {
        (1, 0) => "1 minute".into(),
        (m, 0) if m > 0 => format!("{m} minutes"),
        _ if secs == 1 => "1 second".into(),
        _ => format!("{secs} seconds"),
    }
}

/// How much of a child's stderr scratchsmith returns: the last 64 KiB (more of dpkg-query's, in
/// `packages::tool`). While it reads, it holds about twice that per pipe. A tool, or a packed
/// binary in a smoke run, can print without end, and only the tail is quoted.
pub(crate) const STDERR_KEPT: usize = 64 * 1024;

/// Read `pipe` to its end, keeping only its last `max` bytes.
pub(crate) fn read_tail(pipe: impl std::io::Read, max: usize) -> Vec<u8> {
    let kept = Mutex::new(Vec::new());
    read_tail_into(pipe, max, &kept);
    kept.into_inner().unwrap_or_else(PoisonError::into_inner)
}

/// `read_tail` into `kept`, so another thread can take what was read so far while the pipe
/// is still open. Until the end, `kept` can hold up to `2 * max` bytes: keep its last `max`.
pub(crate) fn read_tail_into(mut pipe: impl std::io::Read, max: usize, kept: &Mutex<Vec<u8>>) {
    let mut chunk = [0u8; 8192];
    let lock = || kept.lock().unwrap_or_else(PoisonError::into_inner);
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let mut kept = lock();
                kept.extend_from_slice(&chunk[..n]);
                // Trim in steps, so a long stream is not shifted on every read.
                if kept.len() > max.saturating_mul(2) {
                    let cut = kept.len() - max;
                    kept.drain(..cut);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    let mut kept = lock();
    if kept.len() > max {
        let cut = kept.len() - max;
        kept.drain(..cut);
    }
}

/// The most lines of a child's output that an error quotes, and the most bytes of each.
pub(crate) const QUOTED_LINES: usize = 20;
const QUOTED_LINE_MAX: usize = 512;

/// What a child tool wrote, for an error line, after a `:`. Its words come from the tool, or
/// through it from a registry, an image or a packed binary, so each line is escaped when it
/// holds a character that breaks or reorders a line, and cut at a fixed length. One line
/// stays on the error's own line. More go on lines of their own, each behind `  | `, so none
/// can pass for a line of scratchsmith's own or start with `::`, and only the last `lines`
/// of them are kept. Public for the `workflow_commands` fuzz target.
#[doc(hidden)]
#[must_use]
pub fn quote_output(raw: &[u8], lines: usize) -> String {
    let text = String::from_utf8_lossy(raw);
    let all: Vec<&str> = text.trim().lines().collect();
    let kept = &all[all.len().saturating_sub(lines)..];
    let shown: Vec<String> = kept.iter().map(|line| quote_line(line)).collect();
    match shown.as_slice() {
        [] => " (no messages)".to_string(),
        [one] if all.len() == 1 => format!(" {one}"),
        _ => {
            let mut out = String::new();
            if all.len() > kept.len() {
                let earlier = all.len() - kept.len();
                let _ = write!(out, "\n  | …({earlier} earlier lines)");
            }
            for line in shown {
                out.push_str("\n  | ");
                out.push_str(&line);
            }
            out
        }
    }
}

/// `quote_output` for output that the user has to see as it comes, such as a Go build's, or
/// cosign's login URL and its prompt without a line end. Each line goes behind `  | `, and only a
/// character that breaks or reorders a line is escaped, a carriage return too. A tab stays: it can
/// do neither. No text is left out, but a line past `LIVE_LINE_MAX` goes on behind a new bar.
/// Public for the `workflow_commands` fuzz target.
///
/// It cannot see the line break that a terminal echoes when the user answers a prompt. So it depends
/// on the tool to end the prompt's line itself, as cosign does after its code prompt.
#[doc(hidden)]
#[derive(Debug, Default)]
pub struct LiveQuote {
    // The start of a UTF-8 character whose other bytes have not come.
    held: Vec<u8>,
    // The bytes of the open line so far, its `  | ` too. 0 at the start of a line.
    line: usize,
}

/// The most bytes in a line of [`LiveQuote`]. The filter of GitHub Actions ends a line longer than
/// `LONGEST_LINE`, and the rest would show without a bar. It counts after its own rewrite, which
/// makes 8 bytes of the 3 in `##[`. A `::` grows more, but only at the start of a line, where the
/// bar is. Public for the fuzz target.
#[doc(hidden)]
pub const LIVE_LINE_MAX: usize = crate::actions::LONGEST_LINE / 3;

impl LiveQuote {
    /// The quote of the next `bytes`, in chunks of any size.
    pub fn feed(&mut self, bytes: &[u8]) -> String {
        let mut out = String::new();
        self.held.extend_from_slice(bytes);
        let text = std::mem::take(&mut self.held);
        let mut chunks = text.utf8_chunks().peekable();
        while let Some(chunk) = chunks.next() {
            for c in chunk.valid().chars() {
                self.show(c, &mut out);
            }
            let bad = chunk.invalid();
            let cut_short = std::str::from_utf8(bad).is_err_and(|e| e.error_len().is_none());
            if cut_short && chunks.peek().is_none() {
                self.held = bad.to_vec();
            } else if !bad.is_empty() {
                self.show(char::REPLACEMENT_CHARACTER, &mut out);
            }
        }
        out
    }

    /// The end of the output, which also ends an open line.
    pub fn finish(&mut self) -> String {
        let mut out = String::new();
        if !std::mem::take(&mut self.held).is_empty() {
            self.show(char::REPLACEMENT_CHARACTER, &mut out);
        }
        if self.line > 0 {
            self.show('\n', &mut out);
        }
        out
    }

    fn show(&mut self, c: char, out: &mut String) {
        let mut utf8 = [0; 4];
        let raw = c.encode_utf8(&mut utf8);
        if crate::display::breaks_a_line(c) && !matches!(c, '\n' | '\t') {
            self.put(&crate::display::escape_for_display(raw), out);
        } else {
            self.put(raw, out);
        }
    }

    fn put(&mut self, shown: &str, out: &mut String) {
        const BAR: &str = "  | ";
        if shown != "\n" && self.line + shown.len() > LIVE_LINE_MAX {
            out.push('\n');
            self.line = 0;
        }
        if self.line == 0 {
            out.push_str(BAR);
            self.line = BAR.len();
        }
        out.push_str(shown);
        self.line = if shown == "\n" {
            0
        } else {
            self.line + shown.len()
        };
    }
}

/// The argument bytes one exec may carry: half of what `ARG_MAX` leaves after this process's
/// environment, which the child inherits. The kernel refuses an exec past `ARG_MAX` (E2BIG).
pub(crate) fn exec_args_budget() -> usize {
    // The kernel's limit is a quarter of the stack limit, never under 128 KiB or over 6 MiB.
    // Not `sysconf(_SC_ARG_MAX)`: musl's is always 128 KiB, so in the release binary a larger
    // environment left a budget of 0 and one exec per argument.
    let stack = rustix::process::getrlimit(rustix::process::Resource::Stack).current;
    let arg_max = (stack.unwrap_or(u64::MAX) / 4).clamp(128 << 10, 6 << 20) as usize;
    arg_max.saturating_sub(env_bytes()) / 2
}

// The environment's exec size: `KEY=VALUE`, its NUL and its pointer per variable.
fn env_bytes() -> usize {
    std::env::vars_os()
        .map(|(k, v)| k.len() + v.len() + 2 + std::mem::size_of::<usize>())
        .sum()
}

/// `args` in order, in runs that each take at most `budget` bytes to exec: each argument's
/// bytes, its NUL and its pointer. An argument over the budget alone still gets a run.
pub(crate) fn exec_runs<T: AsRef<std::ffi::OsStr>>(args: &[T], budget: usize) -> Vec<&[T]> {
    let mut runs = Vec::new();
    let (mut start, mut used) = (0, 0);
    for (i, arg) in args.iter().enumerate() {
        let size = arg.as_ref().len() + 1 + std::mem::size_of::<usize>();
        if i > start && used + size > budget {
            runs.push(&args[start..i]);
            (start, used) = (i, 0);
        }
        used += size;
    }
    if start < args.len() {
        runs.push(&args[start..]);
    }
    runs
}

fn quote_line(line: &str) -> String {
    let mut end = line.len().min(QUOTED_LINE_MAX);
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    let shown = crate::display::escape_if_line_breaking(&line[..end]).into_owned();
    match line.len() - end {
        0 => shown,
        cut => format!("{shown}…(+{cut} bytes)"),
    }
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn a_long_argument_list_is_split_into_runs_that_each_fit() {
        let args = ["/a", "/bb", "/ccc", "/dddd"];
        let size = |run: &[&str]| -> usize {
            run.iter()
                .map(|a| a.len() + 1 + std::mem::size_of::<usize>())
                .sum()
        };
        let budget = size(&args[..2]);
        let runs = exec_runs(&args, budget);
        assert_eq!(runs, [&args[..2], &args[2..3], &args[3..]]);
        assert!(runs.iter().all(|run| size(run) <= budget), "{runs:?}");
        // One argument over the budget still runs, alone; no argument runs nothing.
        assert_eq!(exec_runs(&args[3..], 1), [&args[3..]]);
        assert_eq!(exec_runs::<&str>(&[], budget), [] as [&[&str]; 0]);
        // A list that fits is one run.
        assert_eq!(exec_runs(&args, size(&args)), [&args[..]]);
    }

    /// The kernel's exec limit, from the stack limit that /proc shows. Not from sysconf: musl's
    /// says 128 KiB whatever the limit is.
    pub(crate) fn exec_limit() -> usize {
        let limits = std::fs::read_to_string("/proc/self/limits").unwrap();
        let line = limits.lines().find(|l| l.starts_with("Max stack size"));
        let soft = line.unwrap().split_whitespace().nth(3).unwrap();
        let stack = soft.parse().unwrap_or(u64::MAX); // "unlimited"
        (stack / 4).clamp(128 << 10, 6 << 20) as usize
    }

    #[test]
    fn the_exec_budget_leaves_room_for_the_environment_and_more() {
        let arg_max = exec_limit();
        let (budget, env) = (exec_args_budget(), env_bytes());
        assert!(env > 0);
        assert!(2 * budget + env <= arg_max, "{budget} + {env} of {arg_max}");
        // At the usual 2 MiB a pack's file list, about 100 bytes a path, fits one call
        // well past 600 paths.
        if arg_max >= 2 << 20 && env < 64 << 10 {
            assert!(budget > 900 << 10, "{budget}");
        }
    }

    // A reader that gives each of its reads in turn: bytes, or an error of that kind.
    struct Reads(std::collections::VecDeque<std::result::Result<Vec<u8>, std::io::ErrorKind>>);

    impl std::io::Read for Reads {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            match self.0.pop_front() {
                None => Ok(0),
                Some(Err(kind)) => Err(kind.into()),
                Some(Ok(bytes)) => {
                    buf[..bytes.len()].copy_from_slice(&bytes);
                    Ok(bytes.len())
                }
            }
        }
    }

    #[test]
    fn a_live_quote_shows_each_part_at_once_and_breaks_no_short_line() {
        let quote = |parts: &[&[u8]]| {
            let mut quote = LiveQuote::default();
            let mut shown: Vec<String> = parts.iter().map(|part| quote.feed(part)).collect();
            shown.push(quote.finish());
            shown
        };
        // A prompt without a line end comes out at once, and the end of the output ends its line.
        assert_eq!(
            quote(&[b"Go to:\n\n\t https://x/?a=1&b='2'\nEnter code: ", b"ok"]),
            [
                "  | Go to:\n  | \n  | \t https://x/?a=1&b='2'\n  | Enter code: ",
                "ok",
                "\n"
            ]
        );
        assert_eq!(quote(&[b""]), ["", ""]);
        let text = "tlog \u{e9}\u{20ac}\u{1f600}: 1\r\n\x1b[2J\u{9b}2J\u{202e}\nerror: x\n::error::y\rwarning: z"
            .as_bytes();
        let text = [text, b"\x9b\xe2\x82 \xf0\x9f"].concat();
        let whole = "  | tlog \u{e9}\u{20ac}\u{1f600}: 1\\r\n  | \\u{1b}[2J\\u{9b}2J\\u{202e}\n  | error: x\n  | \
                     ::error::y\\rwarning: z\u{fffd}\u{fffd} \u{fffd}\n";
        for size in 1..=text.len() {
            let parts: Vec<&[u8]> = text.chunks(size).collect();
            assert_eq!(quote(&parts).concat(), whole, "in parts of {size}");
        }
    }

    #[test]
    fn a_live_quote_puts_each_part_of_a_long_line_behind_the_bar() {
        let quote = |text: &str, size: usize| {
            let mut quote = LiveQuote::default();
            let mut shown: String = text
                .as_bytes()
                .chunks(size)
                .map(|p| quote.feed(p))
                .collect();
            shown.push_str(&quote.finish());
            shown
        };
        // A line that just fits stays whole, and one more byte goes behind a bar of its own.
        let fits = "a".repeat(LIVE_LINE_MAX - 4);
        assert_eq!(quote(&fits, 8192), format!("  | {fits}\n"));
        assert_eq!(
            quote(&format!("{fits}\nb"), 8192),
            format!("  | {fits}\n  | b\n")
        );
        assert_eq!(
            quote(&format!("{fits}b"), 8192),
            format!("  | {fits}\n  | b\n")
        );
        // The filter's rewrite makes `##[` longer, and an escape does the same here.
        for part in ["a", "##[", "\u{202e}", "\u{20ac}"] {
            let text = part.repeat(2 * crate::actions::LONGEST_LINE);
            let shown = quote(&text, 8191);
            assert_eq!(shown, quote(&text, 1));
            let filtered = String::from_utf8(crate::actions::neutralise(shown.as_bytes())).unwrap();
            for line in filtered.lines() {
                assert!(line.starts_with("  | "), "{part:?}");
                assert!(line.len() <= crate::actions::LONGEST_LINE, "{part:?}");
            }
        }
    }

    // TASK-427 (criterion 1): read_tail keeps exactly the last `max` bytes at twice `max` and
    // one byte past it, all of a shorter input, and with a `max` of 0 nothing.
    #[test]
    fn read_tail_keeps_exactly_the_last_max_bytes() {
        let max = 100;
        for len in [max, 2 * max, 2 * max + 1, 3 * max + 7] {
            let data: Vec<u8> = (0..251).cycle().take(len).collect();
            let reads = data.chunks(30).map(|c| Ok(c.to_vec())).collect();
            assert_eq!(
                read_tail(Reads(reads), max),
                data[len - max..],
                "{len} bytes"
            );
        }
        assert_eq!(read_tail(&b"some output"[..], max), b"some output");
        assert_eq!(read_tail(&b"some output"[..], 0), b"");
        // A plain reader fills the whole read buffer, so one read is longer than `max`.
        let big: Vec<u8> = (0..251).cycle().take(100_000).collect();
        assert_eq!(read_tail(&big[..], 1000), big[big.len() - 1000..]);
    }

    // TASK-427: a read cut short by a signal is tried again, and any other error ends the
    // stream with what was read before it.
    #[test]
    fn read_tail_retries_an_interrupted_read_only() {
        use std::io::ErrorKind;
        let reads = |kind| Reads([Ok(b"a".to_vec()), Err(kind), Ok(b"b".to_vec())].into());
        assert_eq!(read_tail(reads(ErrorKind::Interrupted), 10), b"ab");
        assert_eq!(read_tail(reads(ErrorKind::Other), 10), b"a");
    }

    // TASK-427: one line in all stays on the error's line, and one kept line out of more goes
    // on a line of its own after the count of the earlier ones.
    #[test]
    fn quote_output_keeps_one_line_inline_only_when_it_is_all() {
        assert_eq!(quote_output(b"only", 1), " only");
        assert_eq!(
            quote_output(b"first\nlast", 1),
            "\n  | …(1 earlier lines)\n  | last"
        );
    }

    // TASK-427 (criterion 2): a line cut at QUOTED_LINE_MAX inside a multi-byte character ends
    // before that character.
    #[test]
    fn quote_line_cuts_before_a_character_across_the_limit() {
        let line = format!("{}é and more", "a".repeat(QUOTED_LINE_MAX - 1));
        let cut = line.len() - (QUOTED_LINE_MAX - 1);
        assert_eq!(
            quote_line(&line),
            format!("{}…(+{cut} bytes)", "a".repeat(QUOTED_LINE_MAX - 1))
        );
    }

    #[test]
    fn a_limit_too_large_for_a_deadline_runs_with_none() {
        let ok = run_streaming(
            &mut Command::new("true"),
            "true",
            "",
            Duration::MAX,
            Output::Step,
        );
        assert!(ok.unwrap().success());
    }

    #[test]
    fn returns_the_exit_status() {
        let ok = run_streaming(
            Command::new("true").arg("x"),
            "true",
            "",
            Duration::from_secs(30),
            Output::Step,
        );
        assert!(ok.unwrap().success());
        let fail = run_streaming(
            &mut Command::new("false"),
            "false",
            "",
            Duration::from_secs(30),
            Output::Step,
        );
        assert_eq!(fail.unwrap().code(), Some(1));
    }

    #[test]
    fn a_missing_program_names_it_and_the_hint() {
        let err = run_streaming(
            &mut Command::new("scratchsmith-no-such-program"),
            "the tool",
            "install it",
            Duration::from_secs(5),
            Output::Step,
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "the tool not found, or its #! interpreter is missing; install it"
        );
    }

    #[test]
    fn the_limit_kills_the_whole_group() {
        for output in [Output::Hook, Output::Step] {
            // The shell starts a grandchild that would outlive a kill of the shell alone. It
            // writes its pid first, so the test can check that it is gone.
            let dir = tempfile::tempdir().unwrap();
            let pidfile = dir.path().join("pid");
            let script = format!("sleep 30 & echo $! > {}; wait", pidfile.display());
            let started = Instant::now();
            let err = run_streaming(
                Command::new("sh").args(["-c", &script]),
                "the step",
                "",
                Duration::from_secs(1),
                output,
            )
            .unwrap_err();
            assert!(started.elapsed() < Duration::from_secs(20), "{output:?}");
            assert_eq!(
                err.to_string(),
                "the step did not finish within 1 second, so scratchsmith stopped it and every \
                 process in its process group"
            );
            let pid: i32 = std::fs::read_to_string(&pidfile)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            assert!(
                crate::test_support::ended(pid),
                "{output:?}: the grandchild {pid} is still running"
            );
        }
    }

    // A process that a step left running holds the step's pipe, and scratchsmith goes on.
    #[test]
    fn a_process_left_running_does_not_hold_up_a_step() {
        let started = Instant::now();
        let status = run_streaming(
            Command::new("sh").args(["-c", "sleep 20 &"]),
            "the step",
            "",
            Duration::from_secs(60),
            Output::Step,
        );
        assert!(status.unwrap().success());
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn the_output_of_an_ended_step_is_copied_whole() {
        // Also to a non-blocking stderr whose reader is slow.
        for non_blocking in [false, true] {
            let (reader, mut writer) = std::io::pipe().unwrap();
            rustix::io::ioctl_fionbio(&reader, true).unwrap();
            let (mut stderr, mut to, page) = crate::test_support::one_page_pipe();
            rustix::io::ioctl_fionbio(&to, non_blocking).unwrap();
            // In two pages, which every pipe holds.
            let text: Vec<u8> = (0..251).cycle().take(page + page / 2).collect();
            std::io::Write::write_all(&mut writer, &text).unwrap();
            let copy = std::thread::spawn(move || {
                copy_step_output(reader, &AtomicBool::new(true), |bytes| {
                    write_waiting(&mut to, bytes);
                });
            });
            std::thread::sleep(Duration::from_millis(100));
            let mut copied = Vec::new();
            std::io::Read::read_to_end(&mut stderr, &mut copied).unwrap();
            copy.join().unwrap();
            assert!(copied == text, "{non_blocking}: {} bytes", copied.len());
            // The step's pipe had no end: this writer still held it.
            drop(writer);
        }
    }

    #[test]
    fn a_zombie_and_a_reaped_task_count_as_ended() {
        // TASK-569: under load a killed grandchild read Z, then X a moment later, and `ended`
        // reported it still running.
        use crate::test_support::{dead, settles};
        assert!(dead("42 (sleep) Z 1 42 42 0 -1"));
        assert!(dead("42 (sleep) X 1 42 42 0 -1"));
        assert!(dead("42 (sleep) x 1 42 42 0 -1"));
        assert!(!dead("42 (sleep) R 1 42 42 0 -1"));
        assert!(!dead("42 (a) Z b) S 1 42 42 0 -1"));
        assert!(!dead("garbage"));
        // The poll that sees it gone is the answer, whatever a later look would show.
        let mut polls = [false, true, false].into_iter();
        assert!(settles(|| polls.next().unwrap(), Duration::from_secs(10)));
        assert_eq!(polls.next(), Some(false));
        let started = Instant::now();
        assert!(!settles(|| false, Duration::from_millis(120)));
        assert!(started.elapsed() >= Duration::from_millis(120));
    }

    #[test]
    fn only_a_missing_task_reads_as_gone() {
        use crate::test_support::stat_gone;
        use std::io::{Error, ErrorKind};
        assert!(!stat_gone(Ok(b"42 (sl\xffp) R 1".to_vec())));
        assert!(stat_gone(Ok(b"42 (sl\xffp) Z 1".to_vec())));
        assert!(stat_gone(Ok(b"42 (sleep) X 1".to_vec())));
        assert!(stat_gone(Err(ErrorKind::NotFound.into())));
        assert!(stat_gone(Err(Error::from_raw_os_error(libc::ESRCH))));
        let other =
            std::panic::catch_unwind(|| stat_gone(Err(Error::from_raw_os_error(libc::EMFILE))));
        let text = other.unwrap_err().downcast::<String>().unwrap();
        assert!(
            text.starts_with("cannot read a process's state: "),
            "{text}"
        );
    }

    #[test]
    fn limit_text_reads_naturally() {
        assert_eq!(limit_text(Duration::from_mins(30)), "30 minutes");
        assert_eq!(limit_text(Duration::from_secs(60)), "1 minute");
        assert_eq!(limit_text(Duration::from_secs(1)), "1 second");
        assert_eq!(limit_text(Duration::from_secs(90)), "90 seconds");
    }
    #[test]
    fn quoted_output_cannot_forge_a_line_and_is_bounded() {
        // TASK-333, TASK-354, TASK-378 (F20, F58, F82): a child's stderr in an error line.
        assert_eq!(quote_output(b"  one line\n", 10), " one line");
        assert_eq!(quote_output(b"", 10), " (no messages)");
        // Each line stays on its own line behind a prefix, and one that hides a CR, an
        // escape or a bidi override is escaped whole.
        let got = quote_output(
            b"error: a\n::error::forged\nx\ry\x1b[2J\n\xe2\x80\xaedone",
            10,
        );
        assert_eq!(
            got,
            "\n  | error: a\n  | ::error::forged\n  | x\\ry\\u{1b}[2J\n  | \\u{202e}done"
        );
        for line in got.lines().skip(1) {
            assert!(line.starts_with("  | "), "{line}");
        }
        // Only the last lines, and a long line is cut.
        let many = (1..=30).fold(String::new(), |mut many, i| {
            writeln!(many, "line {i}").unwrap();
            many
        });
        let got = quote_output(many.as_bytes(), 3);
        assert_eq!(
            got,
            "\n  | …(27 earlier lines)\n  | line 28\n  | line 29\n  | line 30"
        );
        let long = "é".repeat(600);
        let got = quote_output(long.as_bytes(), 3);
        assert!(got.len() < 600, "{}", got.len());
        assert!(got.ends_with("…(+688 bytes)"), "{got}");
    }

    // TASK-556. Set to a directory, this makes a test the stand-in for scratchsmith of
    // `stand_in_ends_by`.
    pub(crate) const STAND_IN: &str = "SCRATCHSMITH_INTERRUPT_STAND_IN";

    /// The arguments for `sh` as a stand-in's tool, given `STAND_IN`'s directory. The tool
    /// starts a grandchild and writes both pids. On SIGTERM or SIGINT it records that it ran
    /// its handler, and the grandchild records a SIGINT. The grandchild writes `ready` once its
    /// handler is set: before that, a SIGINT is lost or ends it unrecorded (TASK-630).
    pub(crate) fn tool_args(dir: &std::path::Path) -> Vec<std::ffi::OsString> {
        // A shell starts a background job with SIGINT ignored, and a shell cannot trap a signal
        // ignored at its start, so `env` gives the grandchild back the default action.
        let script = r#"trap 'echo > "$3"; exit 0' TERM; trap 'echo > "$4"; exit 0' INT
            env --default-signal=INT sh -c 'trap "echo > \"$0\"; exit 0" INT
                echo $$ > "$1"; while :; do sleep 1; done' "$5" "$6" &
            echo $! > "$1"; echo $$ > "$2"; wait"#;
        vec![
            "-c".into(),
            script.into(),
            "sh".into(),
            dir.join("grandchild").into(),
            dir.join("tool").into(),
            dir.join("trapped").into(),
            dir.join("interrupted").into(),
            dir.join("grandchild-interrupted").into(),
            dir.join("ready").into(),
        ]
    }

    use rustix::process::Pid;

    // Kills a stand-in and what it started, so nothing runs on after a failed check.
    struct Reap(std::process::Child, tempfile::TempDir);

    impl Drop for Reap {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
            for name in ["tool", "grandchild"] {
                if let Some(pid) = read_pid(self.1.path(), name).and_then(Pid::from_raw) {
                    let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
                }
            }
        }
    }

    fn read_pid(dir: &std::path::Path, name: &str) -> Option<i32> {
        let text = std::fs::read_to_string(dir.join(name)).unwrap_or_default();
        text.trim().parse().ok()
    }

    /// A stand-in ended by a signal. What it started is killed when this drops.
    pub(crate) struct Ended {
        reap: Reap,
        pub status: ExitStatus,
    }

    impl Ended {
        pub(crate) fn tool(&self) -> bool {
            self.ended("tool")
        }

        pub(crate) fn grandchild(&self) -> bool {
            self.ended("grandchild")
        }

        /// The tool ran its SIGTERM handler.
        pub(crate) fn trapped(&self) -> bool {
            self.reap.1.path().join("trapped").exists()
        }

        /// The tool ran its SIGINT handler.
        pub(crate) fn interrupted(&self) -> bool {
            self.reap.1.path().join("interrupted").exists()
        }

        /// The tool's child ran its SIGINT handler, so the forward reached it, not only the
        /// SIGKILL after the grace.
        pub(crate) fn grandchild_interrupted(&self) -> bool {
            self.reap.1.path().join("grandchild-interrupted").exists()
        }

        fn ended(&self, name: &str) -> bool {
            crate::test_support::ended(read_pid(self.reap.1.path(), name).unwrap())
        }
    }

    /// Run the test `test` of this binary as a stand-in for scratchsmith, with `STAND_IN` and
    /// `env` set, wait until its tool and grandchild are ready, and end it with `signal`.
    pub(crate) fn stand_in_ends_by(
        test: &str,
        env: &[(&str, &str)],
        signal: rustix::process::Signal,
    ) -> Ended {
        end(start(test, env, false), signal)
    }

    // This test binary, started with SIGINT ignored, as a shell's background job is, or with the
    // default action of each signal in `FORWARDED`, whatever this run itself started with
    // (TASK-676).
    fn this_binary(ignore_int: bool) -> Command {
        let mut command = if ignore_int {
            let mut c = Command::new("sh");
            c.args(["-c", r#"trap '' INT; exec "$0" "$@""#]);
            c
        } else {
            let mut c = Command::new("env");
            c.arg("--default-signal=INT,TERM,HUP,QUIT");
            c
        };
        command.arg(std::env::current_exe().unwrap());
        command
    }

    // Start the stand-in and wait until its tool and grandchild are ready.
    fn start(test: &str, env: &[(&str, &str)], ignore_int: bool) -> Reap {
        let dir = tempfile::tempdir().unwrap();
        let mut command = this_binary(ignore_int);
        command
            .args([test, "--exact"])
            .env(STAND_IN, dir.path())
            .envs(env.iter().copied())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let reap = Reap(command.spawn().unwrap(), dir);
        let until = Instant::now() + Duration::from_secs(20);
        for name in ["tool", "grandchild", "ready"] {
            while read_pid(reap.1.path(), name).is_none() {
                assert!(Instant::now() < until, "the stand-in never started {name}");
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        reap
    }

    // The stand-in's exit, or a panic if it runs on: a regression fails rather than hangs.
    fn exit_of(child: &mut std::process::Child, what: &str) -> ExitStatus {
        let until = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < until, "the stand-in still runs: {what}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn end(mut reap: Reap, signal: rustix::process::Signal) -> Ended {
        let pid = Pid::from_child(&reap.0);
        rustix::process::kill_process(pid, signal).unwrap();
        let status = exit_of(&mut reap.0, "after its signal");
        Ended { reap, status }
    }

    #[test]
    fn runs_a_hook() {
        // The stand-in of `an_interrupt_stops_a_hook_and_what_it_started`. On its own it does
        // nothing.
        let Some(dir) = std::env::var_os(STAND_IN) else {
            return;
        };
        let _ = run_streaming(
            Command::new("sh").args(tool_args(std::path::Path::new(&dir))),
            "the hook",
            "",
            Duration::from_secs(60),
            Output::Hook,
        );
    }

    #[test]
    fn an_interrupt_stops_a_hook_and_what_it_started() {
        // TASK-556. A hook leads a group of its own, out of reach of a terminal's Ctrl-C, so
        // scratchsmith passes the interrupt on, then ends by it as it did without a handler.
        use std::os::unix::process::ExitStatusExt;
        let ended = stand_in_ends_by(
            "proc::tests::runs_a_hook",
            &[],
            rustix::process::Signal::INT,
        );
        assert!(
            ended.interrupted(),
            "the hook did not run its SIGINT handler"
        );
        assert!(ended.tool(), "the hook is still running");
        assert!(ended.grandchild(), "the hook's child is still running");
        assert!(
            ended.grandchild_interrupted(),
            "the hook's child did not run its SIGINT handler"
        );
        assert_eq!(
            ended.status.signal(),
            Some(rustix::process::Signal::INT.as_raw())
        );
    }

    #[test]
    fn an_interrupt_test_passes_in_a_run_that_ignores_sigint() {
        // TASK-676. The stand-in inherited the ignored signal and ran on.
        let out = this_binary(true)
            .args([
                "proc::tests::an_interrupt_stops_a_hook_and_what_it_started",
                "--exact",
            ])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("test result: ok. 1 passed;"), "{out:?}");
    }

    fn pid_namespace() -> bool {
        let usable = Command::new("unshare")
            .args(["-Urpf", "--mount-proc", "true"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !usable {
            crate::test_support::skip_required("no unprivileged pid namespace for `unshare -Urpf`");
        }
        usable
    }

    fn ends_by_sigint(pid_1: bool, test: &str, env: (&str, &std::ffi::OsStr)) {
        ends_by_signal(pid_1, libc::SIGINT, test, env);
    }

    // Check that the test `test` of this binary, with `env` set, ends by the `signal` that it sends
    // itself, and as PID 1 by exit 128 plus its number. Only that exit writes the coverage of the
    // child.
    fn ends_by_signal(pid_1: bool, signal: i32, test: &str, env: (&str, &std::ffi::OsStr)) {
        let mut command = this_binary(false);
        if pid_1 {
            let mut unshare = Command::new("unshare");
            unshare.args(["-Urpf", "--mount-proc", "--kill-child"]);
            unshare.arg(command.get_program()).args(command.get_args());
            command = unshare;
        }
        command
            .args([test, "--exact", "--nocapture"])
            .env(env.0, env.1)
            .env("GITHUB_ACTIONS", "true")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let what = format!("{test}, {env:?}, PID 1: {pid_1}");
        let mut reap = Reap(command.spawn().unwrap(), tempfile::tempdir().unwrap());
        let status = exit_of(&mut reap.0, &what);
        let by = std::os::unix::process::ExitStatusExt::signal(&status);
        let want = [(None, Some(signal)), (Some(128 + signal), None)][usize::from(pid_1)];
        assert_eq!((status.code(), by), want, "{what}");
    }

    #[test]
    fn as_pid_1_a_sigterm_exits_143() {
        // Kills the stand-in, and with it every process of its namespace, and `unshare`.
        struct Reap(std::process::Child, Option<Pid>);
        impl Drop for Reap {
            fn drop(&mut self) {
                if let Some(pid) = self.1 {
                    let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
                }
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        // TASK-556. As PID 1 of a pid namespace (a container run with no `--init`), scratchsmith
        // cannot end by its own signal: the kernel drops it. It exits 128 + 15 instead.
        if !pid_namespace() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let unshare = Command::new("unshare")
            .args(["-Urpf", "--mount-proc"])
            .arg(std::env::current_exe().unwrap())
            .args(["proc::tests::runs_a_hook", "--exact"])
            .env(STAND_IN, dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut reap = Reap(unshare, None);
        let until = Instant::now() + Duration::from_secs(20);
        while read_pid(dir.path(), "tool").is_none() {
            assert!(
                Instant::now() < until,
                "the stand-in never started its tool"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        // The pids in the files are the namespace's own. Outside it, the stand-in is the one
        // child of `unshare`.
        let parent = reap.0.id().to_string();
        let stand_in = std::fs::read_dir("/proc")
            .unwrap()
            .filter_map(|e| e.ok()?.file_name().to_str()?.parse::<i32>().ok())
            .find(|pid| {
                let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
                stat.rsplit(") ").next().and_then(|f| f.split(' ').nth(1)) == Some(&parent)
            })
            .and_then(Pid::from_raw)
            .expect("no child of unshare");
        reap.1 = Some(stand_in);
        let signalled = Instant::now();
        rustix::process::kill_process(stand_in, rustix::process::Signal::TERM).unwrap();
        let status = exit_of(&mut reap.0, "as PID 1");
        assert_eq!(status.code(), Some(143), "{status}");
        // TASK-705. The hook's child ends too, and PID 1 adopts it. Unreaped, it holds the group
        // for the whole grace.
        let took = signalled.elapsed();
        assert!(took < GRACE, "the stop took {took:?}");
    }

    #[test]
    fn a_reap_that_waits_leaves_the_lock_free() {
        // TASK-705. A killed child can take long to end, as in a hung NFS read, and `end_by`
        // needs the lock to pass a signal on. `cat` stands in for it: it ends when its stdin
        // closes.
        let mut child = Command::new("cat").stdin(Stdio::piped()).spawn().unwrap();
        let stdin = child.stdin.take();
        watch(Pid::from_child(&child));
        let reaping = std::thread::spawn(move || reap(&mut child));
        std::thread::sleep(Duration::from_millis(200));
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            drop(watched());
            let _ = tx.send(());
        });
        let free = rx.recv_timeout(Duration::from_secs(5));
        let waited = !reaping.is_finished();
        drop(stdin);
        reaping.join().unwrap();
        assert!(waited, "the reap did not wait for the child");
        assert!(free.is_ok(), "the reap held the lock while it waited");
    }

    #[test]
    fn reaps_before_the_signal_thread_runs() {
        // The child of the test below. On its own it does nothing.
        if std::env::var_os("REAP_AT_SIGNAL").is_none() {
            return;
        }
        let mut child = spawn_watched(&mut Command::new("true")).unwrap();
        child.wait().unwrap();
        // `end_by` needs this lock, so it is held up as on a busy host.
        let held = watched();
        // SAFETY: a plain system call. It returns after the handler ran on this thread.
        unsafe { libc::raise(libc::SIGINT) };
        unwatch_reaped(held, &child);
        // As a run that reports the failed tool.
        std::process::exit(1);
    }

    #[test]
    fn a_child_reaped_before_the_signal_thread_runs_leaves_the_exit_to_the_signal() {
        // TASK-1181. A Ctrl-C at cosign's login prompt ended scratchsmith with exit 1 at times.
        let test = "proc::tests::reaps_before_the_signal_thread_runs";
        for pid_1 in [false, true] {
            if !pid_1 || pid_namespace() {
                ends_by_sigint(pid_1, test, ("REAP_AT_SIGNAL", "1".as_ref()));
            }
        }
    }

    const RAISE_ONCE_CAUGHT: &str = "RAISE_ONCE_CAUGHT";

    // Called by `start_signal_thread` as soon as it catches `signal`. Sends it in the child of the
    // test below.
    pub(super) fn raise_once_caught(signal: i32) {
        let raise = std::env::var(RAISE_ONCE_CAUGHT).unwrap_or_default();
        if raise
            .split_once(' ')
            .is_some_and(|(number, _)| number == signal.to_string())
        {
            // SAFETY: a plain system call. It returns after the handler ran on this thread.
            unsafe { libc::raise(signal) };
        }
    }

    #[test]
    fn gets_a_signal_once_it_is_caught() {
        // The child of the test below. On its own it does nothing.
        let Ok(raise) = std::env::var(RAISE_ONCE_CAUGHT) else {
            return;
        };
        // SAFETY: a plain system call. No core file for the SIGQUIT.
        unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) };
        if raise.ends_with("spawn") {
            let _ = spawn_watched(&mut Command::new("true"));
        } else {
            let _ = DirAtSignal::new(|| crate::tempdir::private_tempdir(".tmp"));
        }
        // The signal was lost.
        std::process::exit(1);
    }

    #[test]
    fn a_signal_during_the_setup_of_the_handlers_ends_scratchsmith() {
        // TASK-1181. It set `ENDING` and woke no one, so scratchsmith hung.
        let test = "proc::tests::gets_a_signal_once_it_is_caught";
        for pid_1 in [false, true] {
            if !pid_1 || pid_namespace() {
                for signal in FORWARDED {
                    for before in ["spawn", "dir"] {
                        let raise = format!("{signal} {before}");
                        let env = (RAISE_ONCE_CAUGHT, raise.as_ref());
                        ends_by_signal(pid_1, signal, test, env);
                    }
                }
            }
        }
    }

    // A program whose exec hangs while this is held, as on a FUSE mount that does not answer: the
    // open for the exec waits for the end of a write lease. It makes the file `ran` beside it.
    struct HungProgram(std::fs::File, tempfile::TempDir);

    impl HungProgram {
        fn new(then: &str) -> Self {
            const F_SETSIG: i32 = 10;
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("tool");
            let script = format!("#!/bin/sh\n{then}\n: > \"${{0%/*}}/ran\"\n");
            crate::test_support::write_program(&path, script);
            let file = std::fs::File::open(path).unwrap();
            let fd = file.as_raw_fd();
            // SAFETY: plain system calls on an open file. By default the kernel tells the holder of
            // the lease about the open by a SIGIO, which would end this process.
            let leased = unsafe {
                libc::fcntl(fd, F_SETSIG, libc::SIGCHLD) == 0
                    && libc::fcntl(fd, libc::F_SETLEASE, libc::c_int::from(libc::F_WRLCK)) == 0
            };
            assert!(leased, "{}", std::io::Error::last_os_error());
            Self(file, dir)
        }

        fn path(&self) -> std::path::PathBuf {
            self.1.path().join("tool")
        }

        fn ran(&self) -> bool {
            self.1.path().join("ran").exists()
        }

        // While an open waits, the kernel gives the lease that would let it go on.
        fn hangs(&self) -> bool {
            // SAFETY: a plain system call on an open file.
            let lease = unsafe { libc::fcntl(self.0.as_raw_fd(), libc::F_GETLEASE) };
            lease != libc::c_int::from(libc::F_WRLCK)
        }

        fn release(&self) {
            // SAFETY: as above.
            let released = unsafe {
                libc::fcntl(
                    self.0.as_raw_fd(),
                    libc::F_SETLEASE,
                    libc::c_int::from(libc::F_UNLCK),
                )
            };
            assert_eq!(released, 0, "{}", std::io::Error::last_os_error());
        }
    }

    const HUNG_TOOL: &str = "HUNG_TOOL";

    #[test]
    fn starts_a_tool_that_hangs() {
        // The child of the tests below. On its own it does nothing.
        let Ok(tool) = std::env::var(HUNG_TOOL) else {
            return;
        };
        let parts: Vec<&str> = tool.splitn(3, ' ').collect();
        let (signal, group, path) = (parts[0].parse().unwrap(), parts[1], parts[2]);
        std::thread::spawn(move || {
            wait_for(|| (starting()?.pid.load(Ordering::SeqCst) != 0).then_some(()));
            // So that the child is in its exec.
            std::thread::sleep(Duration::from_millis(300));
            // SAFETY: a plain system call.
            unsafe { libc::kill(libc::getpid(), signal) };
        });
        let mut command = Command::new(path);
        if group == "own" {
            own_group(&mut command);
        }
        let mut child = spawn_watched(&mut command).unwrap();
        reap(&mut child);
        // As `main` after a failed tool.
        std::process::exit(1);
    }

    #[test]
    fn a_signal_ends_scratchsmith_while_the_exec_of_a_tool_hangs() {
        // TASK-1195. `end_by` waited for the lock that the spawn held.
        for pid_1 in [false, true] {
            if pid_1 && !pid_namespace() {
                continue;
            }
            for (signal, group) in [(libc::SIGINT, "own"), (libc::SIGTERM, "shared")] {
                let program = HungProgram::new("");
                let env = format!("{signal} {group} {}", program.path().display());
                let started = Instant::now();
                let test = "proc::tests::starts_a_tool_that_hangs";
                ends_by_signal(pid_1, signal, test, (HUNG_TOOL, env.as_ref()));
                let took = started.elapsed();
                assert!(program.hangs(), "the exec did not hang");
                assert!(took >= GRACE && took < GRACE * 5, "{env}: {took:?}");
                // The child is dead, so the end of the hang starts nothing.
                program.release();
                std::thread::sleep(Duration::from_millis(500));
                assert!(
                    !program.ran(),
                    "{env}: the tool ran after scratchsmith ended"
                );
            }
        }
    }

    #[test]
    fn a_tool_whose_exec_ends_in_the_grace_still_gets_the_signal() {
        let program = HungProgram::new("sleep 30");
        let env = format!("{} own {}", libc::SIGTERM, program.path().display());
        let took = std::thread::scope(|scope| {
            let releasing = scope.spawn(|| {
                wait_for(|| program.hangs().then_some(()));
                // The signal comes after 300 ms.
                std::thread::sleep(Duration::from_millis(500));
                program.release();
                Instant::now()
            });
            let test = "proc::tests::starts_a_tool_that_hangs";
            ends_by_signal(false, libc::SIGTERM, test, (HUNG_TOOL, env.as_ref()));
            releasing.join().unwrap().elapsed()
        });
        // Not by the SIGKILL, which comes 1.8 seconds after the release.
        assert!(took < Duration::from_millis(1500), "{took:?}");
    }

    const LATE_START: &str = "LATE_START";

    #[test]
    fn starts_a_tool_after_the_stop() {
        // The child of the test below. On its own it does nothing.
        let Some(ran) = std::env::var_os(LATE_START) else {
            return;
        };
        // As when `end_by` begins between the look at `ENDING` and the exec.
        starting().unwrap().stop.store(true, Ordering::SeqCst);
        let e = spawn_watched(Command::new("touch").arg(ran)).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ECANCELED));
    }

    #[test]
    fn a_child_that_is_not_at_its_exec_at_a_signal_starts_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let ran = dir.path().join("ran");
        let test = "proc::tests::starts_a_tool_after_the_stop";
        crate::test_support::rerun(test, [(LATE_START, &ran)])
            .unwrap_or_else(|out| panic!("{}", String::from_utf8_lossy(&out.stderr)));
        assert!(!ran.exists());
    }

    #[test]
    fn an_at_signal_command_whose_exec_hangs_is_not_waited_for() {
        let tool = HungProgram::new("");
        let started = Instant::now();
        // On a thread: a regression fails rather than hangs.
        let command = [tool.path().to_str().unwrap().to_string()];
        let running = std::thread::spawn(move || run_at_signal(&command));
        while !running.is_finished() && started.elapsed() < GRACE * 3 {
            std::thread::sleep(Duration::from_millis(20));
        }
        let ended = running.is_finished();
        assert!(tool.hangs(), "the exec did not hang");
        tool.release();
        assert!(ended, "it still waits for the exec");
        std::thread::sleep(Duration::from_millis(500));
        assert!(!tool.ran(), "the command ran later");
    }

    // Wait in a child of a test. Its parent reports the failure.
    fn wait_for<T>(mut look: impl FnMut() -> Option<T>) -> T {
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(found) = look() {
                return found;
            }
            assert!(Instant::now() < until, "nothing came within 10 seconds");
            std::thread::yield_now();
        }
    }

    static LATE: AtomicBool = AtomicBool::new(false);

    // Make each SIGINT handler of this process slow, then run one on the thread `tid`, and come
    // back while it runs, as on a busy host.
    fn interrupt_late(tid: i32) {
        let slow = || {
            LATE.store(true, Ordering::SeqCst);
            // SAFETY: a system call that a signal handler may make.
            unsafe { libc::usleep(500_000) };
        };
        // SAFETY: the action stores to an atomic and makes one system call.
        unsafe { signal_hook::low_level::register(libc::SIGINT, slow) }.unwrap();
        install_handler();
        let tid = if tid == 0 { thread_id("signals") } else { tid };
        // `end_by` needs this lock, so without the wait for it, the exit of the child comes first.
        std::thread::spawn(|| {
            let _held = watched();
            std::thread::sleep(Duration::from_secs(1));
        });
        // SAFETY: a plain system call, to a thread of this process.
        let sent = unsafe { libc::syscall(libc::SYS_tgkill, libc::getpid(), tid, libc::SIGINT) };
        assert_eq!(sent, 0);
        wait_for(|| LATE.load(Ordering::SeqCst).then_some(()));
        assert!(!ending(), "the handler was not late");
    }

    fn thread_ids() -> Vec<i32> {
        let tasks = std::fs::read_dir("/proc/self/task").unwrap();
        let ids = tasks.map(|t| t.unwrap().file_name().to_str().unwrap().parse().unwrap());
        ids.collect()
    }

    // Waits for it: a thread gives itself its name once it runs.
    fn thread_id(name: &str) -> i32 {
        let named = |id: &i32| {
            let comm = std::fs::read_to_string(format!("/proc/self/task/{id}/comm"));
            comm.is_ok_and(|comm| comm.trim() == name)
        };
        wait_for(|| thread_ids().into_iter().find(named))
    }

    #[test]
    fn ends_while_a_handler_is_late() {
        // The child of the test below. On its own it does nothing.
        let Some(on) = std::env::var_os("LATE_HANDLER_ON") else {
            return;
        };
        if on == "signals" {
            interrupt_late(0);
            let _ = crate::stdout::finish(1);
        } else {
            let before = thread_ids();
            let routed = crate::actions::route_if_actions().expect("the output is not routed");
            let filter = thread_ids().into_iter().find(|id| !before.contains(id));
            interrupt_late(filter.unwrap());
            let _ = routed.finish(1);
        }
        // As `main` after a failed tool.
        std::process::exit(1);
    }

    #[test]
    fn a_late_handler_on_another_thread_still_gets_the_exit() {
        // TASK-1181. In the middle of a spawn, the kernel gives a Ctrl-C to the signal thread or to
        // an output filter of GitHub Actions.
        let test = "proc::tests::ends_while_a_handler_is_late";
        for pid_1 in [false, true] {
            if !pid_1 || pid_namespace() {
                for on in ["signals", "filter"] {
                    ends_by_sigint(pid_1, test, ("LATE_HANDLER_ON", on.as_ref()));
                }
            }
        }
    }

    #[test]
    fn a_reader_thread_takes_no_signals() {
        let read = || std::fs::read_to_string("/proc/thread-self/status").unwrap();
        let status = spawn_reader(read).join().unwrap();
        let blocked = status.lines().find_map(|l| l.strip_prefix("SigBlk:\t"));
        let blocked = u64::from_str_radix(blocked.unwrap(), 16).unwrap();
        for signal in FORWARDED {
            assert!(blocked & (1 << (signal - 1)) != 0, "{signal}: {blocked:x}");
        }
    }

    #[test]
    fn a_tool_started_at_a_signal_takes_signals() {
        // The `rm` of a smoke run, as any child, inherits the mask of the thread that starts it.
        let dir = tempfile::tempdir().unwrap();
        let mask = dir.path().join("mask");
        let test = "proc::tests::starts_a_tool_at_a_signal";
        for pid_1 in [false, true] {
            if !pid_1 || pid_namespace() {
                ends_by_sigint(pid_1, test, ("MASK_OF_THE_TOOL", mask.as_os_str()));
                let blocked = std::fs::read_to_string(&mask).unwrap();
                assert_eq!(blocked, "SigBlk:\t0000000000000000\n", "PID 1: {pid_1}");
                std::fs::remove_file(&mask).unwrap();
            }
        }
    }

    #[test]
    fn starts_a_tool_at_a_signal() {
        // The child of the test above. On its own it does nothing.
        let Some(mask) = std::env::var_os("MASK_OF_THE_TOOL") else {
            return;
        };
        // Not a shell: dash clears its mask at the start.
        let script = format!("/SigBlk/{{p;w {}", mask.to_str().unwrap());
        let command = ["sed", "-n", "-e", &script, "-e", "}", "/proc/self/status"];
        let command = command.map(String::from);
        let _held = AtSignal::new(command.into());
        install_handler();
        // SAFETY: a plain system call.
        unsafe { libc::raise(libc::SIGINT) };
        park();
    }

    #[test]
    fn an_at_signal_command_is_held_until_the_drop() {
        let command = vec!["true".to_string(), "held".to_string()];
        let held = AtSignal::new(command.clone());
        assert!(at_signal().contains(&command));
        drop(held);
        assert!(!at_signal().contains(&command));
    }

    #[test]
    fn drops_an_at_signal_while_ending() {
        // The child of the test below. On its own it does nothing.
        let Some(running) = std::env::var_os("AT_SIGNAL_RUNNING") else {
            return;
        };
        let running = std::path::PathBuf::from(running);
        let script = r#": > "$0"; sleep 1; echo removed"#;
        let command = ["sh", "-c", script, running.to_str().unwrap()].map(String::from);
        let held = AtSignal::new(command.into());
        install_handler();
        rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::TERM)
            .unwrap();
        while !running.exists() {
            std::thread::sleep(Duration::from_millis(5));
        }
        drop(held);
        // As a run that goes on and ends by itself.
        std::process::exit(0);
    }

    #[test]
    fn an_at_signal_dropped_while_ending_leaves_the_exit_to_the_signal() {
        // TASK-415. The signal lands after the main thread's own `rm -f` and before the drop, so
        // the drop runs while `end_by` runs the command.
        let dir = tempfile::tempdir().unwrap();
        // With SIGTERM ignored, the child would wait for its command for ever.
        let status = this_binary(false)
            .args(["proc::tests::drops_an_at_signal_while_ending", "--exact"])
            .env("AT_SIGNAL_RUNNING", dir.path().join("running"))
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&status),
            Some(libc::SIGTERM),
            "{status}"
        );
    }

    #[test]
    fn an_at_signal_command_runs_until_it_prints() {
        // TASK-415. `end_by` ends the process, so the command runs here by itself. This one
        // prints on its third run, as an `rm -f` that at first finds no container.
        let dir = tempfile::tempdir().unwrap();
        let runs = dir.path().join("runs");
        let script = r#"sleep 0.1; echo >> "$0"; [ "$(wc -l < "$0")" -lt 3 ] || echo removed"#;
        let sh = |script: &str| -> Vec<String> {
            ["sh", "-c", script, runs.to_str().unwrap()]
                .map(String::from)
                .into()
        };
        let count = || std::fs::read_to_string(&runs).unwrap().lines().count();
        run_at_signal(&sh(script));
        assert_eq!(count(), 3);
        // One that never prints ends after the grace.
        let start = Instant::now();
        run_at_signal(&sh(r#"echo >> "$0""#));
        assert!(start.elapsed() >= GRACE && start.elapsed() < AT_SIGNAL_LIMIT);
        assert!(count() > 4, "it ran only once");
        // Nothing to run, and a program that is gone, are not tried again.
        let start = Instant::now();
        run_at_signal(&[]);
        run_at_signal(&["scratchsmith-no-such-program".into()]);
        assert!(start.elapsed() < GRACE);
    }

    #[test]
    fn an_interrupt_ignored_from_the_start_stays_ignored() {
        // TASK-556. As with no handler, a SIGINT that scratchsmith inherited as ignored does
        // nothing, and a SIGTERM still ends it. The wait covers the forward's grace period.
        use std::os::unix::process::ExitStatusExt;
        let mut reap = start("proc::tests::runs_a_hook", &[], true);
        let pid = Pid::from_child(&reap.0);
        rustix::process::kill_process(pid, rustix::process::Signal::INT).unwrap();
        std::thread::sleep(GRACE + Duration::from_millis(1500));
        assert!(
            reap.0.try_wait().unwrap().is_none(),
            "an ignored SIGINT ended the stand-in"
        );
        let ended = end(reap, rustix::process::Signal::TERM);
        assert!(ended.trapped(), "the hook did not run its SIGTERM handler");
        assert_eq!(
            ended.status.signal(),
            Some(rustix::process::Signal::TERM.as_raw())
        );
    }

    // TASK-510. Set to `hook` or `step`, this makes `streams_a_mask` the stand-in of
    // `only_a_hook_keeps_a_line_start_add_mask`.
    const FILTER_STAND_IN: &str = "SCRATCHSMITH_FILTER_STAND_IN";

    #[test]
    fn streams_a_mask() {
        let output = match std::env::var(FILTER_STAND_IN).as_deref() {
            Ok("hook") => Output::Hook,
            Ok("step") => Output::Step,
            _ => return,
        };
        let routed = crate::actions::route_if_actions().expect("the output is not routed");
        let status = run_streaming(
            Command::new("printf").arg("::add-mask::scratchsmith-test-mask\\n"),
            "the child",
            "",
            Duration::from_secs(30),
            output,
        );
        assert!(status.unwrap().success());
        drop(routed);
    }

    // Else `doctor` would find a tool in a place that the pack skips (TASK-1102).
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "ldconfig has more places")]
    fn a_tool_with_more_places_is_not_started_from_path_alone() {
        let _ = tool("ldconfig");
    }

    const DIRS_AT_SIGNAL: &str = "SCRATCHSMITH_TEST_DIRS_AT_SIGNAL";

    // The child half of the test below: `DIRS` belongs to the whole process.
    #[test]
    fn removes_its_dirs() {
        if std::env::var_os(DIRS_AT_SIGNAL).is_none() {
            return;
        }
        let make = || DirAtSignal::new(|| crate::tempdir::private_tempdir(".tmp")).unwrap();
        // The first one cannot be removed (root can), and must not keep the other from its removal.
        let blocked = make();
        let locked = blocked.path().join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::write(locked.join("file"), "x").unwrap();
        let mode = |mode| {
            let mode = std::os::unix::fs::PermissionsExt::from_mode(mode);
            std::fs::set_permissions(&locked, mode)
        };
        mode(0o000).unwrap();
        let dir = make();
        std::fs::write(dir.path().join("file"), "x").unwrap();
        // TASK-992: with more levels than the process may open files.
        std::fs::create_dir_all(dir.path().join("d/".repeat(200))).unwrap();
        let few = rustix::process::Rlimit {
            current: Some(64),
            ..rustix::process::getrlimit(rustix::process::Resource::Nofile)
        };
        rustix::process::setrlimit(rustix::process::Resource::Nofile, few).unwrap();
        // It ends by itself, and the directory must still be there then.
        let seen = tempfile::tempdir().unwrap();
        let mut child = Command::new("sh")
            .args(["-c", r#"sleep 0.3; [ -d "$0" ] && : > "$1""#])
            .args([dir.path(), &seen.path().join("seen")])
            .process_group(0)
            .spawn()
            .unwrap();
        remove_dirs(vec![Pid::from_child(&child)]);
        // `alive` reaped it already.
        let _ = child.wait();
        // So that the drop can remove it.
        let _ = mode(0o700);
        assert!(
            !dir.path().exists(),
            "a blocked directory kept the next one"
        );
        assert!(
            seen.path().join("seen").exists(),
            "the directory went before the child was dead"
        );
        // As when `Drop` is stuck in a removal.
        let stuck = dirs();
        let started = Instant::now();
        remove_dirs(Vec::new());
        assert!(started.elapsed() < GRACE * 3);
        drop(stuck);
    }

    // A removal that hangs holds up the end by a signal only for the grace.
    #[test]
    fn a_stuck_removal_does_not_hold_up_a_signal() {
        crate::test_support::rerun("proc::tests::removes_its_dirs", [(DIRS_AT_SIGNAL, "1")])
            .unwrap_or_else(|out| panic!("{}", String::from_utf8_lossy(&out.stderr)));
    }

    #[test]
    fn only_a_hook_keeps_a_line_start_add_mask() {
        // TASK-510: a hook's mask reaches the runner unchanged, and any other step's is
        // shown behind a bar, so a swap of the two variants fails here.
        for (variant, want) in [
            ("hook", "::add-mask::scratchsmith-test-mask"),
            ("step", "  | ::add-mask::scratchsmith-test-mask"),
        ] {
            let out = crate::test_support::rerun(
                "proc::tests::streams_a_mask",
                [(FILTER_STAND_IN, variant), ("GITHUB_ACTIONS", "true")],
            )
            .expect(variant);
            let stderr = String::from_utf8_lossy(&out.stderr);
            let masks: Vec<&str> = stderr.lines().filter(|l| l.contains("add-mask")).collect();
            assert_eq!(masks, [want], "{variant}: {stderr:?}");
        }
    }
}
