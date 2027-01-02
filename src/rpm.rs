//! The rpm half of `--packages`: which rpm package owns each bundled file, and a small rpm
//! database that holds only those packages.
//!
//! dpkg has a text record per package that scanners read, so that half writes text. rpm has
//! none: a scanner reads the rpm database itself. So the records here are package HEADERS,
//! the binary blobs rpm keeps per package. `rpmdb --exportdb` prints every header on the
//! host, this module keeps the ones for the owning packages, and `rpmdb --importdb` builds a
//! database from them in a private directory. rpm writes its own database, in whatever
//! backend the host uses, so nothing here knows the on-disk format.

use crate::packages::tool::{self, Deadline, Source};
use crate::packages::Package;
use anyhow::{anyhow, bail, Context, Result};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// True when this host has an rpm database that can answer.
///
/// A database directory is not enough: a Debian host can carry the `rpm` tool with an empty
/// database, and a broken one must not read as "nothing is owned". So the test is a real
/// question, whether the database names a package.
#[must_use]
pub fn available() -> bool {
    database_dir(Path::new("/")).is_some()
        && matches!(contents(Source::host()), Ok(Contents::Packages))
}

/// The directory of the rpm database under `root`, found as the root sees it, if there is one.
pub(crate) fn database_dir(root: &Path) -> Option<PathBuf> {
    use crate::resolver::{canonical_in, meta_of};
    let is_dir = |db: &Path| meta_of(&canonical_in(root, db)?).map(|meta| meta.is_dir());
    db_dir_in(root).filter(|db| is_dir(db) == Some(true))
}

/// What rpm finds in a database that it can open.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Contents {
    Packages,
    /// rpm finds the package that provides `rpm` and cannot name it, as in a damaged database.
    Unnamed,
    Nothing,
}

/// What the database in `from` holds. That is the host's `/` or the private copy of a `--sysroot`
/// root's database, never that root: rpm can write there.
///
/// Almost every database knows the package that provides `rpm`, and one index answers that. The name
/// varies (`rpm-ndb` on openSUSE Leap), so the question is by capability. An image can have that
/// package removed, so the answer "none" leads to the slower question for any package at all.
pub(crate) fn contents(from: Source) -> Result<Contents> {
    let ask = |args: &[&str]| {
        let mut command = rpm_in(from.root, "rpm");
        tool::output(command.args(args), from)
    };
    let provider = ask(&["-q", "--qf", "%{NAME}\\n", "--whatprovides", "rpm"])?;
    let known = provider.status.success();
    if known && !provider.stdout.is_empty() {
        return Ok(Contents::Packages);
    }
    let all = ask(&["-qa", "--qf", "%{NAME}\\n"])?;
    // An imported key is a row too, also on a host with no rpm package.
    let named = String::from_utf8_lossy(&all.stdout)
        .lines()
        .any(|name| !["", "gpg-pubkey"].contains(&name));
    if named {
        Ok(Contents::Packages)
    } else if known {
        Ok(Contents::Unnamed)
    } else if all.status.success() {
        Ok(Contents::Nothing)
    } else {
        let said = crate::proc::quote_output(&all.stderr, crate::proc::QUOTED_LINES);
        let ended = all.ended();
        bail!("rpm -qa failed ({ended}):{said}")
    }
}

/// The host rpm's database directory (`%{_dbpath}`) under `root`: where this host's rpm looks for a
/// database, and where `rpmdb --importdb --root` puts one. A `--sysroot` root can keep its own at
/// another path. `None` when there is no working rpm, or when rpm answers a path that is not
/// absolute.
#[must_use]
pub fn db_dir_in(root: &Path) -> Option<PathBuf> {
    let db = db_path()?;
    Some(root.join(db.strip_prefix("/").unwrap_or(&db)))
}

// `%{_dbpath}`, asked once per process. Only an answer is kept, so a failed ask is asked
// again. A `pack --watch` session keeps the first good path, even if rpm's macros change.
fn db_path() -> Option<PathBuf> {
    static DB_PATH: OnceLock<PathBuf> = OnceLock::new();
    cached(&DB_PATH, || {
        let out = rpm_command("rpm")
            .args(["--eval", "%{_dbpath}"])
            .output()
            .ok()?;
        let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
        (out.status.success() && path.starts_with('/')).then(|| PathBuf::from(path))
    })
}

fn cached(cache: &OnceLock<PathBuf>, probe: impl FnOnce() -> Option<PathBuf>) -> Option<PathBuf> {
    if let Some(path) = cache.get() {
        return Some(path.clone());
    }
    let path = probe()?;
    Some(cache.get_or_init(|| path).clone())
}

// Every rpm and rpmdb spawn in this module starts here. Under LC_ALL=C rpm prints the
// sentences that `said_no` reads, in every locale the user runs.
fn rpm_command(program: &str) -> Command {
    let mut cmd = crate::proc::tool(program);
    cmd.env("LC_ALL", "C");
    cmd
}

// `program` (rpm or rpmdb), reading the database under `root`. The host's `/` adds no
// argument, so a pack without `--sysroot` runs exactly the command it always did.
fn rpm_in(root: &Path, program: &str) -> Command {
    let mut cmd = rpm_command(program);
    if !crate::resolver::is_host(root) {
        cmd.arg("--root").arg(root);
    }
    cmd
}

/// One package as rpm names it. The five fields together are what tells two installed
/// builds of one name apart, so they are the key for picking headers out of the export.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Nevra {
    name: String,
    epoch: u32,
    version: String,
    release: String,
    arch: String,
}

/// The answer to [`owners`].
pub(crate) struct Found {
    pub(crate) packages: Vec<Package>,
    /// The header list of `packages`. A `Result` of its own: when only it fails, the owners are
    /// still known, and a caller that can do without the records keeps them.
    pub(crate) headers: Result<Vec<u8>>,
    /// What rpm's answers leave out, each a warning.
    pub(crate) missed: Vec<String>,
}

/// Ask rpm which packages own `files` (`(host path, image path)` pairs), and credit each
/// `(package, image path)` in `conventions` to that package if it is installed. Returns the
/// packages for the report and, when `want_records` is set, their header list for the
/// records. The export behind that list reads every package on the host, so a pack that only
/// fills the report does not pay for it. `from` is the one that `contents` was asked about.
///
/// # Errors
///
/// Fails when rpm cannot answer for a file or a package. Failed records are in `Found::headers`.
pub(crate) fn owners(
    from: Source,
    files: &[(PathBuf, PathBuf)],
    conventions: &[(&str, PathBuf)],
    want_records: bool,
) -> Result<Found> {
    const ROW: &str = "%{NAME}\\t%{EPOCHNUM}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\t%{SOURCERPM}\\n";
    // `rpm -qf` takes a literal path, and exits 1 for one that no package owns. `rpm -q` exits
    // 1 for a package that is not installed: nobody to credit.
    const FILE: [&str; 4] = ["-qf", "--qf", ROW, "--"];
    const PACKAGE: [&str; 4] = ["-q", "--qf", ROW, "--"];
    let asks: Vec<(&[&str], &std::ffi::OsStr, &str, &Path)> = files
        .iter()
        .map(|(host, image)| {
            let no = "is not owned by any package";
            (&FILE[..], host.as_os_str(), no, image.as_path())
        })
        .chain(conventions.iter().map(|(package, image)| {
            let name = std::ffi::OsStr::new(package);
            (&PACKAGE[..], name, "is not installed", image.as_path())
        }))
        .collect();
    // One subject per rpm call, never a batch: rpm's rows do not name the path they answer,
    // and its exit code counts failures, so a batch could only credit by position and could
    // hide a database error among honest "no" answers. The calls run side by side instead.
    let answers = in_parallel(&asks, |(args, subject, no, _)| {
        rpm_query(from, args, subject, no)
    })?;
    // Keyed by package, with the source rpm beside the image paths it owns.
    let mut found: BTreeMap<Nevra, (String, Vec<String>)> = BTreeMap::new();
    let mut odd = OddAnswers::default();
    for ((_, subject, _, image), answer) in asks.iter().zip(answers) {
        let Some(answer) = answer else {
            continue;
        };
        odd.look(subject, &answer);
        for (nevra, source) in answer.rows.lines().filter_map(parse_row) {
            let entry = found.entry(nevra).or_insert_with(|| (source, Vec::new()));
            entry.1.push(image.to_string_lossy().into_owned());
        }
    }
    let mut missed: Vec<String> = odd.warning().into_iter().collect();
    if found.is_empty() {
        // One warning is enough: an unusable answer says more.
        missed.extend(missed.is_empty().then(|| no_owner_warning(files)).flatten());
        return Ok(Found {
            packages: Vec::new(),
            headers: Ok(Vec::new()),
            missed,
        });
    }
    missed.extend(no_name_warning(&found));

    let headers = if want_records {
        let wanted: Vec<&Nevra> = found.keys().collect();
        export_headers(from, &wanted)
    } else {
        Ok(Vec::new())
    };

    let packages = found
        .into_iter()
        .map(|(nevra, (source, mut files))| {
            files.sort();
            files.dedup();
            Package {
                // An epoch of 0 is "no epoch", and rpm leaves it out of a version.
                version: match nevra.epoch {
                    0 => format!("{}-{}", nevra.version, nevra.release),
                    e => format!("{e}:{}-{}", nevra.version, nevra.release),
                },
                name: nevra.name,
                arch: nevra.arch,
                source,
                kind: "rpm",
                files,
            }
        })
        .collect();
    Ok(Found {
        packages,
        headers,
        missed,
    })
}

// The subjects that rpm said yes for (exit 0) with an answer that names no package, or with a
// line that is no row, as from a damaged database or a name that holds a line break. Such a file
// would read as owned by nobody, or by a wrong package.
#[derive(Default)]
struct OddAnswers {
    count: usize,
    // The first one, and what rpm said.
    first: Option<(String, String)>,
}

impl OddAnswers {
    fn look(&mut self, subject: &std::ffi::OsStr, answer: &Answer) {
        // rpm's own "no" is no exception: it comes with exit 1, and a name can hold its words.
        let odd = answer.rows.lines().find(|line| parse_row(line).is_none());
        if odd.is_none() && !answer.rows.is_empty() {
            return;
        }
        self.count += 1;
        self.first.get_or_insert_with(|| {
            // With no line of its own, rpm gives the reason as an error.
            let errors = || answer.said.lines().find(|line| line.starts_with("error:"));
            let said = odd.or_else(errors).unwrap_or_default();
            (subject.to_string_lossy().into_owned(), said.to_string())
        });
    }

    fn warning(self) -> Option<String> {
        let (subject, said) = self.first?;
        let more = match self.count {
            1 => String::new(),
            n => format!(" and {} more", n - 1),
        };
        Some(format!(
            "--packages: rpm gave an unusable answer for {}{more}, so their packages can be missing \
             or wrong. The database can be damaged. rpm said:{}",
            crate::display::printable(Path::new(&subject)),
            crate::proc::quote_output(said.as_bytes(), 1),
        ))
    }
}

/// Whether `path` is where a distribution keeps the C library.
pub(crate) fn is_c_library(path: &Path) -> bool {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    (path.starts_with("/usr") || path.starts_with("/lib") || path.starts_with("/lib64"))
        && (name == "libc.so.6" || name.starts_with("libc-2."))
}

// An rpm distribution always owns its C library, so "not owned" for that one too is a sign of a
// damaged index, and not of files that no package brought.
fn no_owner_warning(files: &[(PathBuf, PathBuf)]) -> Option<String> {
    files.iter().any(|(host, _)| is_c_library(host)).then(|| {
        "--packages: rpm finds no owner for any bundled file, not even the C library, so the \
         packages can be missing. The database can be damaged"
            .to_string()
    })
}

/// rpm prints an empty name, or `(none)`, for a header that has none.
pub(crate) fn is_nameless(name: &str) -> bool {
    ["", "(none)"].contains(&name)
}

fn no_name_warning(found: &BTreeMap<Nevra, (String, Vec<String>)>) -> Option<String> {
    let (_, (_, files)) = found.iter().find(|(nevra, _)| is_nameless(&nevra.name))?;
    Some(format!(
        "--packages: rpm gives no name for the package that owns {}, so the SBOM and the scan can \
         miss it. The database can be damaged",
        crate::display::printable(Path::new(files.first()?))
    ))
}

// The headers of `wanted`, out of `rpmdb --exportdb`, read from its pipe one header at a time
// (TASK-453): the export holds every package on the host, and only a few are kept. Both pipes
// are read on threads, stderr so a chatty rpmdb cannot fill its pipe and stall, and both so a
// pipe that a process rpmdb left behind holds open cannot hold the pack (TASK-617).
fn export_headers(from: Source, wanted: &[&Nevra]) -> Result<Vec<u8>> {
    let (mut child, cap) = spawn_export(from)?;
    let (stderr, stdout) = take_pipes(&mut child)?;
    let said = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let (messages_ended, messages) = std::sync::mpsc::channel();
    let tail = std::sync::Arc::clone(&said);
    crate::proc::spawn_reader(move || {
        crate::proc::read_tail_into(stderr, crate::proc::STDERR_KEPT, &tail);
        let _ = messages_ended.send(());
    });
    let most = from.deadline.map_or(usize::MAX, |_| MAX_KEPT);
    let owned: Vec<Nevra> = wanted.iter().map(|&n| n.clone()).collect();
    let (export_ended, export) = std::sync::mpsc::channel();
    crate::proc::spawn_reader(move || {
        let wanted: Vec<&Nevra> = owned.iter().collect();
        let mut headers = Headers::new(stdout);
        let kept = keep_wanted(&mut headers, &wanted, most);
        // Closing the pipe ends an export that is still writing.
        let read = (kept, headers.ended, headers.count, headers.cut_short);
        drop(headers);
        let _ = export_ended.send(read);
    });
    // A reader thread that `until_sent` stops waiting for is left behind, with its fd, until
    // the process outside rpmdb's group closes the pipe. Under `pack --watch` that is one
    // thread and one fd per such pack, accepted: the pack must not wait for that process.
    let mut grace_spent = false;
    let sent = until_sent(&export, &child, &mut grace_spent, from.deadline);
    let (kept, ended, count, cut_short) = match sent {
        Ok(read) => read,
        Err(why) => {
            let (error, ended) = unread_export(why);
            (Err(error), ended, 0, false)
        }
    };
    // On an early error the rest of the export is not read, so rpmdb is stopped. At the end of
    // the stream it is ending by itself, but it gets only `EXIT_AFTER_EXPORT` for that.
    let early_error = kept.is_err() && !ended;
    let signalled = if early_error {
        life(&child) == Life::Runs
    } else {
        !exited_within(&child, EXIT_AFTER_EXPORT)
    };
    if signalled {
        stop(&child);
    }
    let messages_cut = until_sent(&messages, &child, &mut grace_spent, None).err();
    let messages = {
        let said = said
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        said[said.len().saturating_sub(crate::proc::STDERR_KEPT)..].to_vec()
    };
    // Every kill of the group is done: only now is rpmdb reaped and its pid, the group's id,
    // free.
    let status = crate::proc::wait_within(&mut child, "rpmdb --exportdb", Duration::MAX)?
        .context("waiting for rpmdb --exportdb")?;
    let said = said_text(&messages, messages_cut);
    // Before the quote of rpmdb's words, which ends the error.
    let way_out = match &kept {
        Err(e) if e.is::<tool::PastLimit>() => tool::WAY_OUT,
        _ => "",
    };
    let ended = tool::ended(status, cap);
    // rpmdb can exit by itself between the check and the signal, so only the reaped status
    // tells whether scratchsmith ended it: by the signal it sent, or by the closed pipe. Once the
    // output reached its end, a signalled rpmdb that fails at all was stopped: one that catches
    // SIGTERM may exit with any code (1, say). An rpmdb that fails by itself in the instant
    // before the signal reads as stopped too, which its 5 s wait already explains. After an
    // early error, only the signal counts.
    let stopped = (signalled
        && (ended_by(status, &[libc::SIGTERM, libc::SIGKILL])
            || (!early_error && !status.success())))
        || (early_error && ended_by(status, &[libc::SIGPIPE]));
    // When this code stopped rpmdb, its status says nothing. The bad output, or the wait, is
    // the cause, and rpmdb's words go with it.
    if stopped {
        let cause = match kept {
            Err(e) => e,
            Ok(_) => anyhow!(
                "rpmdb --exportdb ended its output but did not exit within {}",
                crate::proc::limit_text(EXIT_AFTER_EXPORT)
            ),
        };
        bail!("{cause:#}, so scratchsmith stopped rpmdb --exportdb ({status}){way_out}. {said}");
    }
    if !status.success() {
        // Not stopped, yet signalled: only after an early error, so `kept` holds the cause. An
        // rpmdb that exits with a code of its own (`trap 'exit 1' TERM`) may have failed by
        // itself or on the signal, so the error keeps the cause and says the signal came first.
        let after = if signalled {
            " after scratchsmith had sent it SIGTERM"
        } else {
            ""
        };
        match kept {
            // Output cut short inside a header is what the failure explains, so the failure
            // wins. Bytes that are no header list are a cause of their own: both are named.
            Err(cause) if !cut_short => {
                bail!("{cause:#}, and rpmdb --exportdb failed ({ended}){after}{way_out}. {said}")
            }
            // An old rpm (4.11 on CentOS 7 and Amazon Linux 2) has no `--exportdb`. It answers
            // every `rpm -qf`, then prints no header, exits 1, and popt's one line is "rpmdb:
            // --exportdb: unknown option" (LC_ALL=C, rpm 4.11.3 on centos:7). Any other failure
            // with no header is no rpm 4.11.
            Ok(_)
                if count == 0
                    && status.code() == Some(1)
                    && String::from_utf8_lossy(&messages)
                        .lines()
                        .any(|l| l == "rpmdb: --exportdb: unknown option") =>
            {
                return Err(NoExportdb(format!(
                    "rpmdb --exportdb failed ({status}). The package records need an rpm that \
                     has --exportdb, which rpm 4.11 does not; --packages report works without \
                     them. {said}"
                ))
                .into())
            }
            _ => bail!("rpmdb --exportdb failed ({ended}). {said}"),
        }
    }
    let (kept, matched) = match kept {
        Err(e) if !way_out.is_empty() => bail!("{e:#}{way_out}"),
        kept => kept?,
    };
    no_header_lost(wanted, &matched)?;
    Ok(kept)
}

fn spawn_export(from: Source) -> Result<(std::process::Child, tool::Cap)> {
    let mut command = rpm_in(from.root, "rpmdb");
    command
        .arg("--exportdb")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // A group of its own, so what rpmdb leaves behind is killed with it. Not `proc::own_group`:
    // its parent-death SIGKILL is the lock risk named above `rpm_query`. Watched instead, so a
    // Ctrl-C, which no longer reaches a group of its own, is passed on to the group. A private copy
    // has no lock that matters.
    if from.deadline.is_some() {
        tool::confine(&mut command, from)?;
    } else {
        std::os::unix::process::CommandExt::process_group(&mut command, 0);
    }
    let child = crate::proc::spawn_watched(&mut command).context("running rpmdb --exportdb")?;
    let cap = tool::Cap::of(&child, "rpmdb", from.deadline);
    Ok((child, cap))
}

// The pipes of a spawned rpmdb. Both are piped, so neither is missing. If one were, rpmdb is
// stopped and reaped, so no return leaves it running, or its pid watched.
fn take_pipes(
    child: &mut std::process::Child,
) -> Result<(std::process::ChildStderr, std::process::ChildStdout)> {
    let (Some(stderr), Some(stdout)) = (child.stderr.take(), child.stdout.take()) else {
        stop(child);
        crate::proc::reap(child);
        bail!("rpmdb --exportdb has no stderr or stdout");
    };
    Ok((stderr, stdout))
}

// Why rpmdb's output was not read whole, and whether its end was reached.
fn unread_export(why: Unsent) -> (anyhow::Error, bool) {
    match why {
        // rpmdb is gone, so its own output is whole, but the pipe stays open.
        Unsent::Open => (
            anyhow!(
                "rpmdb --exportdb exited, but a process it left behind still held its output open"
            ),
            true,
        ),
        // Not known to be read to its end. A check that fails stops nothing (`life`).
        Unsent::Unchecked => (
            anyhow!(
                "rpmdb --exportdb's output did not end, and scratchsmith could not check whether \
                 rpmdb still runs"
            ),
            false,
        ),
        // Not read to its end: an early error, so a running rpmdb is stopped.
        Unsent::Late(deadline) => (deadline.error(), false),
        Unsent::ReaderFailed => (anyhow!("the reader of rpmdb's output failed"), false),
    }
}

/// The records failed as an rpm with no `rpmdb --exportdb` (rpm 4.11) fails: rpmdb printed no
/// header, exited 1, and called `--exportdb` an unknown option in a line of its own. The
/// default `--packages` goes without the records quietly for this cause alone; any other cause
/// warns.
#[derive(Debug)]
pub(crate) struct NoExportdb(String);

impl std::fmt::Display for NoExportdb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NoExportdb {}

// Whether `status` is an end by one of `signals`, or by the exit code 128 + signal that rpm
// 4.14 and 4.16 give when they catch it (143 for SIGTERM).
fn ended_by(status: std::process::ExitStatus, signals: &[i32]) -> bool {
    use std::os::unix::process::ExitStatusExt;
    signals
        .iter()
        .any(|&s| status.signal() == Some(s) || status.code() == Some(128 + s))
}

// rpmdb's stdout closes as it exits, so past this an rpmdb at the end of its export is stuck.
const EXIT_AFTER_EXPORT: Duration = Duration::from_secs(5);

// rpmdb's own pipes close as it exits, so what holds one past this is a process it left
// behind. proc's grace, once before the kill of the group and once after it for each pipe,
// is 6 s at worst (a process outside the group holds both pipes), near the 5 s + 2 s that a
// stuck rpmdb already costs.
const PIPES_AFTER_EXIT: Duration = crate::proc::GRACE;

// Why a pipe's reader thread sent nothing.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Unsent {
    // rpmdb has exited, and the pipe is still open past the grace: a process it left behind
    // holds it, one outside its group once the group has been killed.
    Open,
    // The check whether rpmdb runs failed (`Life::Unknown`), and the pipe is still open.
    Unchecked,
    // The thread ended without sending: it panicked.
    ReaderFailed,
    // rpmdb still runs at the deadline.
    Late(Deadline),
}

// What a pipe's reader thread sends on `sent`. While rpmdb runs, only `deadline` limits the wait.
// Once rpmdb has exited, the pipe gets `PIPES_AFTER_EXIT` to close; then rpmdb's group is killed,
// once (`grace_spent`), and the pipe gets `PIPES_AFTER_EXIT` more. rpmdb must not be reaped yet.
// `packages::tool` waits for its tools in the same way.
pub(crate) fn until_sent<T>(
    sent: &std::sync::mpsc::Receiver<T>,
    child: &std::process::Child,
    grace_spent: &mut bool,
    deadline: Option<Deadline>,
) -> Result<T, Unsent> {
    use std::sync::mpsc::RecvTimeoutError;
    let gone = loop {
        match sent.recv_timeout(Duration::from_millis(20)) {
            Ok(value) => return Ok(value),
            Err(RecvTimeoutError::Disconnected) => return Err(Unsent::ReaderFailed),
            Err(RecvTimeoutError::Timeout) => match life(child) {
                Life::Runs => {
                    if let Some(deadline) = deadline.filter(|d| d.passed()) {
                        return Err(Unsent::Late(deadline));
                    }
                }
                gone => break gone,
            },
        }
    };
    if !*grace_spent {
        if let Ok(value) = sent.recv_timeout(PIPES_AFTER_EXIT) {
            return Ok(value);
        }
        // Only an rpmdb known to be unreaped still holds its pid as the group's id.
        if gone == Life::Exited {
            crate::proc::kill_group(child);
        }
        *grace_spent = true;
    }
    match sent.recv_timeout(PIPES_AFTER_EXIT) {
        Ok(value) => Ok(value),
        Err(RecvTimeoutError::Disconnected) => Err(Unsent::ReaderFailed),
        Err(RecvTimeoutError::Timeout) if gone == Life::Unknown => Err(Unsent::Unchecked),
        Err(RecvTimeoutError::Timeout) => Err(Unsent::Open),
    }
}

// "Its messages:" and rpmdb's words, said to be cut when their reader did not reach the end.
fn said_text(messages: &[u8], cut: Option<Unsent>) -> String {
    let quoted = crate::proc::quote_output(messages, crate::proc::QUOTED_LINES);
    match cut {
        None => format!("Its messages:{quoted}"),
        Some(Unsent::Open) => format!(
            "Its messages, cut short because a process it left behind still held its stderr \
             open:{quoted}"
        ),
        Some(Unsent::Unchecked) => format!(
            "Its messages, cut short because scratchsmith could not check whether rpmdb still \
             runs:{quoted}"
        ),
        Some(Unsent::ReaderFailed | Unsent::Late(_)) => {
            format!("Its messages, cut short because their reader failed:{quoted}")
        }
    }
}

// Stop an rpmdb whose output is no longer read: SIGTERM to its group first, since a SIGKILL to
// an rpm that reads a Berkeley DB can leave stale locks, then SIGKILL to the group after proc's
// grace. The caller reaps it.
fn stop(child: &std::process::Child) {
    let pid = rustix::process::Pid::from_child(child);
    let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::TERM);
    // Ended includes a failed check, after which the pid may no longer be held.
    if !exited_within(child, crate::proc::GRACE) {
        crate::proc::kill_group(child);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Life {
    Runs,
    // Exited and unreaped: its pid is still its group's id.
    Exited,
    // The check failed. It counts as ended, and the reap reports it, but the pid may no longer
    // be held, so its group is not killed.
    Unknown,
}

// Whether `child` runs, checked without reaping it: while it is unreaped, its pid stays its
// group's id, so `kill_group` cannot reach another group.
fn life(child: &std::process::Child) -> Life {
    use rustix::process::{waitid, WaitId, WaitIdOptions};
    let pid = rustix::process::Pid::from_child(child);
    let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
    match waitid(WaitId::Pid(pid), options) {
        Ok(None) => Life::Runs,
        Ok(Some(_)) => Life::Exited,
        Err(_) => Life::Unknown,
    }
}

// Whether `child` ends within `limit` (any `life` but `Runs`), without reaping it.
fn exited_within(child: &std::process::Child, limit: Duration) -> bool {
    let until = Instant::now() + limit;
    loop {
        if life(child) != Life::Runs {
            return true;
        }
        if Instant::now() >= until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

// At most this many rpm queries run at once. Each one opens the database read-only.
const QUERIES_AT_ONCE: usize = 8;

// `query` over every job, on up to `QUERIES_AT_ONCE` threads, with the answers in job order.
// Not capped by the CPU count: the threads mostly wait on their rpm, so they overlap on one CPU
// too. Jobs are taken in order, after a failure workers stop taking jobs, and every job taken
// has finished, its rpm waited for, before this returns. So every job before the first failed
// one has an answer, and the error is the one a loop would meet first, at any pace.
fn in_parallel<J: Sync, A: Send>(
    jobs: &[J],
    query: impl Fn(&J) -> Result<A> + Sync,
) -> Result<Vec<A>> {
    in_parallel_with(jobs, query, || Ok(std::thread::Builder::new()))
}

// `in_parallel` with each helper thread's builder from `new_thread`, so a test can refuse
// threads the way the OS does.
fn in_parallel_with<J: Sync, A: Send>(
    jobs: &[J],
    query: impl Fn(&J) -> Result<A> + Sync,
    mut new_thread: impl FnMut() -> std::io::Result<std::thread::Builder>,
) -> Result<Vec<A>> {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
    let threads = QUERIES_AT_ONCE.min(jobs.len());
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let work = || {
        let mut mine = Vec::new();
        while !failed.load(Relaxed) {
            let i = next.fetch_add(1, Relaxed);
            let Some(job) = jobs.get(i) else { break };
            let answer = query(job);
            failed.fetch_or(answer.is_err(), Relaxed);
            mine.push((i, answer));
        }
        mine
    };
    let mut answers: Vec<Option<Result<A>>> =
        std::iter::repeat_with(|| None).take(jobs.len()).collect();
    std::thread::scope(|scope| {
        // The calling thread is one worker. A thread the OS refuses (a pids cgroup,
        // RLIMIT_NPROC) is not an error: the workers that did start do its share. The same
        // limit can still refuse an rpm fork, which fails the lookup with "running rpm".
        let helpers: Vec<_> = (1..threads)
            .map_while(|_| new_thread().and_then(|b| b.spawn_scoped(scope, work)).ok())
            .collect();
        let mut done = vec![work()];
        for helper in helpers {
            done.push(
                helper
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
            );
        }
        for (i, answer) in done.into_iter().flatten() {
            answers[i] = Some(answer);
        }
    });
    // Taken jobs are a prefix, so a job never taken comes after the first error.
    answers
        .into_iter()
        .map(|answer| answer.context("an rpm query was never run")?)
        .collect()
}

// What rpm printed with exit 0: the rows on stdout, and its messages on stderr.
struct Answer {
    rows: String,
    said: String,
}

// On the host's own database, an `rpm_query` child is not watched by `proc` and not killed on a
// SIGTERM to scratchsmith: it is a read-only query of about 20 ms, and a SIGKILL to an rpm 4.11
// reader can leave stale Berkeley DB locks. On a private copy, which can hold anything, it has a
// deadline and is killed at it, or with scratchsmith (`packages::tool`).
// Ctrl-C reaches the host's queries through the process group.
// `rpmdb --exportdb` runs in a group of its own (TASK-617), watched, so a signal to
// scratchsmith is passed on to that group, then SIGKILL after proc's grace, as `stop` does.
// On the host's own database it is not spawned with `proc::dies_with_scratchsmith` (TASK-580):
// that SIGKILL comes with no SIGTERM first, the lock risk. Once scratchsmith is gone, the next
// write to the closed pipe ends an rpmdb that is still writing.
// Run one rpm query. `None` is rpm's own "no": exit 1 AND the sentence it prints for that
// case (`no_answer`, under LC_ALL=C). Exit 1 alone is not enough, because rpm uses it for
// every failed argument, a database that will not open included, and a broken database must
// never read as "nothing is owned". Anything else is an error with rpm's own words.
fn rpm_query(
    from: Source,
    args: &[&str],
    subject: &std::ffi::OsStr,
    no_answer: &str,
) -> Result<Option<Answer>> {
    let mut command = rpm_in(from.root, "rpm");
    let out = tool::output(command.args(args).arg(subject), from)?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr);
    match out.status.code() {
        Some(0) => Ok(Some(Answer {
            rows: stdout,
            said: stderr.into_owned(),
        })),
        Some(1) if said_no(&stdout, &stderr, no_answer, &subject.to_string_lossy()) => Ok(None),
        _ => bail!(
            "rpm {} failed ({}):{}",
            args[0],
            out.ended(),
            crate::proc::quote_output(
                format!("{}\n{}", stdout.trim(), stderr.trim()).as_bytes(),
                crate::proc::QUOTED_LINES
            )
        ),
    }
}

// rpm's negative answer, on either stream: `-qf` prints it on stdout, and for a path that
// does not exist it prints `file <path>: No such file or directory` on stderr, which is the
// same "no owner". That second form must name the SUBJECT: rpm puts the same errno text in
// the message for a database it cannot open, and that one is not a "no".
fn said_no(stdout: &str, stderr: &str, no_answer: &str, subject: &str) -> bool {
    stdout.contains(no_answer)
        || stderr.contains(no_answer)
        || stderr.contains(&format!("{subject}: No such file or directory"))
}

// One `ROW` line into the package key and its source package name. A line that is not a
// row (rpm prints "file ... is not owned by any package" on stdout) yields nothing.
fn parse_row(line: &str) -> Option<(Nevra, String)> {
    let fields: Vec<&str> = line.split('\t').collect();
    let [name, epoch, version, release, arch, source_rpm] = fields[..] else {
        return None;
    };
    let nevra = Nevra {
        name: name.to_string(),
        epoch: epoch.parse().ok()?,
        version: version.to_string(),
        release: release.to_string(),
        arch: arch.to_string(),
    };
    Some((nevra, source_name(source_rpm)))
}

// `glibc-2.43-9.fc44.src.rpm` -> `glibc`: the source package's name, which is the name an
// advisory uses. The version and the release are the last two dash-separated parts. A value
// that does not have that shape is kept whole, so nothing is guessed.
fn source_name(source_rpm: &str) -> String {
    let stem = source_rpm
        .strip_suffix(".src.rpm")
        .or_else(|| source_rpm.strip_suffix(".nosrc.rpm"))
        .unwrap_or(source_rpm);
    let mut parts = stem.rsplitn(3, '-');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(_release), Some(_version), Some(name)) if !name.is_empty() => name.to_string(),
        _ => source_rpm.to_string(),
    }
}

// The eight bytes every exported header starts with: the three magic bytes, the format
// version, and four reserved bytes.
const MAGIC: [u8; 8] = [0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0];
// Header tags, and the two data types they are read as.
const TAG_NAME: u32 = 1000;
const TAG_VERSION: u32 = 1001;
const TAG_RELEASE: u32 = 1002;
const TAG_EPOCH: u32 = 1003;
const TAG_ARCH: u32 = 1022;
const TYPE_INT32: u32 = 4;
const TYPE_STRING: u32 = 6;

// rpm's own limits on one header: `HEADER_TAGS_MAX` and `HEADER_DATA_MAX` in rpm's
// lib/header.c (4.14 on; lib/header.cc in rpm 6). rpm refuses a header past them, so a cap
// at the same values refuses nothing rpm accepts. rpm 4.11 allowed less data (16 MiB). A
// header over them is an error before anything is allocated for it.
const MAX_HEADER_ENTRIES: usize = 0xffff;
const MAX_HEADER_DATA: usize = 0x0fff_ffff;

/// A header list read one header at a time.
///
/// A header is the magic, an entry count, a data length, that many 16-byte index entries,
/// and the data. The counts are checked against rpm's limits before the body is read, and the
/// body grows only as its bytes arrive. So a damaged or hostile list allocates little ahead of
/// its bytes: a read buffer of at most 64 KiB, kept from one header to the next, and the
/// header's `Vec`, which can hold up to about twice the bytes sent for it as it grows. A list
/// that ends inside a header, or is not a header list, is an error.
struct Headers<R> {
    from: R,
    // The list was read to its end: a read returned no bytes.
    ended: bool,
    // Whole headers read, wanted or not.
    count: usize,
    // The list ended inside a header: in a lead that starts as one does, or in its body.
    cut_short: bool,
    // The read buffer, kept from one header to the next.
    chunk: Vec<u8>,
}

impl<R: std::io::Read> Headers<R> {
    fn new(from: R) -> Self {
        Headers {
            from,
            ended: false,
            count: 0,
            cut_short: false,
            chunk: Vec::new(),
        }
    }

    // Up to `buf.len()` bytes, fewer only at the end of the list.
    fn fill(&mut self, buf: &mut [u8]) -> Result<usize> {
        let mut got = 0;
        while got < buf.len() {
            match self.from.read(&mut buf[got..]) {
                Ok(0) => {
                    self.ended = true;
                    break;
                }
                Ok(n) => got += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e).context("reading the rpm header list"),
            }
        }
        Ok(got)
    }

    /// The next header, or `None` at the end of the list.
    fn next_header(&mut self) -> Result<Option<Vec<u8>>> {
        let mut lead = [0u8; 16];
        match self.fill(&mut lead)? {
            0 => return Ok(None),
            16 if lead[..8] == MAGIC => {}
            // The list ended inside a lead that starts as a header does.
            n @ 1..=15 if lead[..n.min(8)] == MAGIC[..n.min(8)] => {
                self.cut_short = true;
                bail!("a header runs past the end of the header list");
            }
            _ => bail!("rpmdb --exportdb did not print a header list"),
        }
        let entries = be32(&lead, 8).context("a header is cut short")? as usize;
        let data = be32(&lead, 12).context("a header is cut short")? as usize;
        if entries > MAX_HEADER_ENTRIES || data > MAX_HEADER_DATA {
            bail!(
                "a header declares {entries} entries and {data} bytes of data, over rpm's own \
                 limits of {MAX_HEADER_ENTRIES} and {MAX_HEADER_DATA}"
            );
        }
        let body = entries * 16 + data;
        let mut header = lead.to_vec();
        // One buffer for every header, grown to the largest read so far.
        let mut chunk = std::mem::take(&mut self.chunk);
        let want = body.min(64 * 1024);
        if chunk.len() < want {
            // Exact, or growing from an earlier, smaller header could double it past 64 KiB.
            chunk.reserve_exact(want - chunk.len());
            chunk.resize(want, 0);
        }
        let read = self.read_body(&mut header, 16 + body, &mut chunk);
        self.chunk = chunk;
        read?;
        self.count += 1;
        Ok(Some(header))
    }

    // Read into `header` until it is `len` bytes long, through `chunk`.
    fn read_body(&mut self, header: &mut Vec<u8>, len: usize, chunk: &mut [u8]) -> Result<()> {
        while header.len() < len {
            let want = (len - header.len()).min(chunk.len());
            let got = self.fill(&mut chunk[..want])?;
            header.extend_from_slice(&chunk[..got]);
            if got < want {
                self.cut_short = true;
                bail!("a header runs past the end of the header list");
            }
        }
        Ok(())
    }
}

// The most bytes of kept headers from a private copy. A database can list one header again and
// again.
const MAX_KEPT: usize = 256 << 20;

/// The headers of `wanted` packages out of a header list, byte for byte and in their original
/// order, and the packages they belong to. The list is read to its end. More than `most` bytes of
/// them is an error.
fn keep_wanted<R: std::io::Read>(
    headers: &mut Headers<R>,
    wanted: &[&Nevra],
    most: usize,
) -> Result<(Vec<u8>, Vec<Nevra>)> {
    let mut kept = Vec::new();
    let mut matched: Vec<Nevra> = Vec::new();
    while let Some(header) = headers.next_header()? {
        if let Some(nevra) = header_nevra(&header).filter(|n| wanted.contains(&n)) {
            if header.len() > most.saturating_sub(kept.len()) {
                bail!(tool::PastLimit(format!(
                    "the headers of the owning packages take more than {} MiB",
                    most >> 20
                )));
            }
            kept.extend_from_slice(&header);
            if !matched.contains(&nevra) {
                matched.push(nevra);
            }
        }
    }
    Ok((kept, matched))
}

/// Every wanted package must have a header. One that does not means the database changed
/// between the two rpm calls, or that this reader misread a header, and either way the records
/// would name fewer packages than the report does. That is an error, not a shorter list.
fn no_header_lost(wanted: &[&Nevra], matched: &[Nevra]) -> Result<()> {
    if let Some(lost) = wanted.iter().find(|w| !matched.contains(w)) {
        bail!(
            "the rpm database has no header for {}, which rpm named as an owner",
            crate::display::escape_for_display(&format!(
                "{}-{}-{}.{}",
                lost.name, lost.version, lost.release, lost.arch
            ))
        );
    }
    Ok(())
}

// `keep_wanted` and `no_header_lost` over a list in memory.
#[cfg(test)]
fn filter_headers(list: &[u8], wanted: &[&Nevra]) -> Result<Vec<u8>> {
    let (kept, matched) = keep_wanted(&mut Headers::new(list), wanted, usize::MAX)?;
    no_header_lost(wanted, &matched)?;
    Ok(kept)
}

/// The package name of every header in a header list, in order, with `None` for a header
/// that carries no readable key. A byte-level entry point for fuzzing: it runs the reader that
/// `--packages` reads `rpmdb --exportdb` with, and the same field reads, on any bytes.
///
/// # Errors
///
/// Fails when `list` is not a header list, is cut short, or declares a header over rpm's limits.
pub fn header_names(list: &[u8]) -> Result<Vec<Option<String>>> {
    let mut names = Vec::new();
    let mut headers = Headers::new(list);
    while let Some(header) = headers.next_header()? {
        names.push(header_nevra(&header).map(|n| n.name));
    }
    Ok(names)
}

/// Every row that rpm prints for `--packages`, in order: the name, epoch, version, release and
/// arch, then the source package name. A text-level entry point for fuzzing: it runs the row
/// parser that `owners` reads `rpm -q` and `rpm -qf` with, on any text.
#[must_use]
pub fn row_fields(text: &str) -> Vec<[String; 6]> {
    text.lines()
        .filter_map(parse_row)
        .map(|(n, source)| {
            let epoch = n.epoch.to_string();
            [n.name, epoch, n.version, n.release, n.arch, source]
        })
        .collect()
}

fn be32(bytes: &[u8], at: usize) -> Option<u32> {
    let raw = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes(raw.try_into().ok()?))
}

// Read the package key out of one header. `None` when a field is absent or malformed: such
// a header matches no wanted package and is left out.
fn header_nevra(header: &[u8]) -> Option<Nevra> {
    let entries = be32(header, 8)? as usize;
    let data_start = 16usize.checked_add(entries.checked_mul(16)?)?;
    let data = header.get(data_start..)?;
    let string = |offset: u32| -> Option<String> {
        let from = data.get(offset as usize..)?;
        let end = from.iter().position(|&b| b == 0)?;
        String::from_utf8(from[..end].to_vec()).ok()
    };
    let (mut name, mut version, mut release, mut arch) = (None, None, None, None);
    let mut epoch = 0u32;
    for i in 0..entries {
        let at = 16 + i * 16;
        let (tag, kind, offset) = (
            be32(header, at)?,
            be32(header, at + 4)?,
            be32(header, at + 8)?,
        );
        match (tag, kind) {
            (TAG_NAME, TYPE_STRING) => name = string(offset),
            (TAG_VERSION, TYPE_STRING) => version = string(offset),
            (TAG_RELEASE, TYPE_STRING) => release = string(offset),
            (TAG_ARCH, TYPE_STRING) => arch = string(offset),
            (TAG_EPOCH, TYPE_INT32) => epoch = be32(data, offset as usize)?,
            _ => {}
        }
    }
    Some(Nevra {
        name: name?,
        epoch,
        version: version?,
        release: release?,
        arch: arch?,
    })
}

/// Build an rpm database from `headers` and return its files as `(file name, bytes)`.
///
/// The database is built in a private temporary root, never in the staged tree. rpm opens
/// its database by name and follows whatever is at that name, and the staged tree can hold
/// links and files the user asked for, so rpm is not pointed at it at all. The caller places
/// the bytes with the same checks as every other record.
///
/// rpm leaves working files beside the database: its lock, for the sqlite backend a
/// shared-memory index and a write-ahead log that is empty once rpm has finished, and for the
/// Berkeley DB backend an environment lock and region files. None is
/// part of the data and a reader rebuilds what it needs, so they are left behind here. For
/// the sqlite backend that leaves one file.
///
/// # Errors
///
/// Fails when the private directory cannot be used, and when rpm or rpmdb is missing, fails,
/// writes no database or runs past `deadline`. With one, `confined` is that of [`Source`].
pub(crate) fn build_database(
    headers: &[u8],
    deadline: Option<Deadline>,
    confined: bool,
) -> Result<Vec<(std::ffi::OsString, Vec<u8>)>> {
    let tmp = crate::proc::DirAtSignal::new(|| crate::tempdir::private_tempdir(".tmp"))
        .context("creating a directory to build the rpm database in")?;
    // rpm ignores a `--root` that is not absolute and would then write to the HOST database
    // path, so the root is made absolute first. A failure to do so is an error, never a
    // fallback to the path as given.
    let root = std::fs::canonicalize(tmp.path())
        .with_context(|| format!("resolving {}", crate::display::printable(tmp.path())))?;
    if !root.is_absolute() || root == Path::new("/") {
        bail!(
            "refusing to build the rpm database in {}",
            crate::display::printable(&root)
        );
    }
    let db_dir = db_dir_in(&root).context("asking rpm where its database lives")?;
    // Not `rpm_in`: that drops `--root` for `/`, and this one must always name the private root.
    let mut command = rpm_command("rpmdb");
    command.arg("--importdb").arg("--root").arg(&root);
    // If rpmdb exits early the write fails with a broken pipe, which is held in `fed` so that
    // rpm's own words are reported first.
    let to = Source {
        root: &root,
        deadline,
        confined,
    };
    let (out, fed) = tool::feed(&mut command, "rpmdb --importdb", headers, to)?;
    if !out.status.success() {
        bail!(
            "rpmdb --importdb failed ({}):{}",
            out.ended(),
            crate::proc::quote_output(&out.stderr, crate::proc::QUOTED_LINES)
        );
    }
    fed.context("writing the package headers to rpmdb")?;

    let files = read_database(&root, &db_dir)
        .with_context(|| format!("reading {}", crate::display::printable(&db_dir)))?;
    if files.is_empty() {
        bail!("rpmdb --importdb wrote no database");
    }
    Ok(files)
}

// The files of the new database in `db_dir` below `root`, sorted. No link below `root` is followed, and
// each file is checked and read through one open file.
fn read_database(
    root: &Path,
    db_dir: &Path,
) -> std::io::Result<Vec<(std::ffi::OsString, Vec<u8>)>> {
    use rustix::fs::{openat, statat, AtFlags, FileType, Mode, OFlags};
    use std::os::unix::ffi::OsStrExt;
    let folder = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let mut dir = rustix::fs::open(root, folder, Mode::empty())?;
    for part in db_dir.strip_prefix(root).unwrap_or(db_dir).components() {
        let part = part.as_os_str();
        dir = openat(&dir, part, folder | OFlags::NOFOLLOW, Mode::empty())?;
    }
    let mut files = Vec::new();
    for entry in rustix::fs::Dir::read_from(&dir)? {
        let entry = entry?;
        let name = std::ffi::OsStr::from_bytes(entry.file_name().to_bytes());
        let text = name.to_string_lossy();
        // First, because the open of a device can do something.
        let stat = statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
        // `__db.NNN` are the Berkeley DB backend's region files: per-machine state, not
        // data, and rebuilt by a reader like the others. `.dbenv.lock` is that backend's
        // environment lock, the counterpart of `.rpm.lock`, and never holds data.
        let working_file = text == ".rpm.lock"
            || text == ".dbenv.lock"
            || text.starts_with("__db.")
            || text.ends_with("-shm")
            || (text.ends_with("-wal") && stat.st_size == 0);
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile || working_file {
            continue;
        }
        // NONBLOCK: a pipe must not hold up the open.
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY;
        let file = openat(&dir, name, flags | OFlags::CLOEXEC, Mode::empty())?;
        let file = std::fs::File::from(file);
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(std::io::Error::other("a file changed during the read"));
        }
        let mut bytes = Vec::new();
        // No more than this size, so that the read has an end.
        std::io::Read::read_to_end(&mut std::io::Read::take(file, meta.len()), &mut bytes)?;
        files.push((name.to_owned(), bytes));
    }
    files.sort();
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Each reason the export was not read whole has its own words. Only an open pipe after
    // rpmdb's exit means its own output reached its end.
    #[test]
    fn unread_export_names_each_reason() {
        for (why, words, ended) in [
            (
                Unsent::Open,
                "rpmdb --exportdb exited, but a process it left behind still held its output open",
                true,
            ),
            (
                Unsent::Unchecked,
                "rpmdb --exportdb's output did not end, and scratchsmith could not check whether \
                 rpmdb still runs",
                false,
            ),
            (
                Unsent::ReaderFailed,
                "the reader of rpmdb's output failed",
                false,
            ),
        ] {
            let (error, reached) = unread_export(why);
            assert_eq!(error.to_string(), words, "{why:?}");
            assert_eq!(reached, ended, "{why:?}");
        }
    }

    #[test]
    fn a_new_database_is_read_without_following_a_link() {
        use std::os::unix::fs::symlink;
        let tmp = crate::tempdir::private_tempdir(".tmp").unwrap();
        let root = tmp.path().join("root");
        let other = tmp.path().join("other");
        let db = root.join("var/lib/rpm");
        for dir in [&db, &other] {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(dir.join("rpmdb.sqlite"), "data").unwrap();
        }
        std::fs::write(db.join("rpmdb.sqlite-wal"), "").unwrap();
        std::fs::write(db.join(".rpm.lock"), "x").unwrap();
        symlink(other.join("rpmdb.sqlite"), db.join("link")).unwrap();
        rustix::fs::mkfifoat(rustix::fs::CWD, db.join("pipe"), rustix::fs::Mode::RUSR).unwrap();
        let files = read_database(&root, &db).unwrap();
        assert_eq!(files, [("rpmdb.sqlite".into(), b"data".to_vec())]);
        // A link in place of the folder, or of one above it.
        for (link, to) in [("var/lib/rpm", "."), ("var/lib", "sub"), ("var", "sub")] {
            let link = root.join(link);
            std::fs::remove_dir_all(&link).unwrap();
            let rest = db.strip_prefix(&link).unwrap();
            let to = other.join(to);
            std::fs::create_dir_all(to.join(rest)).unwrap();
            symlink(&to, &link).unwrap();
            assert!(std::fs::read_dir(&db).is_ok(), "the link leads nowhere");
            read_database(&root, &db).unwrap_err();
            std::fs::remove_file(&link).unwrap();
            std::fs::create_dir_all(&link).unwrap();
        }
    }

    // A child without both pipes is refused, and stopped and reaped first: nothing runs on. The
    // sleep is short, so a failed run leaves nothing for long, and the stop beats its end.
    #[test]
    fn take_pipes_stops_and_reaps_a_child_without_its_pipes() {
        use std::os::unix::process::ExitStatusExt;
        let mut command = std::process::Command::new("/bin/sleep");
        command
            .arg("5")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        std::os::unix::process::CommandExt::process_group(&mut command, 0);
        let mut child = crate::proc::spawn_watched(&mut command).unwrap();
        let started = Instant::now();
        let error = take_pipes(&mut child).unwrap_err();
        assert!(
            error.to_string().contains("has no stderr or stdout"),
            "{error}"
        );
        // After the reap, waitid finds no such child (ECHILD), so `life` reports Unknown. An
        // unreaped zombie would read as Exited. `try_wait` then gives the kept status.
        assert_eq!(life(&child), Life::Unknown, "not reaped");
        let status = child
            .try_wait()
            .unwrap()
            .expect("take_pipes reaped the child");
        assert_eq!(status.signal(), Some(libc::SIGTERM), "{status}");
        assert!(started.elapsed() < Duration::from_secs(4));
    }

    // Each reason a reader stopped short has its own words, and rpmdb's words follow.
    #[test]
    fn said_text_names_why_the_messages_are_cut() {
        for (cut, words) in [
            (None, "Its messages: rpmdb: gone"),
            (
                Some(Unsent::Open),
                "a process it left behind still held its stderr open: rpmdb: gone",
            ),
            (
                Some(Unsent::Unchecked),
                "scratchsmith could not check whether rpmdb still runs: rpmdb: gone",
            ),
            (
                Some(Unsent::ReaderFailed),
                "their reader failed: rpmdb: gone",
            ),
        ] {
            let said = said_text(b"rpmdb: gone\n", cut);
            assert!(said.contains(words), "{cut:?}: {said}");
            assert!(said.ends_with("rpmdb: gone"), "{cut:?}: {said}");
        }
        let unchecked = said_text(b"x", Some(Unsent::Unchecked));
        assert!(!unchecked.contains("left behind"), "{unchecked}");
    }

    // TASK-482. Without `--sysroot` rpm and rpmdb get no `--root`. Under one they get the root of the
    // private copy.
    #[test]
    fn rpm_names_a_root_only_under_a_sysroot() {
        for program in ["rpm", "rpmdb"] {
            let args = |root: &str| {
                rpm_in(Path::new(root), program)
                    .get_args()
                    .map(|a| a.to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
            };
            assert!(args("/").is_empty(), "{program}: {:?}", args("/"));
            assert_eq!(args("/srv/root"), ["--root", "/srv/root"], "{program}");
        }
    }

    #[test]
    fn the_database_path_cache_keeps_only_an_answer() {
        let cache = OnceLock::new();
        let calls = std::cell::Cell::new(0);
        let probe = |answer: Option<&str>| {
            calls.set(calls.get() + 1);
            answer.map(PathBuf::from)
        };
        assert_eq!(cached(&cache, || probe(None)), None);
        assert_eq!(
            cached(&cache, || probe(Some("/var/lib/rpm"))),
            Some(PathBuf::from("/var/lib/rpm")),
            "a failure must not be kept"
        );
        assert_eq!(
            cached(&cache, || probe(Some("/elsewhere"))),
            Some(PathBuf::from("/var/lib/rpm"))
        );
        assert_eq!(calls.get(), 2, "the probe ran again after an answer");
    }

    #[test]
    fn parallel_queries_answer_in_order_and_fail_as_a_loop_would() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        use std::time::Duration;
        let jobs: Vec<usize> = (0..40).collect();
        // Each job sleeps a little, longer for low numbers, so they finish out of order.
        let (running, peak) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let answers = in_parallel(&jobs, |&j| {
            peak.fetch_max(running.fetch_add(1, SeqCst) + 1, SeqCst);
            std::thread::sleep(Duration::from_millis(20 + (40 - j as u64)));
            running.fetch_sub(1, SeqCst);
            Ok(j * 2)
        })
        .unwrap();
        assert_eq!(answers, jobs.iter().map(|j| j * 2).collect::<Vec<_>>());
        // The jobs wait more than they work, so they overlap on one CPU too. A host that
        // refuses every helper thread fails here with "1 at once".
        let peak = peak.load(SeqCst);
        assert!(peak > 1 && peak <= QUERIES_AT_ONCE, "{peak} at once");
        assert_eq!(
            in_parallel(&[] as &[usize], |_| Ok(())).unwrap(),
            [] as [(); 0]
        );

        // Job 30 fails early and job 7 fails late: the error is job 7's, the first in order,
        // and every job before it ran, as in a loop. After a failure workers stop taking
        // jobs: a few racing past it is fine, running on to job 99 is not.
        let ran = AtomicUsize::new(0);
        let many: Vec<usize> = (0..100).collect();
        let err = in_parallel(&many, |&j| {
            // Job 7 is slow, and the others take long enough that job 30's failure is seen
            // before any worker comes back for a job.
            std::thread::sleep(Duration::from_millis(if j == 7 { 100 } else { 10 }));
            ran.fetch_add(1, SeqCst);
            match j {
                7 | 30 => bail!("job {j} failed"),
                _ => Ok(j),
            }
        })
        .unwrap_err();
        assert_eq!(err.to_string(), "job 7 failed");
        let ran = ran.load(SeqCst);
        assert!(ran >= 8 && ran < many.len(), "{ran} ran");
    }

    #[test]
    fn a_refused_helper_thread_leaves_its_share_to_the_others() {
        use std::collections::HashSet;
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        use std::sync::{Condvar, Mutex};
        use std::time::Duration;
        // Starts k helper threads, then refuses one, as a pids cgroup or RLIMIT_NPROC does.
        fn refusing_after(
            k: usize,
            asked: &AtomicUsize,
        ) -> impl FnMut() -> std::io::Result<std::thread::Builder> + '_ {
            move || {
                if asked.fetch_add(1, SeqCst) < k {
                    Ok(std::thread::Builder::new())
                } else {
                    Err(std::io::Error::other("refused"))
                }
            }
        }
        for k in [0, 3] {
            let asked = AtomicUsize::new(0);
            let (workers, all_in) = (Mutex::new(HashSet::new()), Condvar::new());
            let jobs: Vec<usize> = (0..20).collect();
            let answers = in_parallel_with(
                &jobs,
                |&j| {
                    let mut seen = workers.lock().unwrap();
                    seen.insert(std::thread::current().id());
                    all_in.notify_all();
                    // Jobs 0..=k hold their worker until k + 1 workers have each taken one, so
                    // every worker that started gets a job, at any pace. The timeout turns a
                    // missing worker into a failed count below, not a hang.
                    if j <= k {
                        let wait = Duration::from_secs(10);
                        let short = |seen: &mut HashSet<_>| seen.len() <= k;
                        seen = all_in.wait_timeout_while(seen, wait, short).unwrap().0;
                    }
                    drop(seen);
                    // Low numbers sleep longer, so the jobs finish out of order.
                    std::thread::sleep(Duration::from_millis(5 + (20 - j as u64)));
                    Ok(j * 2)
                },
                refusing_after(k, &asked),
            )
            .unwrap();
            assert_eq!(answers, jobs.iter().map(|j| j * 2).collect::<Vec<_>>());
            assert_eq!(asked.load(SeqCst), k + 1, "asked again after a refusal");
            let workers = workers.into_inner().unwrap();
            assert_eq!(workers.len(), k + 1, "k = {k}");
            assert!(
                workers.contains(&std::thread::current().id()),
                "the calling thread is a worker"
            );

            // Jobs 7 and 30 fail: the error is job 7's, the first in order, whichever failed
            // first. With no helper the calling thread is a plain loop and stops at job 7. With
            // helpers every job up to 7 ran, and workers stop taking jobs after a failure, so
            // the last job is never reached.
            let ran = Mutex::new(Vec::new());
            let many: Vec<usize> = (0..100).collect();
            let err = in_parallel_with(
                &many,
                |&j| {
                    std::thread::sleep(Duration::from_millis(if j == 7 { 100 } else { 10 }));
                    ran.lock().unwrap().push(j);
                    match j {
                        7 | 30 => bail!("job {j} failed"),
                        _ => Ok(j),
                    }
                },
                refusing_after(k, &AtomicUsize::new(0)),
            )
            .unwrap_err();
            assert_eq!(err.to_string(), "job 7 failed", "k = {k}");
            let mut ran = ran.into_inner().unwrap();
            ran.sort_unstable();
            if k == 0 {
                assert_eq!(ran, (0..=7).collect::<Vec<_>>());
            } else {
                assert!(ran.starts_with(&(0..=7).collect::<Vec<_>>()), "{ran:?}");
                assert!(!ran.contains(&99), "{} ran", ran.len());
            }
        }
    }

    // Build one header the way rpm lays it out: index entries, then the data they point at.
    fn header(name: &str, epoch: Option<u32>, version: &str, release: &str, arch: &str) -> Vec<u8> {
        let len = |n: usize| u32::try_from(n).unwrap();
        let mut index = Vec::new();
        let mut data = Vec::new();
        let string = |tag: u32, value: &str, data: &mut Vec<u8>, index: &mut Vec<u8>| {
            for field in [tag, TYPE_STRING, len(data.len()), 1] {
                index.extend_from_slice(&field.to_be_bytes());
            }
            data.extend_from_slice(value.as_bytes());
            data.push(0);
        };
        string(TAG_NAME, name, &mut data, &mut index);
        string(TAG_VERSION, version, &mut data, &mut index);
        string(TAG_RELEASE, release, &mut data, &mut index);
        string(TAG_ARCH, arch, &mut data, &mut index);
        if let Some(epoch) = epoch {
            // An INT32 is aligned to four bytes in a real header.
            while data.len() % 4 != 0 {
                data.push(0);
            }
            for field in [TAG_EPOCH, TYPE_INT32, len(data.len()), 1] {
                index.extend_from_slice(&field.to_be_bytes());
            }
            data.extend_from_slice(&epoch.to_be_bytes());
        }
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&len(index.len() / 16).to_be_bytes());
        out.extend_from_slice(&len(data.len()).to_be_bytes());
        out.extend_from_slice(&index);
        out.extend_from_slice(&data);
        out
    }

    fn nevra(name: &str, epoch: u32, version: &str, release: &str, arch: &str) -> Nevra {
        Nevra {
            name: name.into(),
            epoch,
            version: version.into(),
            release: release.into(),
            arch: arch.into(),
        }
    }

    #[test]
    fn a_row_parses_and_a_message_line_does_not() {
        let (n, source) =
            parse_row("glibc\t0\t2.43\t9.fc44\tx86_64\tglibc-2.43-9.fc44.src.rpm").unwrap();
        assert_eq!(n, nevra("glibc", 0, "2.43", "9.fc44", "x86_64"));
        assert_eq!(source, "glibc");
        assert_eq!(parse_row("file /x is not owned by any package"), None);
        assert_eq!(parse_row("a\tnot-a-number\tb\tc\td\te"), None);
        // TASK-739. rpm 4.16 prints this row for a header whose name is empty. Without the row,
        // the file would read as owned by no package.
        let (n, source) = parse_row("\t0\t1\t1\tx86_64\tsrc-1-1.src.rpm").unwrap();
        assert_eq!(n, nevra("", 0, "1", "1", "x86_64"));
        assert_eq!(source, "src");
        // The fuzz target's entry point gives the same rows, and skips the message line.
        let text = "no row\nglibc\t0\t2.43\t9.fc44\tx86_64\tglibc-2.43-9.fc44.src.rpm\n";
        assert_eq!(
            row_fields(text),
            [["glibc", "0", "2.43", "9.fc44", "x86_64", "glibc"]]
        );
    }

    #[test]
    fn said_no_reads_exit_1_as_no_only_with_rpm_s_own_sentence() {
        // Exit 1 counts as "no" only with rpm's own sentence for it, on either stream.
        let not_owned = "is not owned by any package";
        let owned_by_none = "file /x is not owned by any package\n";
        assert!(said_no(owned_by_none, "", not_owned, "/x"));
        let gone = "error: file /x: No such file or directory\n";
        assert!(said_no("", gone, not_owned, "/x"));
        let absent = "package nope is not installed\n";
        assert!(said_no(absent, "", "is not installed", "nope"));
        // A database that will not open also exits 1, and must not read as "no owner". Its
        // message can carry the same errno text, so that text counts only with the subject.
        let broken = "error: cannot open Packages database in /var/lib/rpm\n";
        assert!(!said_no("", broken, not_owned, "/x"));
        let old = "error: cannot open Packages index using db5 - No such file or directory (2)\n";
        assert!(!said_no("", old, not_owned, "/x"));
    }

    #[test]
    fn the_source_name_drops_the_version_and_release_only() {
        assert_eq!(source_name("glibc-2.43-9.fc44.src.rpm"), "glibc");
        // A name with dashes of its own keeps them.
        assert_eq!(
            source_name("ca-certificates-2025.2.80-1.fc44.src.rpm"),
            "ca-certificates"
        );
        assert_eq!(source_name("kmod-x-1-2.nosrc.rpm"), "kmod-x");
        // Not that shape: kept whole, not guessed at.
        assert_eq!(source_name("(none)"), "(none)");
        assert_eq!(source_name("odd.src.rpm"), "odd.src.rpm");
    }

    #[test]
    fn only_the_wanted_headers_are_kept_byte_for_byte() {
        let glibc = header("glibc", None, "2.43", "9.fc44", "x86_64");
        let other = header("bash", None, "5.3", "1.fc44", "x86_64");
        // The same name in another architecture is a different package.
        let glibc_i686 = header("glibc", None, "2.43", "9.fc44", "i686");
        // An epoch is part of the key too.
        let epoch = header("openssl", Some(1), "3.5", "2.fc44", "x86_64");
        // A package listed twice is kept twice, in place, as the export has it.
        let list = [&glibc[..], &other, &glibc_i686, &epoch, &glibc].concat();

        let want_glibc = nevra("glibc", 0, "2.43", "9.fc44", "x86_64");
        let want_openssl = nevra("openssl", 1, "3.5", "2.fc44", "x86_64");
        let kept = filter_headers(&list, &[&want_glibc, &want_openssl]).unwrap();
        assert_eq!(kept, [&glibc[..], &epoch, &glibc].concat());

        // The right name with the wrong epoch is not the package. A wanted package with no
        // header is an error: the records must not name fewer packages than the report.
        let no_epoch = nevra("openssl", 0, "3.5", "2.fc44", "x86_64");
        let err = filter_headers(&list, &[&want_glibc, &no_epoch]).unwrap_err();
        assert!(
            format!("{err:#}").contains("openssl-3.5-2.fc44.x86_64"),
            "{err:#}"
        );
        assert!(filter_headers(&[], &[&want_glibc]).is_err());
        // Nothing wanted is nothing kept, from any list.
        assert_eq!(filter_headers(&list, &[]).unwrap(), [] as [u8; 0]);
    }

    // One header listed again and again is kept only up to the cap, and its key once.
    #[test]
    fn the_kept_headers_have_a_cap() {
        let glibc = header("glibc", None, "2.43", "9.fc44", "x86_64");
        let want = nevra("glibc", 0, "2.43", "9.fc44", "x86_64");
        let list = glibc.repeat(3);
        let keep = |most| keep_wanted(&mut Headers::new(&list[..]), &[&want], most);
        let (kept, matched) = keep(list.len()).unwrap();
        assert_eq!((kept, matched.len()), (list.clone(), 1));
        let err = keep(list.len() - 1).unwrap_err();
        assert!(err.to_string().contains("take more than"), "{err}");
        // The kind that `export_headers` gives a way out for.
        assert!(err.is::<tool::PastLimit>());
    }

    // Without a C library among the files, "no owner" can be the plain truth.
    #[test]
    fn no_owner_at_all_is_a_warning_only_with_the_c_library() {
        let warns = |hosts: &[&str]| {
            let files: Vec<_> = hosts
                .iter()
                .map(|host| (PathBuf::from(host), PathBuf::from(host)))
                .collect();
            no_owner_warning(&files).is_some()
        };
        assert!(warns(&["/opt/app", "/usr/lib64/libc.so.6"]));
        assert!(!warns(&["/opt/app", "/usr/lib64/libm.so.6"]));
        assert!(!warns(&["/opt/app/lib/libc.so.6"]));
        assert!(!warns(&[]));
    }

    // TASK-453: a header past rpm's own limits is refused from its 16-byte lead, before its
    // body is read; one at the limits is read, in reads of at most 64 KiB, as bytes arrive.
    #[test]
    fn the_header_cap_is_rpms_own_and_reads_stay_small() {
        // A list, and the largest read asked of it.
        struct Asks<'a>(&'a [u8], usize);
        impl std::io::Read for Asks<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.1 = self.1.max(buf.len());
                self.0.read(buf)
            }
        }
        let lead = |entries: u32, data: u32| {
            let mut lead = MAGIC.to_vec();
            lead.extend_from_slice(&entries.to_be_bytes());
            lead.extend_from_slice(&data.to_be_bytes());
            lead
        };
        for (entries, data) in [(0x1_0000, 0), (0, 0x1000_0000), (u32::MAX, u32::MAX)] {
            let err = header_names(&lead(entries, data)).unwrap_err();
            assert!(format!("{err:#}").contains("over rpm's own"), "{err:#}");
        }
        // At the limits the lead passes, and the list then ends inside the body.
        let at_cap = [lead(0xffff, 0x0fff_ffff), vec![0; 100_000]].concat();
        let mut headers = Headers::new(Asks(&at_cap, 0));
        let err = headers.next_header().unwrap_err();
        assert!(format!("{err:#}").contains("runs past the end"), "{err:#}");
        assert!(headers.cut_short && headers.count == 0);
        assert!(
            headers.from.1 <= 64 * 1024,
            "one read asked for {}",
            headers.from.1
        );
        // The read buffer stays at 64 KiB when a smaller header sized it first (TASK-580).
        let list = [
            lead(0, 40_000),
            vec![0; 40_000],
            lead(0, 70_000),
            vec![0; 70_000],
        ]
        .concat();
        let mut headers = Headers::new(&list[..]);
        while headers.next_header().unwrap().is_some() {}
        assert_eq!(headers.count, 2);
        assert!(
            headers.chunk.capacity() <= 64 * 1024,
            "the read buffer holds {}",
            headers.chunk.capacity()
        );
        // A header cut short inside its body, and one cut inside its lead.
        let good = header("a", None, "1", "1", "x");
        for cut in [good.len() - 1, 20, 15, 5] {
            assert!(header_names(&good[..cut]).is_err(), "cut at {cut}");
            let mut headers = Headers::new(&good[..cut]);
            assert!(headers.next_header().is_err(), "cut at {cut}");
            assert!(headers.cut_short, "cut at {cut}");
        }
        // Bytes that are no header are not a cut-short one.
        let mut headers = Headers::new(&b"not a header"[..]);
        assert!(headers.next_header().is_err());
        assert!(!headers.cut_short);
    }

    #[test]
    fn header_names_reads_the_seed_the_fuzzer_starts_from() {
        // The same bytes .clusterfuzzlite/build.sh writes as the rpm_headers seed. If this
        // stops parsing, the seed is dead weight and the fuzzer is back at the magic check.
        let seed = header("a", None, "1", "1", "x");
        assert_eq!(seed.len(), 16 + 4 * 16 + 8);
        assert_eq!(header_names(&seed).unwrap(), [Some("a".to_string())]);
        // Two headers, and one with no name: still split, and reported as nameless.
        let mut nameless = MAGIC.to_vec();
        nameless.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
        let list = [&seed[..], &nameless, &seed].concat();
        let names = header_names(&list).unwrap();
        assert_eq!(names, [Some("a".to_string()), None, Some("a".to_string())]);
    }

    #[test]
    fn a_damaged_header_list_is_an_error_not_a_read_past_the_end() {
        let good = header("glibc", None, "2.43", "9.fc44", "x86_64");
        let want = nevra("glibc", 0, "2.43", "9.fc44", "x86_64");
        // Cut short at every length: an error each time, and never a panic.
        for cut in 1..good.len() {
            assert!(
                filter_headers(&good[..cut], &[&want]).is_err(),
                "cut at {cut}"
            );
        }
        // Not a header list at all.
        assert!(filter_headers(b"this is not rpm output", &[&want]).is_err());
        // A header that claims more entries than fit in memory.
        let mut huge = MAGIC.to_vec();
        huge.extend_from_slice(&u32::MAX.to_be_bytes());
        huge.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(filter_headers(&huge, &[&want]).is_err());
        // A string offset that points outside the data: the header has no readable key, so
        // the wanted package is not found, which is an error and never a panic.
        let mut bad = good.clone();
        bad[16 + 8..16 + 12].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(filter_headers(&bad, &[&want]).is_err());
        assert_eq!(header_names(&bad).unwrap(), [None]);
    }
}
