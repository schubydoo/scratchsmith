//! Which distribution package each bundled file came from (`--packages`).
//!
//! A scratch image carries libraries copied from the build host and no package database, so
//! an SBOM of it names almost none of them: syft finds what a binary classifier can guess and
//! nothing else. The host does know. This module asks dpkg, or rpm through `crate::rpm`, which package owns each file, or
//! reads the apk database in `apk`, and hands that to three places the user can pick from: the JSON report, the SBOM, and the
//! image itself.
//!
//! The SBOM and image outputs use one mechanism: distroless-style records under
//! `var/lib/dpkg/status.d/`, plus the host's (or the `--sysroot` root's) `etc/os-release`.
//! syft and every scanner that reads a Debian image already understand both, in every SBOM
//! format, so nothing here writes SBOM JSON. The os-release file is not optional: without it syft has no distribution, every
//! package URL comes out empty, and a scanner has nothing to match on.
//!
//! dpkg, rpm and apk. The rpm half is in `crate::rpm`: an rpm database is binary, so its records
//! are a small database built by rpm itself, where dpkg's and apk's are text files.

use self::tool::{Deadline, Source};
use anyhow::{bail, Context, Result};
use rustix::fs::FileType;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::Command;

pub mod apk;
mod db_copy;
pub(crate) mod tool;

/// A place the package data can go, selectable with `--packages` / the `packages` config key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum, serde::Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive] // may gain outputs in a minor; not a stable exhaustive library API
pub enum PackagesOutput {
    /// A `packages` field in the `--format json` report, or `apk_packages` for an apk database.
    Report,
    /// Name the packages in the SBOM (`--sbom`) and show them to the scan (`--scan`).
    Sbom,
    /// Keep the package records in the image, so any scanner that reads it finds them.
    Image,
    /// Look nothing up and write nothing. Must be the only value.
    None,
}

/// Whether the kernel limits where the package tools can write under `--sysroot`
/// (`--packages-confine`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum, serde::Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive] // may gain values in a minor; not a stable exhaustive library API
pub enum PackagesConfine {
    /// No such limit.
    #[default]
    Off,
    /// The limit where this host can give it, or else a warning.
    Auto,
    /// The limit, or a failed pack.
    On,
}

/// Where the package data goes. Built from `--packages`; the default is `report,sbom`.
///
/// A default output runs only where it has a reader: the text report drops `report`, and a
/// pack with neither `--sbom` nor `--scan` drops `sbom`. Neither drop warns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // the outputs turn on in any combination
pub struct PackagesSelection {
    pub report: bool,
    pub sbom: bool,
    pub image: bool,
    /// The user named the outputs. A default selection stays quiet on a host with no package database.
    /// An explicit one warns, or fails when it asked for records (`requires_records`).
    pub explicit: bool,
}

impl Default for PackagesSelection {
    fn default() -> Self {
        Self {
            report: true,
            sbom: true,
            image: false,
            explicit: false,
        }
    }
}

impl PackagesSelection {
    /// Build a selection from the `--packages` values. Empty means the default. A `none`
    /// value must stand alone; combining it with an output is a usage error.
    ///
    /// # Errors
    ///
    /// Fails when `none` comes with another output.
    pub fn from_outputs(outputs: &[PackagesOutput]) -> Result<Self> {
        if outputs.is_empty() {
            return Ok(Self::default());
        }
        if outputs.contains(&PackagesOutput::None) && outputs.len() > 1 {
            bail!("--packages none cannot be combined with another output");
        }
        Ok(Self {
            report: outputs.contains(&PackagesOutput::Report),
            sbom: outputs.contains(&PackagesOutput::Sbom),
            image: outputs.contains(&PackagesOutput::Image),
            explicit: true,
        })
    }

    /// Drop the default `report` output where nothing reads it. The text report prints no
    /// package list, so a pack that did not name `--packages` would run the lookup (most of
    /// the time of a small pack) for a list that no one sees. An explicit selection is kept
    /// as given: its warnings were asked for.
    #[must_use]
    pub fn for_text_report(mut self) -> Self {
        if !self.explicit {
            self.report = false;
        }
        self
    }

    /// True when any output is on, so the lookup is worth running.
    #[must_use]
    pub fn any(&self) -> bool {
        self.report || self.sbom || self.image
    }

    /// True when the SBOM or the image output is on, so the lookup builds records.
    #[must_use]
    pub fn needs_records(&self) -> bool {
        self.sbom || self.image
    }

    /// True when the user asked for records in the SBOM or the image. Only an explicit
    /// selection can, so a pack that cannot write them fails instead of shipping an SBOM or
    /// an image that silently lacks what was asked for. For the default `sbom`, a host that
    /// cannot name the packages or build their records turns the output off instead.
    #[must_use]
    pub fn requires_records(&self) -> bool {
        self.explicit && self.needs_records()
    }

    /// The record outputs that are on, as `--packages` spells them, for a message that names
    /// what to remove. Its value is used only when `needs_records` holds, so `sbom` is the rest.
    #[must_use]
    pub fn records_label(&self) -> &'static str {
        match (self.sbom, self.image) {
            (true, true) => "sbom,image",
            (false, true) => "image",
            _ => "sbom",
        }
    }
}

/// One distribution package that owns at least one bundled file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Package {
    /// The binary package name, e.g. `libc6`.
    pub name: String,
    /// The package version exactly as the package manager reports it.
    pub version: String,
    /// The package architecture, e.g. `amd64` or `all`.
    pub arch: String,
    /// The source package it was built from, e.g. `glibc`. This is the name advisories use.
    pub source: String,
    /// The package format: `deb` or `rpm` in `packages`, and `apk` in `apk_packages`, where a later
    /// release can add values.
    #[serde(rename = "type")]
    pub kind: &'static str,
    /// The files in the image whose host path this package owns, by image path, sorted.
    /// Ownership is of the path: the bytes are not compared with the package's.
    pub files: Vec<String>,
}

/// The result of a lookup: the packages for the report, and each one's database record for
/// the SBOM and the image.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Owners {
    pub packages: Vec<Package>,
    /// Bundled files dpkg was NOT asked about, because their host path holds a character it
    /// would read as a pattern. They look unowned in `packages`, so the caller says so.
    pub unasked: Vec<String>,
    /// What the answers of rpm or dpkg-query leave out, each a warning.
    pub missed: Vec<String>,
    // `Database::elsewhere`.
    elsewhere: bool,
    // `Database::confined`.
    confined: bool,
    records: Records,
}

/// What a scanner reads to learn the packages, in the form the host's package manager uses.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Records {
    /// `(record file name, dpkg status stanza)`, one per package, for `status.d`.
    Dpkg(Vec<(String, String)>),
    /// The owning packages' rpm headers, as one header list for `rpmdb --importdb`.
    Rpm(Vec<u8>),
    /// The owning packages' entries of the installed database, without their files.
    Apk(Vec<u8>),
}

impl Owners {
    /// Whether an apk database named them.
    pub(crate) fn is_apk(&self) -> bool {
        matches!(self.records, Records::Apk(_))
    }
}

impl Default for Records {
    fn default() -> Self {
        Records::Dpkg(Vec::new())
    }
}

/// The package manager whose database names the owners.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Manager {
    Dpkg,
    Rpm,
}

impl Manager {
    // The host's tool that reads the database, for a message.
    fn tool(self) -> &'static str {
        match self {
            Manager::Dpkg => "dpkg-query",
            Manager::Rpm => "rpm",
        }
    }
}

/// A package database to ask, and where this host's tools read it: the host's own in place, and
/// one under a `--sysroot` root only as a private copy, which lives as long as this value.
#[derive(Debug)]
pub struct Database {
    manager: Manager,
    // `None` is the host's own. An error is why the root's was refused, for the lookup to give.
    copy: Result<Option<db_copy::DbCopy>, String>,
    // For a private copy. A database that comes from anywhere can keep a tool busy for good.
    deadline: Option<Deadline>,
    // For a private copy: the tools can write only there.
    confined: bool,
    // The root keeps it at another path than this host's rpm does. Through 2.7.6, such a root had no
    // records, so a pack of it must not fail because the default selection cannot place them.
    elsewhere: bool,
    /// What is wrong with a database that rpm still answers for: rpm finds a package there and can
    /// name none. An empty database never sets it.
    pub damaged: Option<String>,
}

impl Database {
    fn open(manager: Manager, root: &Path, dir: &Path, spare: &[PathBuf], confined: bool) -> Self {
        let copy = if crate::resolver::is_host(root) {
            Ok(None)
        } else {
            database_in_root(root, dir, manager.tool())
                .and_then(|()| db_copy::DbCopy::new(manager, root, dir, spare))
                .and_then(|copy| match manager {
                    Manager::Rpm => match crate::rpm::db_dir_in(Path::new("/")) {
                        Some(path) => copy.moved_to(root, dir, &path),
                        None => Ok(copy),
                    },
                    Manager::Dpkg => Ok(copy),
                })
                .map(Some)
                .map_err(|e| format!("{e:#}"))
        };
        // After the copy, so a slow disk under the root takes no time from the lookup.
        let deadline = (!crate::resolver::is_host(root)).then(Deadline::start);
        Database {
            manager,
            copy,
            deadline,
            confined,
            elsewhere: false,
            damaged: None,
        }
    }

    // Where the tools read it.
    fn source(&self) -> Result<Source<'_>> {
        let root = match &self.copy {
            Ok(None) => Path::new("/"),
            Ok(Some(copy)) => copy.root(),
            Err(why) => bail!("{why}"),
        };
        Ok(Source {
            root,
            deadline: self.deadline,
            confined: self.confined,
        })
    }
}

/// The package manager this host has a database for. dpkg is asked first: a Debian host can
/// carry the `rpm` tool with an empty database, and its files are dpkg's.
#[must_use]
pub fn manager() -> Option<Manager> {
    database_in(Path::new("/"), &[], false).map(|db| db.manager)
}

/// The database under `root`, the host's `/` or a `--sysroot` root, that this host's tools can
/// read. dpkg's is looked for first, as in [`manager`]. One that is refused still counts, so the
/// lookup gives the reason. So does one that rpm fails on, or whose format it does not know. One
/// that rpm reads as empty does not count, and some damaged ones read as empty. `spare` lists
/// directories for the private copy when `$TMPDIR` cannot take it, where no other user can swap an
/// entry of this one. `confined` lets the tools write only in that copy.
#[must_use]
pub fn database_in(root: &Path, spare: &[PathBuf], confined: bool) -> Option<Database> {
    let dpkg = || Database::open(Manager::Dpkg, root, &admin_dir(root), spare, confined);
    if dpkg_available_in(root) {
        return Some(dpkg());
    }
    // A status that is no file, such as a FIFO, counts too, unless rpm has a database, so the lookup
    // gives the reason.
    let odd_status = || {
        !crate::resolver::is_host(root)
            && crate::resolver::canonical_in(root, &admin_dir(root).join("status"))
                .is_some_and(|status| !status.is_file())
            && tool_runs("dpkg-query")
    };
    rpm_database_in(root, spare, confined).or_else(|| odd_status().then(dpkg))
}

fn rpm_database_in(root: &Path, spare: &[PathBuf], confined: bool) -> Option<Database> {
    use crate::rpm::Contents;
    let dir = rpm_dir_in(root)?;
    let mut db = Database::open(Manager::Rpm, root, &dir, spare, confined);
    db.elsewhere = crate::rpm::db_dir_in(root).is_some_and(|host_path| host_path != dir);
    let Ok(tools) = db.source() else {
        return Some(db);
    };
    let files = || {
        let at = crate::rpm::db_dir_in(tools.root);
        at.map_or_else(Vec::new, |at| db_copy::rpm_main_files(&at))
    };
    let before = files();
    let why = match crate::rpm::contents(tools) {
        Ok(Contents::Packages) => return Some(db),
        Ok(Contents::Unnamed) => {
            db.damaged = Some(format!(
                "rpm names no package from the database in {}, which can be damaged",
                crate::display::printable(&dir)
            ));
            return Some(db);
        }
        _ if before.is_empty() => return None,
        // rpm makes a new, empty database beside one in a format that it does not know.
        Ok(Contents::Nothing) if files() == before => return None,
        Ok(Contents::Nothing) => "it does not know the format".to_string(),
        Err(e) => format!("{e:#}"),
    };
    db.copy = Err(format!(
        "this host's rpm cannot read the database in {}: {why}",
        crate::display::printable(&dir)
    ));
    Some(db)
}

// The directory of the rpm database under `root`. A root of another distribution can keep it at
// another path than this host does.
fn rpm_dir_in(root: &Path) -> Option<PathBuf> {
    let host_path = crate::rpm::db_dir_in(root)?;
    let holds_one = |dir: &PathBuf| {
        crate::resolver::canonical_in(root, dir)
            .is_some_and(|dir| !db_copy::rpm_main_files(&dir).is_empty())
    };
    if !crate::resolver::is_host(root) && !holds_one(&host_path) {
        let other = RPM_DB_DIRS.map(|dir| root.join(dir));
        if let Some(dir) = other.into_iter().find(holds_one) {
            return Some(dir);
        }
    }
    crate::rpm::database_dir(root)
}

/// The database under `root` that this host has no tool to read, as (the database, the tool
/// to install). A `--sysroot` root brings its database but not its tools, so [`database_in`]
/// finds none there, and saying which tool is missing beats saying the root has no database.
pub fn unread_database_in(root: &Path) -> Option<(&'static str, &'static str)> {
    unread_database(root, tool_runs)
}

/// Whether `root` holds a dpkg database too, beside the rpm one that `db` is, and this host has no
/// `dpkg-query` to read it.
pub(crate) fn misses_dpkg(db: &Database, root: &Path) -> bool {
    let runs = |tool: &str| tool != "dpkg-query" || tool_runs(tool);
    db.manager == Manager::Rpm && unread_database(root, runs).is_some_and(|(db, _)| db == "dpkg")
}

/// Whether `db` is an rpm database and the C library is one of the `files` that rpm is asked about.
pub(crate) fn asks_rpm_for_libc(db: &Database, root: &Path, files: &[(PathBuf, PathBuf)]) -> bool {
    let mut asked = files.iter().filter_map(|(host, _)| in_db(root, host));
    db.manager == Manager::Rpm && asked.any(|path| crate::rpm::is_c_library(&path))
}

/// A path of a package database under `root` that a link leads out of the root, and what it leads to on
/// this host. The lookup leaves such a path out, and `database_in_root` refuses only some of them. `db`
/// is the database that the lookup reads. An rpm one counts only if there is none.
pub(crate) fn link_to_host(db: Option<&Database>, root: &Path) -> Option<(PathBuf, PathBuf)> {
    // The refusal says it.
    if crate::resolver::is_host(root) || db.is_some_and(|db| db.copy.is_err()) {
        return None;
    }
    let mut paths = db_copy::dpkg_paths(root, &admin_dir(root));
    if db.is_none() {
        let other = RPM_DB_DIRS.map(|dir| root.join(dir));
        let dirs = crate::rpm::db_dir_in(root).into_iter().chain(other);
        paths.extend(dirs.flat_map(|dir| db_copy::rpm_paths(&dir)));
    }
    paths.into_iter().find_map(|path| {
        let host = crate::resolver::only_on_host(root, &path)?;
        Some((path, host))
    })
}

/// [`link_to_host`] for the apk database, which the lookup reads only if it can read no other.
pub(crate) fn apk_link_to_host(root: &Path) -> Option<(PathBuf, PathBuf)> {
    let path = root.join(apk::INSTALLED);
    let host = crate::resolver::only_on_host(root, &path)?;
    Some((path, host))
}

/// Whether `root` holds a dpkg or rpm database, and not only the directory of one.
pub(crate) fn holds_database(root: &Path) -> bool {
    let under = |rel: &str| crate::resolver::canonical_in(root, &root.join(rel));
    let dpkg = under("var/lib/dpkg/status").and_then(|status| crate::resolver::meta_of(&status));
    let mut rpm = RPM_DB_DIRS.iter().filter_map(|dir| under(dir));
    dpkg.is_some_and(|m| m.len() > 0) || rpm.any(|dir| !db_copy::rpm_main_files(&dir).is_empty())
}

// The tool starts and answers `--version`.
fn tool_runs(tool: &str) -> bool {
    crate::proc::tool(tool)
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

// Where an rpm database sits: the old path, and the one rpm 4.16 and later default to.
const RPM_DB_DIRS: [&str; 2] = ["var/lib/rpm", "usr/lib/sysimage/rpm"];

/// The directories in which [`stage_records_in`] can write a record.
pub(crate) fn record_dirs(rootfs: &Path, root: &Path) -> Vec<PathBuf> {
    let rpm = rpm_records_dir(rootfs, root).map(|(dir, _)| dir);
    rpm.into_iter().chain([rootfs.join(STATUS_D)]).collect()
}

/// Whether a link at `at` in the image would be in the way of a record in one of the [`record_dirs`],
/// or of `/etc/os-release`.
pub(crate) fn blocks_records(rootfs: &Path, dirs: &[PathBuf], at: &Path) -> bool {
    let at = rootfs.join(at.strip_prefix("/").unwrap_or(at));
    dirs.iter()
        .any(|dir| dir.starts_with(&at) || at.starts_with(dir))
        || at == rootfs.join("etc")
}

const STATUS_D: &str = "var/lib/dpkg/status.d";

// Where the rpm database for the records goes, and if that is where this host's rpm looks. A scanner
// looks for the database of a root only where distributions keep it. The path of this host's rpm can be
// in the user's home, as on Ubuntu.
fn rpm_records_dir(rootfs: &Path, root: &Path) -> Option<(PathBuf, bool)> {
    let db_dir = crate::rpm::db_dir_in(rootfs)?;
    let known = RPM_DB_DIRS.map(|dir| rootfs.join(dir));
    let as_on_host = crate::resolver::is_host(root) || known.contains(&db_dir);
    let dir = if as_on_host {
        db_dir
    } else {
        rootfs.join(RPM_DB_DIRS[0])
    };
    Some((dir, as_on_host))
}

fn unread_database(
    root: &Path,
    runs: impl Fn(&str) -> bool,
) -> Option<(&'static str, &'static str)> {
    let under = |rel: &str| crate::resolver::canonical_in(root, &root.join(rel));
    let dpkg = under("var/lib/dpkg/status")
        .and_then(|status| crate::resolver::meta_of(&status))
        .is_some_and(|m| m.len() > 0);
    if dpkg && !runs("dpkg-query") {
        return Some(("dpkg", "dpkg-query"));
    }
    let rpm = RPM_DB_DIRS
        .iter()
        .filter_map(|dir| crate::resolver::meta_of(&under(dir)?))
        .any(|dir| dir.is_dir());
    if rpm && !runs("rpm") {
        return Some(("rpm", "rpm"));
    }
    None
}

/// True when this host has a dpkg database to ask.
#[must_use]
pub fn dpkg_available() -> bool {
    dpkg_available_in(Path::new("/"))
}

fn dpkg_available_in(root: &Path) -> bool {
    // A status file that holds nothing is a database that knows no package: an rpm host can
    // carry the `dpkg` tool, and its files are rpm's.
    let admin = admin_dir(root);
    let known = crate::resolver::canonical_in(root, &admin.join("status"))
        .and_then(|status| crate::resolver::meta_of(&status))
        .is_some_and(|m| m.len() > 0);
    // A database that `database_in_root` refuses still counts, as `database_in` says.
    (known || database_in_root(root, &admin, "dpkg-query").is_err()) && tool_runs("dpkg-query")
}

/// Ask dpkg which packages own the given files. Each file is `(host path, image path)`: the
/// host path is what dpkg is asked about, and the image path is what the report names, so
/// the list joins with the rest of the report. A path no package owns (the user's own
/// binary, a library under /opt) is simply absent from the result.
///
/// `conventions` are `(package, image path)` pairs for files named with no lookup, because a
/// host may have no owner for them: Debian generates the CA bundle from `ca-certificates`.
/// Such a package is named only if it is installed. The package name must be a literal:
/// `dpkg-query -W` reads its argument as a name pattern, as `-S` reads a path pattern.
///
/// `want_records` says whether the SBOM or image output is on. The rpm half reads every
/// package on the host to build its records, so it skips that for a report-only pack.
///
/// # Errors
///
/// Fails when the package manager cannot answer. The error is a [`RecordsFailed`], which holds the
/// owners, when only the rpm records failed.
pub fn owners(
    manager: Manager,
    files: &[(PathBuf, PathBuf)],
    conventions: &[(&str, PathBuf)],
    want_records: bool,
) -> Result<Owners> {
    let host = Database {
        manager,
        copy: Ok(None),
        deadline: None,
        confined: false,
        elsewhere: false,
        damaged: None,
    };
    owners_in(&host, Path::new("/"), files, conventions, want_records)
}

/// [`owners`] from `db`, the database that [`database_in`] found under `root` (`--sysroot`). That
/// database knows a file by its path inside the root, so each host path is asked without the root
/// prefix, and a file from outside the root (the user's binary, an `--add-file`) is not asked: it
/// names no package.
///
/// # Errors
///
/// As [`owners`], and when the database was refused, could not be copied, or could not be read.
pub fn owners_in(
    db: &Database,
    root: &Path,
    files: &[(PathBuf, PathBuf)],
    conventions: &[(&str, PathBuf)],
    want_records: bool,
) -> Result<Owners> {
    let files: Vec<(PathBuf, PathBuf)> = files
        .iter()
        .filter_map(|(host, image)| Some((in_db(root, host)?, image.clone())))
        .collect();
    let files = files.as_slice();
    let tools = db.source()?;
    match db.manager {
        Manager::Dpkg => {
            dpkg_owners(root, tools, files, conventions, want_records).map_err(|e| match &db.copy {
                Ok(Some(copy)) => copy.explain(e),
                _ => e,
            })
        }
        Manager::Rpm => {
            // rpm takes a literal path, so no path is left unasked.
            let found = crate::rpm::owners(tools, files, conventions, want_records)?;
            let owners = |headers| Owners {
                packages: found.packages,
                unasked: Vec::new(),
                missed: found.missed,
                elsewhere: db.elsewhere,
                confined: db.confined,
                records: Records::Rpm(headers),
            };
            match found.headers {
                Ok(headers) => Ok(owners(headers)),
                Err(cause) => Err(RecordsFailed {
                    owners: owners(Vec::new()),
                    cause,
                }
                .into()),
            }
        }
    }
}

/// A lookup that found the owners and failed only on their records: any failed
/// `rpmdb --exportdb` read, such as rpm 4.11's, which has no `--exportdb`. It reads as the
/// cause alone, so the error text is the one a failed lookup always gave. A caller that can do
/// without the records takes `owners` from it, with no records, rather than asking the
/// database again.
#[derive(Debug)]
pub struct RecordsFailed {
    pub owners: Owners,
    cause: anyhow::Error,
}

impl std::fmt::Display for RecordsFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#}", self.cause)
    }
}

impl std::error::Error for RecordsFailed {}

impl RecordsFailed {
    /// Why the records failed.
    #[must_use]
    pub fn cause(&self) -> &anyhow::Error {
        &self.cause
    }
}

// The path a database under `root` knows `host` by. `None` outside the root.
fn in_db(root: &Path, host: &Path) -> Option<PathBuf> {
    if crate::resolver::is_host(root) {
        return Some(host.to_path_buf());
    }
    Some(Path::new("/").join(host.strip_prefix(root).ok()?))
}

// dpkg's database directory under `root`.
fn admin_dir(root: &Path) -> PathBuf {
    root.join("var/lib/dpkg")
}

// Refuse a database under a `--sysroot` root with a link that has no target in the root and one on
// this host (TASK-357, TASK-841). It confines nothing: the host's tools read only the private copy
// (`db_copy`), whose opens stay in the root. But the copy leaves such a link out, so without this
// refusal its packages would be missing with no word. A link that leads nowhere on this host either
// passes, but not below a directory that a link leads to and this host reads elsewhere: through 2.7,
// that link was refused, and its warning would go away. It does go away for a link to a directory with
// no main file, such as `status`: that is no database, as a plain directory is none. The check covers
// the directory, each entry in it, and each entry one level down (dpkg's `info/` and `updates/`). With
// no database there is nothing to check.
pub(crate) fn database_in_root(root: &Path, dir: &Path, tool: &str) -> Result<()> {
    if crate::resolver::is_host(root) {
        return Ok(());
    }
    // The real directory in the root that `at` is, and whether links below it need a target there.
    // This host is only asked where `at` leads, and nothing is opened.
    let inside = |at: &Path, shown: &Path, strict: bool| {
        let host = std::fs::canonicalize(at).ok();
        let Some(real) = crate::resolver::canonical_in(root, at) else {
            if !strict && host.is_none() {
                return Ok(None);
            }
            // Only the database directory can be behind a link and not be one.
            let is = if at.is_symlink() { "is" } else { "is behind" };
            let [under, shown] = crate::display::printable_all([root, shown]);
            let text = format!(
                "refusing the package database under {under}: {shown} {is} a link that leads to nothing in \
                 the root, so {tool} does not read the database. Replace the link with the real file or \
                 directory, or pack with --packages none"
            );
            bail!(crate::resolver::advice_on(root, text));
        };
        let strict = strict || host.as_ref() != Some(&real);
        Ok(real.is_dir().then_some((real, strict)))
    };
    // A directory that cannot be listed hides its links from this check, so it is refused
    // (TASK-428).
    let entries = |at: &Path, shown: &Path| {
        entries_in(root, at).map_err(|e| {
            let [under, shown] = crate::display::printable_all([root, shown]);
            let text = format!(
                "refusing the package database under {under}: cannot list {shown} ({e}), so the links in \
                 it cannot be checked, and {tool} does not read the database. Make the \
                 directory readable, or pack with --packages none"
            );
            anyhow::anyhow!(crate::resolver::advice_on(root, text))
        })
    };
    // A database that is missing, or is no directory, holds no link to check.
    let Some((found, strict)) = inside(dir, dir, false)? else {
        return Ok(());
    };
    // From here on, `at` goes through no link before its last part.
    for (name, kind) in entries(&found, dir)? {
        let (at, shown) = (found.join(&name), dir.join(&name));
        let sub = match kind {
            FileType::Symlink => inside(&at, &shown, strict)?,
            // With no search permission on `found`, `is_dir` fails, and so does the listing below. Behind
            // a link, that is a refusal too, as through 2.7.
            FileType::Directory if strict || at.is_dir() => Some((at, strict)),
            _ => None,
        };
        let Some((sub, strict)) = sub else {
            continue;
        };
        for (name, kind) in entries(&sub, &shown)? {
            if kind == FileType::Symlink {
                inside(&sub.join(&name), &shown.join(&name), strict)?;
            }
        }
    }
    Ok(())
}

// The names in `dir`, each with what it is, a link not followed. `dir` is opened inside `root`, so a
// link swapped in during the run lists no directory of the host.
fn entries_in(root: &Path, dir: &Path) -> std::io::Result<Vec<(OsString, FileType)>> {
    use std::os::unix::ffi::OsStrExt;
    // An empty path does not open, and `..` of the root is the root.
    let up = root.join("..");
    let opened = crate::resolver::open_dir(root, if dir == root { &up } else { dir })?;
    let mut found = Vec::new();
    // Not `read_from`, which opens the directory again and needs search permission for that.
    for entry in rustix::fs::Dir::new(opened)? {
        let entry = entry?;
        let name = OsStr::from_bytes(entry.file_name().to_bytes());
        if name != "." && name != ".." {
            // Some file systems do not say what an entry is.
            let kind = match entry.file_type() {
                FileType::Unknown => crate::resolver::lstat_in(root, &dir.join(name))
                    .map_or(FileType::Unknown, |(kind, _)| kind),
                kind => kind,
            };
            found.push((name.to_os_string(), kind));
        }
    }
    Ok(found)
}

// `root` is where the files are, and `tools` where dpkg-query reads the database.
fn dpkg_owners(
    root: &Path,
    tools: Source,
    files: &[(PathBuf, PathBuf)],
    conventions: &[(&str, PathBuf)],
    want_records: bool,
) -> Result<Owners> {
    let host_paths: Vec<PathBuf> = files.iter().map(|(host, _)| host.clone()).collect();
    let mut unasked: Vec<String> = host_paths
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .filter(|p| is_pattern(p))
        .collect();
    unasked.sort();
    unasked.dedup();
    // One host file can be in the image twice: the loader is staged where PT_INTERP names
    // it, and again at its real path when libc lists it as a library. Both are named.
    let mut by_package: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let (found, refused) = search(root, tools, &host_paths)?;
    for (package, host) in found {
        let image_paths = files
            .iter()
            .filter(|(h, _)| h.to_string_lossy() == host)
            .map(|(_, image)| image.to_string_lossy().into_owned());
        by_package.entry(package).or_default().extend(image_paths);
    }
    for (package, image) in conventions {
        // "No" is no such package, which just means there is nobody to credit.
        //
        // `-W` also lists a package that is known and NOT installed (removed with its
        // configuration left behind, or never installed), so the status is checked. Only an
        // installed package can be what the bundle on this host was built from.
        let known = dpkg_query(
            tools,
            &["-W", "-f", "${binary:Package}\\t${db:Status-Status}\\n"],
            &[package],
            true,
        )?;
        for qualified in installed_packages(&known) {
            by_package
                .entry(qualified.to_string())
                .or_default()
                .push(image.to_string_lossy().into_owned());
        }
    }
    if by_package.is_empty() {
        return Ok(Owners {
            unasked,
            missed: left_out(&refused, &[]),
            ..Owners::default()
        });
    }
    let names: Vec<String> = by_package.keys().cloned().collect();
    let qualified = as_strs(&names);

    let shown = dpkg_query(
        tools,
        &[
            "-W",
            "-f",
            "${binary:Package}\\t${Package}\\t${Version}\\t${Architecture}\\t${source:Package}\\n",
        ],
        &qualified,
        false,
    )?;
    let mut packages = parse_show(&shown, &mut by_package);
    packages.sort_by(|a, b| (&a.name, &a.arch).cmp(&(&b.name, &b.arch)));
    // What is left got no usable row.
    let rowless: OwnerPairs = by_package
        .into_iter()
        .filter_map(|(package, files)| Some((package, files.into_iter().next()?)))
        .collect();

    // Keep a record only for a package the report names, so the SBOM and the report cannot
    // disagree about what is in the image. A report-only pack reads none, as rpm's half does
    // (TASK-383).
    let mut records = if want_records {
        parse_records(&dpkg_query(tools, &["-s"], &qualified, false)?)?
    } else {
        Vec::new()
    };
    records.retain(|(file, _)| {
        let name = file.split(':').next().unwrap_or(file);
        packages.iter().any(|p| p.name == name)
    });
    Ok(Owners {
        packages,
        unasked,
        missed: left_out(&refused, &rowless),
        elsewhere: false,
        confined: false,
        records: Records::Dpkg(records),
    })
}

// One warning for each reason that the report leaves out an owner: a name in `refused`, or no usable
// row for one in `rowless`.
fn left_out(refused: &[(String, String)], rowless: &[(String, String)]) -> Vec<String> {
    let warning = |owners: &[(String, String)], why: &dyn Fn(&str) -> String, hint: &str| {
        let (package, file) = owners.first()?;
        let packages: BTreeSet<&str> = owners.iter().map(|(name, _)| name.as_str()).collect();
        let (more, missed) = match packages.len() - 1 {
            0 => (String::new(), "it"),
            1 => (" (and 1 more package)".to_string(), "them"),
            n => (format!(" (and {n} more packages)"), "them"),
        };
        let owner = format!(
            "the package {}, which owns {}{more}",
            crate::display::quoted(package),
            crate::display::printable(Path::new(file)),
        );
        Some(format!(
            "--packages: {}, so the report, the SBOM and the scan can miss {missed}{hint}",
            why(&owner)
        ))
    };
    let name = |owner: &str| {
        format!("scratchsmith accepts only a Debian package name, and that of {owner}, is not one")
    };
    let row = |owner: &str| format!("dpkg-query gave no usable name or architecture for {owner}");
    [
        warning(refused, &name, ""),
        warning(rowless, &row, ". The database can be damaged"),
    ]
    .into_iter()
    .flatten()
    .collect()
}

// `(qualified package, path as asked)` pairs.
type OwnerPairs = Vec<(String, String)>;

// `dpkg-query -S` for every path. The second list holds the owners whose name is no Debian package
// name, which dpkg allows: `_` is one such character.
//
// A merged-/usr host can know a file under either spelling: the resolver hands over the real
// path (/usr/lib/...), and an older package lists it as shipped (/lib/...). So each path under
// /usr is asked under its short spelling too, if both name one file (`same_file`), in the same
// call, since each call loads the whole file database. Only a list past
// `proc::exec_args_budget()` (half of what ARG_MAX leaves after the environment) is split, by
// `proc::exec_runs`, and then the two spellings of a path can land in different calls.
//
// `-S` reads each argument as a GLOB PATTERN, not a path: `/usr/bin/i?` answers for both
// /usr/bin/id and /usr/bin/ip. A path with a pattern character is therefore not asked at
// all (it reads as unowned), and every answer is kept only when it is for a path that was
// asked, so a package can never enter the report for a file the image does not hold.
fn search(root: &Path, tools: Source, host_paths: &[PathBuf]) -> Result<(OwnerPairs, OwnerPairs)> {
    let asked = asked_paths(host_paths);
    let shorts = short_spellings(root, &asked);
    let args = search_args(&asked, &shorts);
    // dpkg answers each argument on its own lines, so the answers of several calls, joined
    // in order, read as the answer of one.
    let mut out = String::new();
    for run in crate::proc::exec_runs(&args, crate::proc::exec_args_budget()) {
        // "No owner" is normal for some of the paths, and every found owner is still printed.
        out.push_str(&dpkg_query(tools, &["-S"], run, true)?);
    }
    let (named, unnamed) = parse_search(&out);
    Ok((
        credit(&named, &asked, &shorts),
        credit(&unnamed, &asked, &shorts),
    ))
}

// The paths to ask about: each once, and none that dpkg would read as a pattern.
fn asked_paths(host_paths: &[PathBuf]) -> Vec<String> {
    let mut asked: Vec<String> = Vec::new();
    for path in host_paths.iter().map(|p| p.to_string_lossy()) {
        if !is_pattern(&path) && !asked.iter().any(|a| *a == path) {
            asked.push(path.into_owned());
        }
    }
    asked
}

// The `-S` arguments: every asked path, then each short spelling that is not one of them.
// dpkg prints one answer per argument, so a repeat would repeat its owners.
fn search_args<'a>(asked: &'a [String], shorts: &'a [(String, String)]) -> Vec<&'a str> {
    let mut args = as_strs(asked);
    for (short, _) in shorts {
        if !args.contains(&short.as_str()) {
            args.push(short);
        }
    }
    args
}

// `(short, path)` for each asked path under /usr that is one file with its spelling without
// the `/usr` prefix. The asked paths hold no pattern character, so neither does a short one.
fn short_spellings(root: &Path, asked: &[String]) -> Vec<(String, String)> {
    asked
        .iter()
        // The `/usr/` component, not the letters: `/usrlocal/x` is not under /usr.
        .filter_map(|p| Some((format!("/{}", p.strip_prefix("/usr/")?), p.clone())))
        // Only where the two spellings are ONE file. On a host that is not merged, /lib/x
        // and /usr/lib/x are different files, and the owner of one says nothing about the
        // other: crediting it would put a package in the SBOM that did not supply the file.
        .filter(|(short, full)| same_file(root, short, full))
        .collect()
}

// The owners of the asked paths, out of one `-S` answer that holds the short spellings too.
// A path with an owner of its own keeps only that; a path with none, a diverted one
// included, takes the owners of its short spelling. Every other answer is dropped.
fn credit(
    found: &[(String, String)],
    asked: &[String],
    shorts: &[(String, String)],
) -> Vec<(String, String)> {
    let mut owners: Vec<(String, String)> = found
        .iter()
        .filter(|(_, path)| asked.contains(path))
        .cloned()
        .collect();
    let owned: Vec<String> = owners.iter().map(|(_, path)| path.clone()).collect();
    for (short, full) in shorts.iter().filter(|(_, full)| !owned.contains(full)) {
        for (package, _) in found.iter().filter(|(_, path)| path == short) {
            owners.push((package.clone(), full.clone()));
        }
    }
    owners
}

/// What the readers of `dpkg-query` output hand on from one text.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DpkgParse {
    /// The `(package, path)` owners from `-S`.
    pub owners: Vec<(String, String)>,
    /// The names from `-W`: each package row's name and architecture, and each name whose
    /// status is `installed`.
    pub names: Vec<String>,
    /// The record file names from `-s`.
    pub record_files: Vec<String>,
}

/// Run the readers that take names from `dpkg-query` output over one text (not `said_no`, which
/// only judges an exit 1). A text-level entry point for fuzzing. The text comes from a tool on the
/// build host, so it is not hostile in the usual case, but a package name from it becomes a file
/// name in the image and a line of the report.
pub fn parse_dpkg_output(text: &str) -> DpkgParse {
    let (owners, _) = parse_search(text);
    let mut files: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (package, path) in &owners {
        files.entry(package.clone()).or_default().push(path.clone());
    }
    let mut names: Vec<String> = installed_packages(text).map(str::to_string).collect();
    for package in parse_show(text, &mut files) {
        names.extend([package.name, package.arch]);
    }
    let records = parse_records(text).unwrap_or_default();
    DpkgParse {
        owners,
        names,
        record_files: records.into_iter().map(|(file, _)| file).collect(),
    }
}

// The qualified names in `-W` rows (`binary:Package`, `db:Status-Status`) whose status is
// exactly `installed`.
fn installed_packages(rows: &str) -> impl Iterator<Item = &str> {
    rows.lines().filter_map(|row| {
        let (name, status) = row.split_once('\t')?;
        (status == "installed" && is_package_name(name)).then_some(name)
    })
}

// True when dpkg would read `path` as a pattern and not as one literal path.
fn is_pattern(path: &str) -> bool {
    path.contains(['*', '?', '[', '\\'])
}

// True when both paths resolve to the same real file.
// Both paths name one file inside `root`. Read inside it, so a root's absolute link is not
// followed to the host.
fn same_file(root: &Path, a: &str, b: &str) -> bool {
    let real = |p: &str| {
        let host = root.join(p.trim_start_matches('/'));
        crate::resolver::canonical_in(root, &host).filter(|real| real.exists())
    };
    match (real(a), real(b)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

fn as_strs(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

// dpkg-query, reading the database under `root`. The host's `/` adds no argument, so a pack
// without `--sysroot` runs exactly the command it always did.
fn dpkg_command(root: &Path) -> Command {
    let mut cmd = crate::proc::tool("dpkg-query");
    if !crate::resolver::is_host(root) {
        cmd.arg(format!("--admindir={}", admin_dir(root).display()));
    }
    cmd
}

// Run dpkg-query and return its stdout. With `may_say_no`, exit 1 is an answer too, if it is
// dpkg's own "no" (`said_no`). Any other failure is an error that carries dpkg's own words, so a
// broken database is never read as "no packages".
fn dpkg_query(from: Source, flags: &[&str], args: &[&str], may_say_no: bool) -> Result<String> {
    if args.is_empty() {
        return Ok(String::new());
    }
    let mut command = dpkg_command(from.root);
    command
        .args(flags)
        // `--` so a path can never be read as an option.
        .arg("--")
        .args(args)
        // The output is parsed, and `DbCopy::explain` reads the messages, so the text must not
        // depend on the user's locale.
        .env("LC_ALL", "C");
    let out = tool::output(&mut command, from)?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let answered = match out.status.code() {
        Some(0) => true,
        Some(1) if may_say_no => said_no(&stdout, &String::from_utf8_lossy(&out.stderr), args),
        _ => false,
    };
    if !answered {
        bail!(
            "dpkg-query {} failed ({}):{}",
            flags[0],
            out.ended(),
            out.quoted(from.deadline)
        );
    }
    Ok(stdout)
}

// Whether an exit 1 of `-S` or `-W` is dpkg's "no": it says so for at least one of `args`, and
// each other one has a row on stdout. A wrapper around dpkg-query, or another program of that
// name, can exit 1 for a failure of its own. Any other line, such as dpkg's warning about a
// damaged record, does not count.
fn said_no(stdout: &str, stderr: &str, args: &[&str]) -> bool {
    // A wrapper that drops the messages (`2>/dev/null`) hides which one it is. Its answers were
    // always taken, and for a program that no package owns they are right.
    if stderr.trim().is_empty() {
        return true;
    }
    let subject = |line| {
        let after = |no| str::split_once(line, no).map(|(_, subject)| subject);
        after("no path found matching pattern ")
            .or_else(|| after("no packages found matching "))
            .or_else(|| after("No packages found matching ")) // up to 1.16.4
            // dpkg 1.15, for a path.
            .or_else(|| line.strip_prefix("dpkg: ")?.strip_suffix(" not found."))
    };
    // Up to 1.16.4 the sentence ends in a full stop, so a subject counts without its last one too.
    let no: HashSet<&str> = stderr
        .split('\n')
        .filter_map(subject)
        .flat_map(|subject| [subject, subject.strip_suffix('.').unwrap_or(subject)])
        .map(path_key)
        .collect();
    // A diversion's lines end in the path too, and can be all that dpkg has on it.
    let rows: HashSet<&str> = stdout
        .split('\n')
        .filter_map(|line| Some(path_key(line.split_once(": /")?.1)))
        .collect();
    let mut keys = args.iter().map(|arg| path_key(arg));
    keys.clone().any(|arg| no.contains(arg))
        && keys.all(|arg| no.contains(arg) || rows.contains(arg))
}

// One key for each spelling of a path that dpkg can print, for `said_no`: a row has one `/` at the
// start, however many were asked, and up to 1.17 the sentence has no `/` or `/.` at the end. A path
// with a line break counts by its first line. Not `lines`, which cuts a `\r` that is part of the
// name.
fn path_key(name: &str) -> &str {
    let mut name = name.split('\n').next().unwrap_or_default();
    while let Some(cut) = name.strip_suffix('/').or_else(|| name.strip_suffix("/.")) {
        name = cut;
    }
    name.trim_start_matches('/')
}

// Parse `dpkg-query -S` output into `(qualified package, path)` pairs: those whose name is a package
// name, and the others.
//
// A line is `pkg[:arch][, pkg2[:arch]]: /path`.
//
// A diversion needs care. `diversion by X from: /path` (or `local diversion from: /path`)
// says that the file a package ships at /path was moved aside, and that what sits at /path
// now came from X, or from the administrator for a local one. The owner lines for /path
// still list every package that ships it. So for a diverted path only the diverting package
// keeps the credit, and only if it is an owner too; otherwise nobody does.
fn parse_search(stdout: &str) -> (OwnerPairs, OwnerPairs) {
    let mut found = Vec::new();
    let mut diversions: BTreeMap<String, Option<String>> = BTreeMap::new();
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("diversion by ") {
            if let Some((diverter, path)) = rest.split_once(" from: /") {
                diversions.insert(format!("/{path}"), Some(diverter.to_string()));
            }
            continue;
        }
        if let Some(path) = line.strip_prefix("local diversion from: /") {
            diversions.insert(format!("/{path}"), None);
            continue;
        }
        if line.starts_with("local diversion to: ") {
            continue; // the matching `to:` line
        }
        let Some((packages, path)) = line.split_once(": /") else {
            continue;
        };
        for package in packages.split(", ") {
            found.push((package.to_string(), format!("/{path}")));
        }
    }
    found.retain(|(package, path)| match diversions.get(path) {
        None => true,
        Some(diverter) => {
            let name = package.split(':').next().unwrap_or(package);
            diverter.as_deref() == Some(name)
        }
    });
    found
        .into_iter()
        .partition(|(package, _)| is_package_name(package))
}

// Parse the `-W` rows (`binary:Package`, `Package`, `Version`, `Architecture`,
// `source:Package`) and attach each package's files, keyed by the qualified name `-S` gave.
fn parse_show(stdout: &str, files: &mut BTreeMap<String, Vec<String>>) -> Vec<Package> {
    let mut packages = Vec::new();
    for line in stdout.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        let [qualified, name, version, arch, source] = fields[..] else {
            continue;
        };
        // The name and the architecture go into the report as they are, so each must be one
        // bare name. dpkg prints an empty one for a package that has no architecture.
        let bare = |field: &str| !field.contains(':') && is_package_name(field);
        if !bare(name) || !bare(arch) {
            continue;
        }
        // `-S` qualifies a name with its architecture only for a multi-arch package, and
        // `binary:Package` follows the same rule, so one of these two is the key.
        let Some(mut owned) = files
            .remove(qualified)
            .or_else(|| files.remove(&format!("{name}:{arch}")))
            .or_else(|| files.remove(name))
        else {
            continue;
        };
        owned.sort();
        owned.dedup();
        packages.push(Package {
            name: name.to_string(),
            version: version.to_string(),
            arch: arch.to_string(),
            source: source.to_string(),
            kind: "deb",
            files: owned,
        });
    }
    packages
}

// Split `dpkg-query -s` output into one stanza per package, named for its record file.
//
// The name becomes a file name, so it is checked against the characters a Debian package
// name can hold. Two architectures of one package would share a name; the second keeps its
// architecture in the file name.
fn parse_records(stdout: &str) -> Result<Vec<(String, String)>> {
    let mut records: Vec<(String, String)> = Vec::new();
    for stanza in stdout
        .split("\n\n")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let field = |key: &str| {
            stanza
                .lines()
                .find_map(|l| l.strip_prefix(key)?.strip_prefix(": "))
        };
        let Some(name) = field("Package") else {
            continue;
        };
        // A stanza names the package bare. A qualified name here would take a second
        // qualifier below (`name:arch:arch`), so only one part is a name in this field.
        if name.contains(':') || !is_package_name(name) {
            bail!(
                "dpkg reported a package name that is not one: {}",
                crate::display::quoted(name)
            );
        }
        // The second architecture of a name is qualified. The architecture goes into the
        // file name too, so it gets the same character check as the name.
        let file = if records.iter().any(|(f, _)| f == name) {
            let arch = field("Architecture").unwrap_or("unknown");
            if arch.contains(':') || !is_package_name(arch) {
                bail!(
                    "dpkg reported an architecture that is not one: {}",
                    crate::display::quoted(arch)
                );
            }
            format!("{name}:{arch}")
        } else {
            name.to_string()
        };
        // The same name and architecture twice is one package reported twice.
        if records.iter().any(|(f, _)| *f == file) {
            continue;
        }
        records.push((file, format!("{stanza}\n")));
    }
    Ok(records)
}

// A Debian package name, optionally `:arch`-qualified: lower-case letters, digits, `+`, `-`
// and `.`. Nothing that could be a path component with meaning (`/`, `..`).
fn is_package_name(s: &str) -> bool {
    let ok = |part: &str| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "+-.".contains(c))
    };
    match s.split_once(':') {
        Some((name, arch)) => ok(name) && ok(arch),
        None => ok(s),
    }
}

/// The package records written into a rootfs. Dropping it removes them again, which is how
/// the `sbom` output shows the packages to syft and grype without changing the image; call
/// `keep` for the `image` output.
///
/// It holds only what this call created, so dropping it removes nothing else: a record is
/// never written over a path that is already in the tree. Directories are removed only when
/// this call created them, and an os-release that was already there is not touched, because
/// that one can be the user's.
#[derive(Debug, Default)]
pub struct StagedRecords {
    files: Vec<PathBuf>,
    dirs: Vec<PathBuf>,
}

impl StagedRecords {
    /// True when the records are a Berkeley DB rpm database (the backend before rpm 4.16).
    /// rpm gives those files a new identifier on every build, so two packs of the same
    /// input never give the same bytes. `Packages` is that backend's main file.
    #[must_use]
    pub fn berkeley_db(&self) -> bool {
        self.files
            .iter()
            .any(|file| file.file_name().is_some_and(|name| name == "Packages"))
    }

    /// Leave the records in the rootfs.
    pub fn keep(mut self) {
        self.files.clear();
        self.dirs.clear();
    }
}

impl Drop for StagedRecords {
    fn drop(&mut self) {
        for file in &self.files {
            let _ = std::fs::remove_file(file);
        }
        // Deepest first, so each directory is empty by its turn. `remove_dir` refuses a
        // directory that is not empty, so nothing the user staged is lost.
        self.dirs
            .sort_by_key(|d| std::cmp::Reverse(d.components().count()));
        for dir in &self.dirs {
            let _ = std::fs::remove_dir(dir);
        }
    }
}

/// A `stage_records` error that is not a write to the output tree: a staged file on a
/// record path or, for some `--sysroot` roots, on the way to it, no host os-release, or an rpm
/// database that rpm could not build. The default selection packs on without the records for
/// these, and for anything in the way of an apk record: before 2.12, no such host had records, so none of
/// its packs failed for them. A write error still fails it, because the rest of the pack writes to the
/// same tree.
#[derive(Debug)]
pub struct RecordsSkipped(anyhow::Error);

impl std::fmt::Display for RecordsSkipped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#}", self.0)
    }
}

impl std::error::Error for RecordsSkipped {}

fn skipped(err: anyhow::Error) -> anyhow::Error {
    RecordsSkipped(err).into()
}

/// A `stage_records` error for a link or a file where the records need a directory. The default
/// selection packs on without the records, as for [`RecordsSkipped`], but a scan gate fails the pack.
/// 2.7.7 failed every such pack, so a type of its own keeps a gate from passing blind here.
#[derive(Debug)]
pub struct RecordsBlocked(anyhow::Error);

impl std::fmt::Display for RecordsBlocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#}", self.0)
    }
}

impl std::error::Error for RecordsBlocked {}

fn blocked(err: anyhow::Error) -> anyhow::Error {
    RecordsBlocked(err).into()
}

/// Write `owners`' records under `rootfs/var/lib/dpkg/status.d/`, and the host's os-release
/// to `rootfs/etc/os-release` unless the rootfs already has one.
///
/// On an error the guard built so far is dropped, so a failed call leaves nothing behind.
///
/// A record that would land on anything already in the tree stops the call: that is a file
/// this pack staged (the binary, a library, an `--add-file`), because the staging directory
/// starts empty. It is never replaced or removed behind the user's back. `protected` are the
/// `--add-file` destinations, named in the error so the user knows which flag collided.
///
/// # Errors
///
/// The error is a [`RecordsSkipped`] when the records cannot be built, or a file is already at a
/// record's path. It is a [`RecordsBlocked`] when a link or a file is where the records need a
/// directory. Any other error is a failed write to `rootfs`.
pub fn stage_records(
    rootfs: &Path,
    owners: &Owners,
    protected: &[PathBuf],
) -> Result<StagedRecords> {
    stage_records_in(rootfs, owners, protected, Path::new("/"))
}

/// [`stage_records`] for owners read from the database under `root` (`--sysroot`): the
/// os-release is that root's, which names the distribution the packages came from.
///
/// # Errors
///
/// As [`stage_records`]. A link or a file on the way to the rpm records or the os-release is a
/// [`RecordsSkipped`] instead, if 2.7.6 did not write there, and so is one on the way of an apk pack.
pub fn stage_records_in(
    rootfs: &Path,
    owners: &Owners,
    protected: &[PathBuf],
    root: &Path,
) -> Result<StagedRecords> {
    let mut staged = StagedRecords::default();
    let write = |path: &Path, bytes: &[u8]| -> Result<()> {
        let image = in_image(rootfs, path);
        if protected.contains(&image) {
            return Err(skipped(anyhow::anyhow!(
                "cannot record packages: {} is a file you added with --add-file, and the \
                 package records need that path",
                crate::display::printable(&image)
            )));
        }
        write_record(path, &image, bytes)
    };

    match &owners.records {
        Records::Dpkg(records) => {
            let status_d = rootfs.join(STATUS_D);
            dirs_free(rootfs, &status_d).map_err(blocked)?;
            create_dirs(rootfs, &status_d, &mut staged.dirs)?;
            for (file, stanza) in records {
                let path = status_d.join(file);
                write(&path, stanza.as_bytes())?;
                staged.files.push(path);
            }
        }
        // Staging is only asked for when there are owners, and every owner has a header, so
        // an empty list means the export and the report disagreed. An image or an SBOM that
        // was asked to carry the packages must not go out with none.
        Records::Rpm(headers) if headers.is_empty() => {
            return Err(skipped(anyhow::anyhow!(
                "cannot record packages: rpm named owners and exported no header for them"
            )));
        }
        Records::Rpm(headers) => {
            // rpm builds the database in a directory of its own, and only its bytes come
            // here. They are placed like any other record, and no write goes through a link or
            // over a file already there.
            // Headers from a `--sysroot` root can be anything, so their import has the limits of a
            // lookup, with a time of its own: other work of the pack comes between the two.
            let deadline = (!crate::resolver::is_host(root)).then(Deadline::start);
            let files =
                crate::rpm::build_database(headers, deadline, owners.confined).map_err(skipped)?;
            let (db_dir, as_on_host) = rpm_records_dir(rootfs, root)
                .context("asking rpm where its database lives")
                .map_err(skipped)?;
            // 2.7.6 wrote nothing at this path, and 2.7.7 passed a scan gate with a file there.
            let refused = if owners.elsewhere || !as_on_host {
                skipped
            } else {
                blocked
            };
            dirs_free(rootfs, &db_dir).map_err(refused)?;
            create_dirs(rootfs, &db_dir, &mut staged.dirs)?;
            for (name, bytes) in files {
                let path = db_dir.join(name);
                write(&path, &bytes)?;
                staged.files.push(path);
            }
        }
        Records::Apk(packages) => {
            let path = apk::record_path(rootfs).map_err(skipped)?;
            create_dirs(rootfs, path.parent().unwrap_or(rootfs), &mut staged.dirs)?;
            write(&path, packages)?;
            staged.files.push(path);
        }
    }

    let os_release = rootfs.join("etc/os-release");
    if os_release.symlink_metadata().is_err() {
        // /etc/os-release is usually a link to /usr/lib/os-release; read through either,
        // inside the root.
        let whose = if crate::resolver::is_host(root) {
            "the host's".to_string()
        } else {
            format!("{}'s", crate::display::printable(root))
        };
        let host = ["etc/os-release", "usr/lib/os-release"]
            .iter()
            .find_map(|p| {
                let real = crate::resolver::canonical_in(root, &root.join(p))?;
                #[cfg(test)]
                if let Some(swap) = tests::AFTER_OS_RELEASE_WALK.with(std::cell::Cell::get) {
                    swap(&real);
                }
                // The read stays in the root too, so a link swapped in after the walk
                // cannot lead to a host file (TASK-562).
                read_os_release(root, &real).transpose()
            })
            .transpose()
            .map_err(skipped)?
            .with_context(|| format!("reading {whose} os-release, which names the distribution"))
            .map_err(skipped)?;
        let etc = rootfs.join("etc");
        // As above: 2.7.6 found no database in such a root, so it wrote no os-release either.
        let refused = if owners.elsewhere || owners.is_apk() {
            skipped
        } else {
            blocked
        };
        dirs_free(rootfs, &etc).map_err(refused)?;
        create_dirs(rootfs, &etc, &mut staged.dirs)?;
        write(&os_release, &host)?;
        staged.files.push(os_release);
    }
    Ok(staged)
}

// Real ones take under 1 KiB.
const MAX_OS_RELEASE: u64 = 1 << 20;

// The os-release at `path`, or `None` if it cannot be read. One in a `--sysroot` root can be any
// file, so a large one is an error. It is not skipped for the next candidate, which can name
// another distribution.
fn read_os_release(root: &Path, path: &Path) -> Result<Option<Vec<u8>>> {
    use std::io::Read;
    if crate::resolver::is_host(root) {
        return Ok(std::fs::read(path).ok());
    }
    let Ok(file) = crate::resolver::open_in(root, path, true) else {
        return Ok(None);
    };
    if !file.metadata().is_ok_and(|meta| meta.is_file()) {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    if file
        .take(MAX_OS_RELEASE + 1)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return Ok(None);
    }
    if bytes.len() as u64 > MAX_OS_RELEASE {
        bail!(
            "cannot record packages: {} is larger than 1 MiB, so it is no os-release",
            crate::display::printable(path)
        );
    }
    Ok(Some(bytes))
}

// Write one record as a new file. O_EXCL does not follow a link at the final component,
// and it refuses a name that is already there, so nothing this pack staged is written over.
fn write_record(path: &Path, image: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    if path.symlink_metadata().is_ok() {
        return Err(skipped(anyhow::anyhow!(
            "cannot record packages: {} is already in the image, and the package records \
             need that path",
            crate::display::printable(image)
        )));
    }
    let context = || format!("writing {}", crate::display::printable(path));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(context)?;
    // O_EXCL proves this call created the file, so a failed write takes it away again: the
    // caller lists a record for the cleanup only after it is written.
    file.write_all(bytes).map_err(|err| {
        let _ = std::fs::remove_file(path);
        anyhow::Error::new(err).context(context())
    })
}

// The path in the image of `path` in the staged tree.
fn in_image(rootfs: &Path, path: &Path) -> PathBuf {
    Path::new("/").join(path.strip_prefix(rootfs).unwrap_or(path))
}

fn through_a_link(rootfs: &Path, path: &Path) -> anyhow::Error {
    anyhow::anyhow!(
        "cannot record packages: {} is a symlink in the image, and writing through it would leave \
         the image",
        crate::display::printable(&in_image(rootfs, path))
    )
}

// Whether `dir` is, or can become, a directory in the staged tree with no link on the way.
fn dirs_free(rootfs: &Path, dir: &Path) -> Result<()> {
    let mut walked = rootfs.to_path_buf();
    for part in dir.strip_prefix(rootfs).unwrap_or(dir).components() {
        walked.push(part);
        match walked.symlink_metadata() {
            Ok(meta) if meta.is_symlink() => return Err(through_a_link(rootfs, &walked)),
            Ok(meta) if !meta.is_dir() => bail!(
                "cannot record packages: {} is a file in the image, and the package records need a \
                 directory there",
                crate::display::printable(&in_image(rootfs, &walked))
            ),
            Ok(_) => {}
            Err(_) => break,
        }
    }
    Ok(())
}

// Create `dir` and record each directory that did not exist before, so a later removal takes
// away exactly what this call added.
//
// Refuses to go through a symlink. The rootfs can hold links the user asked for
// (`--symlinks preserve`, an `--add-file` link), and a link at `var` or `etc` would send
// these writes to wherever it points, outside the rootfs and onto the host.
fn create_dirs(rootfs: &Path, dir: &Path, created: &mut Vec<PathBuf>) -> Result<()> {
    let relative = dir.strip_prefix(rootfs).unwrap_or(dir);
    let mut walked = rootfs.to_path_buf();
    for part in relative.components() {
        walked.push(part);
        if walked.symlink_metadata().is_ok_and(|m| m.is_symlink()) {
            return Err(through_a_link(rootfs, &walked));
        }
        if !walked.exists() {
            std::fs::create_dir(&walked)
                .with_context(|| format!("creating {}", crate::display::printable(&walked)))?;
            created.push(walked.clone());
        }
    }
    Ok(())
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use crate::test_support::required;

    // TASK-482. Without `--sysroot` dpkg-query gets no `--admindir`. Under one it gets that of the
    // private copy.
    #[test]
    fn dpkg_query_names_an_admindir_only_under_a_sysroot() {
        let args = |root: &str| {
            dpkg_command(Path::new(root))
                .get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
        };
        assert!(args("/").is_empty(), "{:?}", args("/"));
        assert_eq!(args("/srv/root"), ["--admindir=/srv/root/var/lib/dpkg"]);
    }

    // Runs between the walk to the root's os-release and its read (TASK-562).
    thread_local! {
        pub(super) static AFTER_OS_RELEASE_WALK: std::cell::Cell<Option<fn(&Path)>> =
            const { std::cell::Cell::new(None) };
    }

    // TASK-562. The root's `etc` swapped for a link to a host directory after the walk: the
    // read of os-release stays in the root, through openat2 and its fallback walk, so the
    // host's os-release does not ship.
    #[test]
    fn a_root_os_release_dir_swapped_for_a_host_link_reads_no_host_byte() {
        // `<base>/root/etc` becomes a link to `<base>/host`, once.
        fn swap(real: &Path) {
            let etc = real.parent().unwrap();
            if etc.symlink_metadata().unwrap().is_symlink() {
                return;
            }
            let base = etc.ancestors().nth(2).unwrap();
            crate::resolver::tests::swap_dir(etc, &base.join("host"));
        }
        for walk in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let base = std::fs::canonicalize(tmp.path()).unwrap();
            let root = base.join("root");
            std::fs::create_dir_all(root.join("etc")).unwrap();
            std::fs::write(root.join("etc/os-release"), "ID=root\n").unwrap();
            std::fs::create_dir_all(base.join("host")).unwrap();
            std::fs::write(base.join("host/os-release"), "ID=host\n").unwrap();
            let owners = Owners {
                records: Records::Dpkg(vec![("libx".into(), "Package: libx\n".into())]),
                ..Owners::default()
            };
            let rootfs = base.join("rootfs");
            std::fs::create_dir_all(&rootfs).unwrap();
            crate::resolver::FORCE_WALK.with(|force| force.set(walk));
            AFTER_OS_RELEASE_WALK.with(|hook| hook.set(Some(swap)));
            let result = stage_records_in(&rootfs, &owners, &[], &root);
            AFTER_OS_RELEASE_WALK.with(|hook| hook.set(None));
            crate::resolver::FORCE_WALK.with(|force| force.set(false));
            let shipped = std::fs::read_to_string(rootfs.join("etc/os-release")).ok();
            assert_ne!(shipped.as_deref(), Some("ID=host\n"), "walk: {walk}");
            let err = format!("{:#}", result.expect_err("the root has no os-release left"));
            assert!(err.contains("os-release"), "walk: {walk}: {err}");
        }
    }

    const SLOW_IMPORT: &str = "SCRATCHSMITH_TEST_SLOW_IMPORT";

    // The child half of the test below, which sets PATH and the time limit.
    #[test]
    fn imports_with_a_slow_rpmdb() {
        let Some(dir) = std::env::var_os(SLOW_IMPORT).map(PathBuf::from) else {
            return;
        };
        let owners = Owners {
            records: Records::Rpm(b"headers".to_vec()),
            ..Owners::default()
        };
        let err = stage_records_in(&dir.join("a"), &owners, &[], &dir.join("root")).unwrap_err();
        assert!(err.is::<RecordsSkipped>(), "{err:#}");
        assert!(err.to_string().contains("did not finish within"), "{err:#}");
        let rootfs = dir.join("b");
        let files = crate::rpm::build_database(b"headers", None, false).unwrap();
        assert_eq!(files[0].1, b"headers");
        // A host with no os-release fails after the import.
        if let Err(err) = stage_records(&rootfs, &owners, &[]) {
            assert!(format!("{err:#}").contains("os-release"), "{err:#}");
        }
    }

    // Only the import of headers from a `--sysroot` root has a time limit.
    #[test]
    fn a_slow_import_is_stopped_only_for_a_root() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(tmp.path()).unwrap();
        for made in ["tools", "a", "b", "root/etc"] {
            std::fs::create_dir_all(dir.join(made)).unwrap();
        }
        std::fs::write(dir.join("root/etc/os-release"), "ID=root\n").unwrap();
        let slow = "#!/bin/sh\n/bin/sleep 2; /bin/mkdir \"$3/db\"; /bin/cat > \"$3/db/x\"\n";
        for (tool, script) in [("rpm", "#!/bin/sh\necho /db\n"), ("rpmdb", slow)] {
            crate::test_support::write_program(&dir.join("tools").join(tool), script);
        }
        let envs = [
            (SLOW_IMPORT, dir.clone()),
            ("PATH", dir.join("tools")),
            ("SCRATCHSMITH_TEST_LOOKUP_MS", PathBuf::from("500")),
        ];
        crate::test_support::rerun("packages::tests::imports_with_a_slow_rpmdb", envs)
            .unwrap_or_else(|out| panic!("{}", String::from_utf8_lossy(&out.stderr)));
    }

    // An os-release of a root is read through its link, up to 1 MiB. A larger file, sparse or not,
    // is refused, not passed over for the other candidate.
    #[test]
    fn a_large_os_release_of_a_root_is_refused() {
        let real = b"ID=root\n".to_vec();
        let mut most = real.clone();
        most.resize(1 << 20, b'#');
        for (bytes, len, refused) in [
            (&real, real.len(), false),
            (&most, most.len(), false),
            (&most, most.len() + 1, true),
            (&real, 300 << 20, true),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let base = std::fs::canonicalize(tmp.path()).unwrap();
            let (root, rootfs) = (base.join("root"), base.join("rootfs"));
            for dir in ["root/etc", "root/usr/lib", "rootfs"] {
                std::fs::create_dir_all(base.join(dir)).unwrap();
            }
            let file = root.join("etc/real");
            std::fs::write(&file, bytes).unwrap();
            let sized = std::fs::OpenOptions::new().write(true).open(&file).unwrap();
            sized.set_len(len as u64).unwrap();
            std::os::unix::fs::symlink("real", root.join("etc/os-release")).unwrap();
            std::fs::write(root.join("usr/lib/os-release"), "ID=other\n").unwrap();
            let staged = stage_records_in(&rootfs, &Owners::default(), &[], &root);
            let shipped = std::fs::read(rootfs.join("etc/os-release")).ok();
            if refused {
                let err = staged.expect_err("too large");
                // The kind that the default selection only warns about.
                assert!(err.is::<RecordsSkipped>(), "{len}: {err:#}");
                assert!(err.to_string().contains("larger than 1 MiB"), "{err:#}");
                assert_eq!(shipped, None, "{len}");
            } else {
                assert!(staged.is_ok(), "{len}: {:#}", staged.unwrap_err());
                assert_eq!(shipped.as_ref(), Some(bytes), "{len}");
            }
        }
    }

    // A dpkg database under a root, as an arm64 Debian root keeps it: a multiarch database
    // (`info/format` 1), so a `Multi-Arch: same` package's file list is arch-qualified.
    fn dpkg_root(root: &Path) {
        let admin = root.join("var/lib/dpkg");
        std::fs::create_dir_all(admin.join("info")).unwrap();
        std::fs::write(
            admin.join("status"),
            "Package: libfake1\nStatus: install ok installed\nPriority: optional\n\
             Section: libs\nInstalled-Size: 10\nMaintainer: Test <t@example.invalid>\n\
             Architecture: arm64\nMulti-Arch: same\nSource: fake\nVersion: 1.2-3\n\
             Description: fake library\n A fake.\n\n",
        )
        .unwrap();
        std::fs::write(admin.join("info/format"), "1\n").unwrap();
        std::fs::write(
            admin.join("info/libfake1:arm64.list"),
            "/.\n/usr\n/usr/lib\n/usr/lib/aarch64-linux-gnu\n\
             /usr/lib/aarch64-linux-gnu/libfake.so.1\n",
        )
        .unwrap();
        let lib = root.join("usr/lib/aarch64-linux-gnu/libfake.so.1");
        std::fs::create_dir_all(lib.parent().unwrap()).unwrap();
        std::fs::write(lib, b"").unwrap();
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::write(root.join("etc/os-release"), "ID=fakeroot\n").unwrap();
    }

    // TASK-1063: a root without its rpm database can keep a relative link to the place, where this host can
    // have one. That link leads to nothing in the root and names nothing of the host.
    #[test]
    fn only_a_link_out_of_the_root_leads_to_the_host() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let (root, host) = (base.join("root"), base.join("host"));
        let place = host.strip_prefix("/").unwrap();
        std::fs::create_dir_all(root.join("var/lib")).unwrap();
        std::fs::create_dir(&host).unwrap();
        let rpm = root.join("var/lib/rpm");
        let up = Path::new("../..").join(place);
        let out = PathBuf::from("../../../host");
        for (target, leads) in [(up, false), (out, true), (host.clone(), true)] {
            symlink(&target, &rpm).unwrap();
            let expected = leads.then(|| (rpm.clone(), host.clone()));
            assert_eq!(link_to_host(None, &root), expected, "{target:?}");
            std::fs::remove_file(&rpm).unwrap();
        }
        // Now the root has it.
        symlink(&host, &rpm).unwrap();
        std::fs::create_dir_all(root.join(place)).unwrap();
        assert_eq!(link_to_host(None, &root), None);
    }

    // TASK-1165. An I/O error on a file of the root is no link to this host.
    #[test]
    fn a_path_that_an_io_error_hides_leads_to_no_host() {
        use crate::resolver::{note_unread, WALK_FAILS_AT};
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        for file in ["var/lib/dpkg/status", "var/lib/rpm/rpmdb.sqlite"] {
            let at = root.join(file);
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::write(&at, "x").unwrap();
            WALK_FAILS_AT.set(Some(at.clone()));
            let (link, unread) = note_unread(|| link_to_host(None, &root));
            WALK_FAILS_AT.set(None);
            assert_eq!(link, None, "{file}");
            assert_eq!(unread.map(|unread| unread.path), Some(at));
        }
    }

    // An absolute link to a directory that the root has too: what only the host has in its own one is
    // nothing that the root lacks. A link in it still counts, if it leads out of the root.
    #[test]
    fn a_directory_that_the_root_has_too_hides_nothing() {
        use std::os::unix::fs::symlink;
        for (link, below) in [
            ("var/lib/dpkg", ""),
            ("var/lib/rpm", ""),
            ("var", "lib/dpkg"),
            ("var", "lib/rpm"),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let base = std::fs::canonicalize(tmp.path()).unwrap();
            let (root, host) = (base.join("root"), base.join("host"));
            let same = root.join(host.strip_prefix("/").unwrap());
            std::fs::create_dir_all(&same).unwrap();
            std::fs::create_dir_all(root.join(link).parent().unwrap()).unwrap();
            symlink(&host, root.join(link)).unwrap();
            let of_host = host.join(below);
            std::fs::create_dir_all(of_host.join("triggers")).unwrap();
            for name in ["status", "arch", "triggers/File", "rpmdb.sqlite"] {
                std::fs::write(of_host.join(name), "x").unwrap();
            }
            let case = format!("{link}, {below}");
            assert_eq!(link_to_host(None, &root), None, "{case}");
            if below.is_empty() {
                let name = if link.ends_with("rpm") {
                    "rpmdb.sqlite"
                } else {
                    "arch"
                };
                symlink("gone", same.join(name)).unwrap();
                assert_eq!(link_to_host(None, &root), None, "{case}");
                std::fs::remove_file(same.join(name)).unwrap();
                let file = base.join("file");
                std::fs::write(&file, "x").unwrap();
                symlink(&file, same.join(name)).unwrap();
                let found = Some((root.join(link).join(name), file));
                assert_eq!(link_to_host(None, &root), found, "{case}");
            }
        }
    }

    // A root brings its database but not its tools: the tool this host lacks is named, and a
    // database this host can read, or none, names nothing.
    #[test]
    fn a_root_database_this_host_cannot_read_names_the_missing_tool() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        assert_eq!(unread_database(&root, |_| false), None);
        dpkg_root(&root);
        assert_eq!(
            unread_database(&root, |_| false),
            Some(("dpkg", "dpkg-query"))
        );
        assert_eq!(unread_database(&root, |_| true), None);

        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir_all(root.join("usr/lib/sysimage/rpm")).unwrap();
        assert_eq!(unread_database(&root, |t| t != "rpm"), Some(("rpm", "rpm")));
        assert_eq!(unread_database(&root, |_| true), None);
    }

    // `--sysroot`: the root's database answers by the path inside the root, a host file
    // outside the root names no package, and the records carry the root's os-release.
    #[test]
    fn a_dpkg_database_under_a_root_names_the_root_s_packages() {
        let dpkg_query = Command::new("dpkg-query").arg("--version").output();
        required!(dpkg_query.ok(), "dpkg-query is not installed");
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        dpkg_root(&root);
        let db = database_in(&root, &[], false).unwrap();
        assert_eq!(db.manager, Manager::Dpkg);
        let image = PathBuf::from("/usr/lib/aarch64-linux-gnu/libfake.so.1");
        let files = vec![
            (
                root.join("usr/lib/aarch64-linux-gnu/libfake.so.1"),
                image.clone(),
            ),
            (PathBuf::from("/usr/bin/id"), PathBuf::from("/app")),
        ];
        let owners = owners_in(&db, &root, &files, &[], true).unwrap();
        assert_eq!(owners.packages.len(), 1, "{:?}", owners.packages);
        let p = &owners.packages[0];
        assert_eq!(
            (
                p.name.as_str(),
                p.version.as_str(),
                p.arch.as_str(),
                p.source.as_str()
            ),
            ("libfake1", "1.2-3", "arm64", "fake")
        );
        assert_eq!(p.files, [image.display().to_string()]);

        let rootfs = tempfile::tempdir().unwrap();
        let staged = stage_records_in(rootfs.path(), &owners, &[], &root).unwrap();
        let os = std::fs::read_to_string(rootfs.path().join("etc/os-release")).unwrap();
        assert_eq!(os, "ID=fakeroot\n");
        assert!(rootfs
            .path()
            .join("var/lib/dpkg/status.d/libfake1")
            .is_file());
        drop(staged);
    }

    // An owner that the report cannot name gives a warning: one with no architecture, and one with a
    // name that only dpkg allows.
    #[test]
    fn a_dpkg_owner_without_a_usable_answer_is_a_warning() {
        let dpkg_query = Command::new("dpkg-query").arg("--version").output();
        required!(dpkg_query.ok(), "dpkg-query is not installed");
        for (from, to, list, named, damaged) in [
            ("Architecture: arm64\n", "", "libfake1", "libfake1", true),
            (
                "Package: libfake1",
                "Package: lib_fake1",
                "lib_fake1:arm64",
                "lib_fake1:arm64",
                false,
            ),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let root = std::fs::canonicalize(tmp.path()).unwrap();
            dpkg_root(&root);
            let admin = root.join("var/lib/dpkg");
            let status = std::fs::read_to_string(admin.join("status")).unwrap();
            let mut status = status.replace(from, to);
            if to.is_empty() {
                status = status.replace("Multi-Arch: same\n", "");
            }
            std::fs::write(admin.join("status"), status).unwrap();
            let info = |name: &str| admin.join("info").join(format!("{name}.list"));
            std::fs::rename(info("libfake1:arm64"), info(list)).unwrap();
            let lib = "usr/lib/aarch64-linux-gnu/libfake.so.1";
            let files = [(root.join(lib), Path::new("/").join(lib))];
            let db = database_in(&root, &[], false).unwrap();
            for records in [false, true] {
                let owners = owners_in(&db, &root, &files, &[], records).unwrap();
                assert!(owners.packages.is_empty(), "{:?}", owners.packages);
                let [missed] = &owners.missed[..] else {
                    panic!("{named}: {:?}", owners.missed);
                };
                let said = format!("the package \"{named}\", which owns /{lib},");
                assert!(missed.contains(&said), "{missed}");
                assert_eq!(missed.contains("damaged"), damaged, "{missed}");
            }
        }
    }

    // `search` gives one pair for each file, so a package with more files still counts once.
    #[test]
    fn a_warning_of_left_out_owners_counts_packages() {
        let pairs = |owners: &[(&str, &str)]| -> OwnerPairs {
            let pair = |(package, file): &(&str, &str)| (package.to_string(), file.to_string());
            owners.iter().map(pair).collect()
        };
        let one = pairs(&[("my_pkg", "/a"), ("my_pkg", "/b"), ("my_pkg", "/c")]);
        assert_eq!(
            left_out(&one, &[]),
            [
                "--packages: scratchsmith accepts only a Debian package name, and that of the package \
              \"my_pkg\", which owns /a, is not one, so the report, the SBOM and the scan can miss it"
            ]
        );
        let two = pairs(&[("my_pkg", "/a"), ("my_pkg", "/b"), ("b_c", "/c")]);
        let three = pairs(&[("a", "/a"), ("b", "/b"), ("c", "/c")]);
        let [refused, rowless] = &left_out(&two, &three)[..] else {
            panic!("not two warnings");
        };
        assert!(refused.contains("/a (and 1 more package), is"), "{refused}");
        assert!(refused.ends_with("can miss them"), "{refused}");
        assert_eq!(
            rowless,
            "--packages: dpkg-query gave no usable name or architecture for the package \"a\", which \
             owns /a (and 2 more packages), so the report, the SBOM and the scan can miss them. The \
             database can be damaged"
        );
        assert_eq!(left_out(&[], &[]), Vec::<String>::new());
    }

    // TASK-426 (TASK-357): a status file that holds nothing is a database that knows no
    // package, and one byte is one dpkg can read.
    #[test]
    fn an_empty_status_file_is_no_dpkg_database() {
        // Only the tool is needed: the database is built under the tempdir, so a host
        // with dpkg-query and no database of its own (an rpm host) still runs this.
        let dpkg_query = Command::new("dpkg-query").arg("--version").output();
        required!(dpkg_query.ok(), "dpkg-query is not installed");
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let status = admin_dir(&root).join("status");
        std::fs::create_dir_all(status.parent().unwrap()).unwrap();
        std::fs::write(&status, "").unwrap();
        assert!(!dpkg_available_in(&root), "an empty status file counts");
        std::fs::write(&status, "\n").unwrap();
        assert!(
            dpkg_available_in(&root),
            "a status file of one byte does not count"
        );
    }

    // TASK-841: a database behind links that resolve inside the root answers as the same one without
    // links, through openat2 and its fallback walk.
    #[test]
    fn a_dpkg_database_behind_links_in_the_root_answers_as_without_them() {
        use std::os::unix::fs::symlink;
        let dpkg_query = Command::new("dpkg-query").arg("--version").output();
        required!(dpkg_query.ok(), "dpkg-query is not installed");
        let lib = "usr/lib/aarch64-linux-gnu/libfake.so.1";
        // What is moved to `/srv/moved`, and the links that lead there, each with its target.
        let cases: [(&str, &[(&str, &str)]); 6] = [
            ("", &[]),
            ("status", &[("status", "/srv/moved")]),
            ("status", &[("status", "../../../srv/moved")]),
            ("info", &[("info", "/srv/moved")]),
            (
                "info/libfake1:arm64.list",
                &[("info/libfake1:arm64.list", "/srv/moved")],
            ),
            (
                ".",
                &[
                    (".", "/srv/a"),
                    ("../../../srv/a", "b"),
                    ("../../../srv/b", "/srv/moved"),
                ],
            ),
        ];
        for walk in [false, true] {
            let mut plain = None;
            for (moved, links) in cases {
                let tmp = tempfile::tempdir().unwrap();
                let root = std::fs::canonicalize(tmp.path()).unwrap();
                dpkg_root(&root);
                std::fs::create_dir(root.join("srv")).unwrap();
                let at = |name: &str| match name {
                    "." => admin_dir(&root),
                    _ => match name.strip_prefix("../../../") {
                        Some(name) => root.join(name),
                        None => admin_dir(&root).join(name),
                    },
                };
                if !moved.is_empty() {
                    std::fs::rename(at(moved), root.join("srv/moved")).unwrap();
                }
                for (link, target) in links {
                    symlink(target, at(link)).unwrap();
                }
                crate::resolver::FORCE_WALK.with(|force| force.set(walk));
                let db = database_in(&root, &[], false).unwrap();
                let files = [(root.join(lib), Path::new("/").join(lib))];
                let owners = owners_in(&db, &root, &files, &[], true);
                crate::resolver::FORCE_WALK.with(|force| force.set(false));
                let owners = owners.unwrap_or_else(|e| panic!("{links:?}: {e:#}"));
                assert_eq!(owners.packages.len(), 1, "{links:?}");
                assert_eq!(
                    &owners,
                    plain.get_or_insert_with(|| owners.clone()),
                    "{links:?}"
                );
            }
        }
    }

    // A directory that is swapped for a link after the check: its listing stays in the root too.
    #[test]
    fn a_listing_through_a_link_names_nothing_of_the_host() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let (root, host) = (base.join("root"), base.join("host"));
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir(&host).unwrap();
        std::fs::write(host.join("secret.list"), "").unwrap();
        symlink(&host, root.join("info")).unwrap();
        for walk in [false, true] {
            crate::resolver::FORCE_WALK.with(|force| force.set(walk));
            let listed = entries_in(&root, &root.join("info"));
            crate::resolver::FORCE_WALK.with(|force| force.set(false));
            assert_eq!(listed.unwrap_err().kind(), std::io::ErrorKind::NotFound);
        }
    }

    // A listing needs read permission and no search permission, also of the root's own directory, which a
    // link in the database can lead to.
    #[test]
    fn a_harmless_entry_of_a_database_directory_passes() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        dpkg_root(&root);
        let admin = admin_dir(&root);
        let updates = admin.join("updates");
        std::fs::create_dir(&updates).unwrap();
        std::fs::write(updates.join("0001"), "").unwrap();
        symlink("../../..", admin.join("up")).unwrap();
        symlink("/", admin.join("top")).unwrap();
        let mode = |mode| {
            std::fs::set_permissions(&updates, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        mode(0o444);
        if updates.join("0001").exists() {
            mode(0o755);
            crate::test_support::skip_required(
                "this user searches a directory of mode 0444 (root?)",
            );
            return;
        }
        let checked = [false, true].map(|walk| {
            crate::resolver::FORCE_WALK.with(|force| force.set(walk));
            let checked = database_in_root(&root, &admin, "dpkg-query");
            let copied = db_copy::DbCopy::new(Manager::Dpkg, &root, &admin, &[]);
            let top = entries_in(&root, &root);
            crate::resolver::FORCE_WALK.with(|force| force.set(false));
            (checked, copied, top)
        });
        mode(0o755);
        for (checked, copied, top) in checked {
            checked.unwrap();
            copied.unwrap();
            assert!(top.unwrap().contains(&("var".into(), FileType::Directory)));
        }
    }

    // Behind a link, a directory without search permission is refused as one that cannot be listed.
    #[test]
    fn a_refusal_calls_only_a_link_a_link() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let (root, host) = (base.join("root"), base.join("host"));
        let refused = |root: &Path| {
            let err = database_in_root(root, &admin_dir(root), "dpkg-query").unwrap_err();
            format!("{err:#}")
        };
        dpkg_root(&root);
        let real = root.join("var/lib/real");
        std::fs::rename(admin_dir(&root), &real).unwrap();
        symlink("/var/lib/real", admin_dir(&root)).unwrap();
        let mode = |mode| {
            std::fs::set_permissions(&real, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        mode(0o444);
        if real.join("status").exists() {
            mode(0o755);
            crate::test_support::skip_required(
                "this user searches a directory of mode 0444 (root?)",
            );
            return;
        }
        let err = refused(&root);
        mode(0o755);
        assert!(
            err.contains("cannot list") && err.contains("dpkg/info ("),
            "{err}"
        );

        // The database directory is no link here, and one on the way to it is.
        std::fs::create_dir_all(host.join("dpkg")).unwrap();
        std::fs::remove_dir_all(root.join("var/lib")).unwrap();
        symlink(&host, root.join("var/lib")).unwrap();
        let err = refused(&root);
        assert!(
            err.contains("var/lib/dpkg is behind a link that leads to nothing"),
            "{err}"
        );
    }

    #[test]
    fn a_database_directory_that_cannot_be_listed_is_refused() {
        // TASK-428 (F61): a database directory that cannot be listed hides its links from the
        // check. So such a directory, or one a level down, is refused.
        use std::os::unix::fs::{symlink, PermissionsExt};
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let host = base.join("host");
        std::fs::create_dir_all(&host).unwrap();
        std::fs::write(host.join("status"), "Package: secret\n").unwrap();
        let mode = |dir: &Path, mode: u32| {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let admin = "var/lib/dpkg";
        let status = base.join("status");
        dpkg_root(&status);
        std::fs::remove_file(status.join(admin).join("status")).unwrap();
        symlink(host.join("status"), status.join(admin).join("status")).unwrap();
        let info = base.join("info");
        dpkg_root(&info);
        symlink(host.join("status"), info.join(admin).join("info/x.list")).unwrap();
        let rpm = base.join("rpm");
        std::fs::create_dir_all(rpm.join("var/lib/rpm")).unwrap();
        symlink(host.join("status"), rpm.join("var/lib/rpm/rpmdb.sqlite")).unwrap();
        // The root, its database, the directory locked, the link in it, and the tool.
        let cases = [
            (&status, admin, admin, "status", "dpkg-query"),
            (&info, admin, "var/lib/dpkg/info", "x.list", "dpkg-query"),
            (&rpm, "var/lib/rpm", "var/lib/rpm", "rpmdb.sqlite", "rpm"),
        ];
        for (root, db, locked, link, tool) in cases {
            let (db, locked_dir) = (root.join(db), root.join(locked));
            // Listed, the link is refused.
            let err = database_in_root(root, &db, tool).unwrap_err();
            assert!(
                format!("{err:#}").contains(&format!("{link} is a link")),
                "{err:#}"
            );
            mode(&locked_dir, 0o111);
            // Root, and some container setups, list it anyway, and then this proves nothing.
            // CI runs the suite as a non-root user, where the skip fails instead.
            if std::fs::read_dir(&locked_dir).is_ok() {
                mode(&locked_dir, 0o755);
                crate::test_support::skip_required(&format!(
                    "cannot make {} unlistable (running as root?), so this test proves nothing",
                    locked_dir.display()
                ));
                return;
            }
            // The link is still there, and an open by name follows it.
            let through = std::fs::read_to_string(locked_dir.join(link));
            let got = database_in_root(root, &db, tool);
            mode(&locked_dir, 0o755);
            assert_eq!(through.unwrap(), "Package: secret\n");
            let err = format!("{:#}", got.expect_err("an unlistable directory passed"));
            assert!(
                err.contains(&format!("cannot list {}", locked_dir.display())),
                "{err}"
            );
            assert!(
                err.contains(tool) && err.contains("pack with --packages none"),
                "{err}"
            );
        }
    }

    #[test]
    fn a_database_link_that_only_the_host_resolves_refuses_the_lookup() {
        // TASK-357 (F61), TASK-358 (F62). A link in the root's database that leaves the root names a
        // host file to this host. Each such shape is refused before dpkg-query or rpm runs.
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let host = base.join("host");
        std::fs::create_dir_all(host.join("info")).unwrap();
        std::fs::write(host.join("status"), "Package: secret\n").unwrap();
        std::fs::write(host.join("info/secret.list"), "/etc/secret\n").unwrap();
        let refused = |root: &Path, dir: &str| {
            let err = database_in_root(root, &root.join(dir), "dpkg-query").unwrap_err();
            format!("{err:#}")
        };
        let fresh = |name: &str| {
            let root = base.join(name);
            dpkg_root(&root);
            root
        };
        let admin = "var/lib/dpkg";

        // The status file, a `.list` file, and the whole directory, out of the root.
        let root = fresh("status");
        std::fs::remove_file(root.join(admin).join("status")).unwrap();
        symlink(host.join("status"), root.join(admin).join("status")).unwrap();
        let err = refused(&root, admin);
        assert!(err.contains("var/lib/dpkg/status is a link"), "{err}");
        assert!(err.contains("pack with --packages none"), "{err}");
        let root = fresh("list");
        symlink(
            host.join("info/secret.list"),
            root.join(admin).join("info/x.list"),
        )
        .unwrap();
        assert!(refused(&root, admin).contains("info/x.list"));
        let root = fresh("dir");
        std::fs::rename(root.join(admin), root.join("var/lib/real")).unwrap();
        symlink(&host, root.join(admin)).unwrap();
        assert!(refused(&root, admin).contains("var/lib/dpkg is a link"));
        // A relative link that climbs out.
        let root = fresh("climb");
        std::fs::remove_file(root.join(admin).join("status")).unwrap();
        symlink("../../../../host/status", root.join(admin).join("status")).unwrap();
        assert!(refused(&root, admin).contains("status is a link"));
        // An absolute one that stays in the root passes, and the check goes on behind it: a link there
        // that leads nowhere is refused, one level down too.
        let root = fresh("absolute");
        std::fs::rename(root.join(admin), root.join("var/lib/real")).unwrap();
        symlink("/var/lib/real", root.join(admin)).unwrap();
        database_in_root(&root, &root.join(admin), "dpkg-query").unwrap();
        symlink("/none", root.join("var/lib/real/info/x.list")).unwrap();
        assert!(refused(&root, admin).contains("var/lib/dpkg/info/x.list is a link"));

        // So do a relative link inside the root, as Fedora's rpm one, no database at all, and the
        // host's own `/`.
        let root = fresh("relative");
        std::fs::create_dir_all(root.join("usr/lib/sysimage/rpm")).unwrap();
        symlink("../../usr/lib/sysimage/rpm", root.join("var/lib/rpm")).unwrap();
        database_in_root(&root, &root.join("var/lib/rpm"), "rpm").unwrap();
        std::fs::rename(root.join(admin), root.join("var/lib/dpkg.real")).unwrap();
        symlink("dpkg.real", root.join(admin)).unwrap();
        database_in_root(&root, &root.join(admin), "dpkg-query").unwrap();
        database_in_root(&base.join("none"), &base.join("none/var/lib/dpkg"), "dpkg").unwrap();
        database_in_root(Path::new("/"), Path::new("/var/lib/dpkg"), "dpkg-query").unwrap();

        // The lookup refuses it before dpkg-query runs, so no host package is named.
        let root = fresh("owners");
        std::fs::remove_file(root.join(admin).join("status")).unwrap();
        symlink(host.join("status"), root.join(admin).join("status")).unwrap();
        let db = Database::open(Manager::Dpkg, &root, &admin_dir(&root), &[], false);
        let err = owners_in(&db, &root, &[], &[], true).unwrap_err();
        assert!(
            format!("{err:#}").contains("refusing the package database"),
            "{err:#}"
        );
    }

    #[test]
    fn a_report_only_dpkg_lookup_reads_no_records() {
        // TASK-383 (F101). `dpkg-query -s` runs only for the SBOM or the image, as rpm's half
        // already does.
        let dpkg_query = Command::new("dpkg-query").arg("--version").output();
        required!(dpkg_query.ok(), "dpkg-query is not installed");
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        dpkg_root(&root);
        let files = vec![(
            root.join("usr/lib/aarch64-linux-gnu/libfake.so.1"),
            PathBuf::from("/usr/lib/aarch64-linux-gnu/libfake.so.1"),
        )];
        let db = database_in(&root, &[], false).unwrap();
        let records = |want| match owners_in(&db, &root, &files, &[], want).unwrap().records {
            Records::Dpkg(r) => r.len(),
            Records::Rpm(_) | Records::Apk(_) => unreachable!(),
        };
        assert_eq!(records(true), 1);
        assert_eq!(records(false), 0);
    }

    // TASK-802. dpkg-query waits on a FIFO forever. One at `status` is refused by name, and so is the
    // list of a package that dpkg knows. A list of no package is never opened.
    #[test]
    fn a_fifo_in_a_dpkg_database_is_refused_only_if_dpkg_opens_it() {
        let dpkg_query = Command::new("dpkg-query").arg("--version").output();
        required!(dpkg_query.ok(), "dpkg-query is not installed");
        for (name, refused) in [
            ("status", true),
            ("info/libfake1:arm64.list", true),
            ("info/stray.list", false),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let root = std::fs::canonicalize(tmp.path()).unwrap();
            dpkg_root(&root);
            let at = root.join("var/lib/dpkg").join(name);
            assert_eq!(at.exists(), refused, "{name}");
            let _ = std::fs::remove_file(&at);
            let mode = rustix::fs::Mode::from_raw_mode(0o600);
            let fifo = rustix::fs::FileType::Fifo;
            rustix::fs::mknodat(rustix::fs::CWD, &at, fifo, mode, 0).unwrap();
            let lib = "usr/lib/aarch64-linux-gnu/libfake.so.1";
            let files = [(root.join(lib), Path::new("/").join(lib))];
            let db = database_in(&root, &[], false).unwrap();
            match owners_in(&db, &root, &files, &[], true) {
                Ok(owners) => assert!(!refused && owners.packages.len() == 1, "{name}"),
                Err(e) => {
                    let e = format!("{e:#}");
                    assert!(refused, "{name}: {e}");
                    assert!(e.contains(&format!("{name} is not a regular file")), "{e}");
                }
            }
        }
    }

    // A stray list that is a FIFO is not the reason for another failure of dpkg-query.
    #[test]
    fn a_dpkg_failure_is_not_blamed_on_a_stray_fifo() {
        let dpkg_query = Command::new("dpkg-query").arg("--version").output();
        required!(dpkg_query.ok(), "dpkg-query is not installed");
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        dpkg_root(&root);
        let info = root.join("var/lib/dpkg/info");
        let mode = rustix::fs::Mode::from_raw_mode(0o600);
        let fifo = rustix::fs::FileType::Fifo;
        let stray = info.join("stray.list");
        rustix::fs::mknodat(rustix::fs::CWD, &stray, fifo, mode, 0).unwrap();
        std::fs::write(info.join("format"), "99\n").unwrap();
        let lib = "usr/lib/aarch64-linux-gnu/libfake.so.1";
        let files = [(root.join(lib), Path::new("/").join(lib))];
        let db = database_in(&root, &[], false).unwrap();
        let err = owners_in(&db, &root, &files, &[], false).err().unwrap();
        let err = format!("{err:#}");
        assert!(err.contains("format"), "{err}");
        assert!(!err.contains("stray.list"), "{err}");
    }

    // decision-285. Each check of a database file, where the walk to the file works.
    #[test]
    fn each_check_of_a_database_tells_of_an_io_error() {
        use crate::resolver::{note_unread, META_FAILS_AT};
        let tmp = tempfile::tempdir().unwrap();
        let root = &std::fs::canonicalize(tmp.path()).unwrap();
        let (status, rpm) = (root.join("var/lib/dpkg/status"), root.join("var/lib/rpm"));
        let main = rpm.join("rpmdb.sqlite");
        for file in [&status, &main] {
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, "x").unwrap();
        }
        let checks: [(&str, &Path, &dyn Fn()); 6] = [
            ("available", &status, &|| _ = dpkg_available_in(root)),
            ("holds", &status, &|| _ = holds_database(root)),
            ("unread", &status, &|| _ = unread_database(root, |_| true)),
            ("unread", &rpm, &|| _ = unread_database(root, |_| true)),
            ("main files", &main, &|| _ = db_copy::rpm_main_files(&rpm)),
            ("copy", &main, &|| {
                _ = db_copy::DbCopy::new(Manager::Rpm, root, &rpm, &[]);
            }),
        ];
        for (name, at, check) in checks {
            assert_eq!(note_unread(check).1, None, "{name}");
            META_FAILS_AT.set(Some(at.to_path_buf()));
            let unread = note_unread(check).1;
            META_FAILS_AT.set(None);
            let why = format!("{} cannot be read (", at.display());
            let told = unread.map(|unread| unread.to_string());
            assert!(told.is_some_and(|u| u.starts_with(&why)), "{name}");
        }
    }

    #[test]
    fn a_root_without_a_database_has_no_manager_and_no_os_release() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(database_in(tmp.path(), &[], false).is_none());
        let owners = Owners {
            records: Records::Dpkg(vec![("libx".into(), "Package: libx\n".into())]),
            ..Owners::default()
        };
        let rootfs = tempfile::tempdir().unwrap();
        let err = stage_records_in(rootfs.path(), &owners, &[], tmp.path()).unwrap_err();
        let root = crate::display::printable(tmp.path());
        assert!(
            format!("{err:#}").contains(&format!("reading {root}'s os-release")),
            "{err:#}"
        );
    }

    #[test]
    fn in_db_finds_no_path_outside_the_root_and_any_path_under_the_host_root() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(in_db(tmp.path(), Path::new("/usr/bin/id")).is_none());
        assert_eq!(
            in_db(Path::new("/"), Path::new("/usr/bin/id")),
            Some("/usr/bin/id".into())
        );
    }

    #[test]
    fn a_selection_defaults_to_report_and_sbom_and_none_stands_alone() {
        let default = PackagesSelection::from_outputs(&[]).unwrap();
        assert!(default.report && default.sbom && !default.image && !default.explicit);
        assert!(
            default.needs_records() && !default.requires_records(),
            "the default builds records, and a host without them must not fail the pack"
        );

        let all = PackagesSelection::from_outputs(&[
            PackagesOutput::Report,
            PackagesOutput::Sbom,
            PackagesOutput::Image,
        ])
        .unwrap();
        assert!(all.report && all.sbom && all.image && all.explicit && all.any());
        assert!(all.needs_records() && all.requires_records());

        let image = PackagesSelection::from_outputs(&[PackagesOutput::Image]).unwrap();
        assert!(image.image && !image.report && !image.sbom);

        let none = PackagesSelection::from_outputs(&[PackagesOutput::None]).unwrap();
        assert!(!none.any() && none.explicit);

        // A text report shows no list, so it drops the default `report` and keeps `sbom`.
        let text = default.for_text_report();
        assert!(!text.report && text.sbom && !text.explicit);
        assert_eq!(all.for_text_report(), all);
        let report = PackagesSelection::from_outputs(&[PackagesOutput::Report]).unwrap();
        assert_eq!(report.for_text_report(), report);
        assert!(
            PackagesSelection::from_outputs(&[PackagesOutput::None, PackagesOutput::Sbom]).is_err()
        );
    }

    #[test]
    fn the_records_label_names_the_record_outputs_as_the_flag_spells_them() {
        use PackagesOutput::{Image, Report, Sbom};
        let label = |outputs: &[_]| {
            PackagesSelection::from_outputs(outputs)
                .unwrap()
                .records_label()
        };
        assert_eq!(label(&[Sbom]), "sbom");
        assert_eq!(label(&[Report, Sbom]), "sbom");
        assert_eq!(label(&[Image]), "image");
        assert_eq!(label(&[Report, Image]), "image");
        assert_eq!(label(&[Sbom, Image]), "sbom,image");
        assert_eq!(PackagesSelection::default().records_label(), "sbom");
    }

    #[test]
    fn search_output_yields_owners_and_skips_diversions() {
        let out = "libc6:amd64: /usr/lib/x86_64-linux-gnu/libc.so.6\n\
                   diversion by libc6 from: /lib64/ld-linux-x86-64.so.2\n\
                   diversion by libc6 to: /lib64/ld-linux-x86-64.so.2.usr-is-merged\n\
                   zlib1g:amd64, zlib1g:i386: /usr/share/doc/zlib1g/copyright\n\
                   tzdata: /usr/share/zoneinfo/UTC\n\
                   garbage with no path\n\
                   ../evil: /etc/passwd\n\
                   diversion by dash from: /usr/bin/sh\n\
                   diversion by dash to: /usr/bin/sh.distrib\n\
                   dash, bash: /usr/bin/sh\n\
                   local diversion from: /usr/bin/vi\n\
                   local diversion to: /usr/bin/vi.orig\n\
                   vim: /usr/bin/vi\n";
        assert_eq!(
            parse_search(out).0,
            [
                ("libc6:amd64", "/usr/lib/x86_64-linux-gnu/libc.so.6"),
                ("zlib1g:amd64", "/usr/share/doc/zlib1g/copyright"),
                ("zlib1g:i386", "/usr/share/doc/zlib1g/copyright"),
                ("tzdata", "/usr/share/zoneinfo/UTC"),
                // Diverted by dash: what is at the path is dash's, not bash's.
                ("dash", "/usr/bin/sh"),
                // Diverted locally: what is at /usr/bin/vi is the administrator's, so vim
                // gets no credit and neither does anyone else.
            ]
            .map(|(p, f)| (p.to_string(), f.to_string()))
        );
        let unnamed = ("../evil".to_string(), "/etc/passwd".to_string());
        assert_eq!(parse_search(out).1, [unnamed]);
    }

    #[test]
    fn owner_line_whose_path_holds_the_word_diversion_is_kept() {
        let out = "pkg: /usr/share/doc/x/diversion notes\n\
                   local diversion from: /opt/my diversion app/a\n\
                   local diversion to: /opt/my diversion app/a.orig\n\
                   diversion by dash from: /opt/dash diversion /b\n\
                   diversion by dash to: /opt/dash diversion /b.distrib\n";
        assert_eq!(
            parse_search(out).0,
            [(
                "pkg".to_string(),
                "/usr/share/doc/x/diversion notes".to_string()
            )]
        );
    }

    #[test]
    fn show_rows_attach_files_by_either_spelling_of_the_name() {
        let mut files = BTreeMap::from([
            (
                "libc6:amd64".to_string(),
                vec!["/b".to_string(), "/a".to_string(), "/a".to_string()],
            ),
            ("tzdata".to_string(), vec!["/z".to_string()]),
            ("ghost".to_string(), vec!["/g".to_string()]),
        ]);
        let rows = "libc6:amd64\tlibc6\t2.41-12\tamd64\tglibc\n\
                    tzdata\ttzdata\t2025b-4\tall\ttzdata\n\
                    short\trow\n";
        let packages = parse_show(rows, &mut files);
        assert_eq!(packages.len(), 2);
        assert_eq!(packages[0].name, "libc6");
        assert_eq!(packages[0].source, "glibc");
        assert_eq!(packages[0].files, ["/a", "/b"], "sorted and deduplicated");
        assert_eq!(packages[1].arch, "all");
        // A package -S named and -W did not show is dropped, not invented.
        assert!(files.contains_key("ghost"));
    }

    #[test]
    fn records_are_split_per_package_and_a_bad_name_is_refused() {
        let out = "Package: libc6\nStatus: install ok installed\nArchitecture: amd64\n\
                   Version: 2.41-12\nDescription: GNU C Library\n one more line\n\n\
                   Package: libc6\nArchitecture: i386\nVersion: 2.41-12\n\n\
                   Package: tzdata\nVersion: 2025b-4\n";
        let records = parse_records(out).unwrap();
        let names: Vec<&str> = records.iter().map(|(f, _)| f.as_str()).collect();
        assert_eq!(names, ["libc6", "libc6:i386", "tzdata"]);
        assert!(records[0].1.starts_with("Package: libc6\n"));
        assert!(records[0].1.ends_with(" one more line\n"));

        // The name becomes a file name under status.d, so it must not be a path.
        assert!(parse_records("Package: ../../etc/passwd\nVersion: 1\n").is_err());
        // So does the architecture of a second stanza with the same name.
        let two = "Package: a\nArchitecture: amd64\n\nPackage: a\nArchitecture: ../x\n";
        assert!(parse_records(two).is_err());
        // A stanza names its package bare. A qualified name would be qualified a second
        // time when the name repeats (`a:amd64:unknown`). Found by the dpkg_output fuzz target.
        assert!(parse_records("Package: a:amd64\n\nPackage: a:amd64\n").is_err());
        let arch = "Package: a\nArchitecture: amd64\n\nPackage: a\nArchitecture: i386:x\n";
        assert!(parse_records(arch).is_err());
        // The same package twice is kept one time, not written twice.
        let twice = "Package: a\nArchitecture: i386\n\nPackage: a\nArchitecture: i386\n\n\
                     Package: a\nArchitecture: i386\n";
        let names: Vec<String> = parse_records(twice)
            .unwrap()
            .into_iter()
            .map(|r| r.0)
            .collect();
        assert_eq!(names, ["a", "a:i386"]);
    }

    #[test]
    fn is_pattern_spots_each_glob_character_and_passes_a_plain_path() {
        for pattern in ["/usr/bin/i?", "/usr/lib/*", "/opt/[ab]/x", "/a\\b"] {
            assert!(is_pattern(pattern), "{pattern}");
        }
        assert!(!is_pattern("/usr/lib/x86_64-linux-gnu/libstdc++.so.6"));
    }

    #[test]
    fn every_reader_runs_over_one_text_and_hands_on_only_safe_names() {
        let text = "diversion by dash from: /bin/sh\ndash: /bin/sh\nlibc6:amd64: /lib/libc.so.6\n\
                    libc6:amd64\tlibc6\t2.41-12\tamd64\tglibc\nlibc6:amd64\tinstalled\n\
                    dash\t../x\t1\tamd64\tdash\ndash\tdash\t1\t\tdash\n\n\
                    Package: libc6\nArchitecture: amd64\n";
        let parsed = parse_dpkg_output(text);
        let owner = |package: &str, path: &str| (package.to_string(), path.to_string());
        assert_eq!(
            parsed.owners,
            [
                owner("dash", "/bin/sh"),
                owner("libc6:amd64", "/lib/libc.so.6")
            ]
        );
        // The two `dash` rows are not package rows: one has a path for a name, and the other
        // has no architecture. Found by the dpkg_output fuzz target.
        assert_eq!(parsed.names, ["libc6:amd64", "libc6", "amd64"]);
        assert_eq!(parsed.record_files, ["libc6"]);
    }

    #[test]
    fn package_names_exclude_anything_path_like() {
        for good in [
            "libc6",
            "libstdc++6",
            "libssl3t64",
            "zlib1g:amd64",
            "g++-14",
        ] {
            assert!(is_package_name(good), "{good}");
        }
        for bad in [
            "", "..", ".", "a/b", "a b", "Libc6", "a:", ":amd64", "a:b:c",
        ] {
            assert!(!is_package_name(bad), "{bad:?}");
        }
    }

    // One dpkg record, for libc6.
    fn libc6_records() -> Records {
        Records::Dpkg(vec![("libc6".into(), "Package: libc6\n".into())])
    }

    #[test]
    fn staged_records_are_removed_on_drop_and_kept_on_keep() {
        let owners = Owners {
            records: libc6_records(),
            ..Owners::default()
        };
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        // Something the user staged: its directory must survive the cleanup.
        std::fs::create_dir_all(rootfs.join("var/lib/mine")).unwrap();
        std::fs::write(rootfs.join("var/lib/mine/data"), b"x").unwrap();

        if !["/etc/os-release", "/usr/lib/os-release"]
            .iter()
            .any(|p| Path::new(p).exists())
        {
            crate::test_support::skip_optional("this host has no os-release to copy");
            return;
        }
        let staged = stage_records(rootfs, &owners, &[]).unwrap();
        assert_eq!(
            std::fs::read_to_string(rootfs.join("var/lib/dpkg/status.d/libc6")).unwrap(),
            "Package: libc6\n"
        );
        assert!(rootfs.join("etc/os-release").is_file());
        drop(staged);
        assert!(!rootfs.join("var/lib/dpkg").exists(), "created dirs go too");
        assert!(!rootfs.join("etc").exists());
        assert!(
            rootfs.join("var/lib/mine/data").exists(),
            "the user's file stays"
        );

        // An os-release the user staged is theirs: it is neither replaced nor removed.
        std::fs::create_dir_all(rootfs.join("etc")).unwrap();
        std::fs::write(rootfs.join("etc/os-release"), b"ID=mine\n").unwrap();
        drop(stage_records(rootfs, &owners, &[]).unwrap());
        assert_eq!(
            std::fs::read_to_string(rootfs.join("etc/os-release")).unwrap(),
            "ID=mine\n"
        );

        stage_records(rootfs, &owners, &[]).unwrap().keep();
        assert!(rootfs.join("var/lib/dpkg/status.d/libc6").is_file());

        // A second call on a tree that already holds the kept record refuses it, and the
        // record stays as it was: a call removes only what it wrote.
        let newer = Owners {
            records: Records::Dpkg(vec![(
                "libc6".into(),
                "Package: libc6\nVersion: 2\n".into(),
            )]),
            ..Owners::default()
        };
        let err = stage_records(rootfs, &newer, &[]).unwrap_err();
        assert!(err.downcast_ref::<RecordsSkipped>().is_some(), "{err:#}");
        assert_eq!(
            std::fs::read_to_string(rootfs.join("var/lib/dpkg/status.d/libc6")).unwrap(),
            "Package: libc6\n"
        );
    }

    #[test]
    fn a_record_never_replaces_or_removes_a_file_the_pack_staged() {
        // The packed binary or an --include sits at its host path, so a host that keeps it
        // under status.d puts it where a record goes. Neither the write nor the cleanup of
        // the temporary `sbom` records may touch it.
        let owners = Owners {
            records: Records::Dpkg(vec![
                ("coreutils".into(), "Package: coreutils\n".into()),
                ("libc6".into(), "Package: libc6\n".into()),
            ]),
            ..Owners::default()
        };
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        let binary = rootfs.join("var/lib/dpkg/status.d/libc6");
        std::fs::create_dir_all(binary.parent().unwrap()).unwrap();
        std::fs::write(&binary, b"\x7fELF the packed binary").unwrap();

        let err = stage_records(rootfs, &owners, &[]).unwrap_err();
        assert!(err.downcast_ref::<RecordsSkipped>().is_some(), "{err:#}");
        assert!(
            format!("{err:#}").contains("/var/lib/dpkg/status.d/libc6 is already in the image"),
            "{err:#}"
        );
        assert_eq!(
            std::fs::read(&binary).unwrap(),
            b"\x7fELF the packed binary"
        );
        assert!(
            !rootfs.join("var/lib/dpkg/status.d/coreutils").exists(),
            "the record this call wrote is taken back"
        );
    }

    // On a failure after the record and its directories are written, the call takes all of
    // them back and keeps what the user staged.
    #[test]
    fn a_failed_staging_leaves_nothing_behind() {
        let owners = Owners {
            records: Records::Dpkg(vec![("libx".into(), "Package: libx\n".into())]),
            ..Owners::default()
        };
        // An empty root has no os-release, so the call fails after the record is written.
        let root = tempfile::tempdir().unwrap();
        let fails = |rootfs: &Path| {
            let err = stage_records_in(rootfs, &owners, &[], root.path()).unwrap_err();
            assert!(err.downcast_ref::<RecordsSkipped>().is_some(), "{err:#}");
            assert!(format!("{err:#}").contains("os-release"), "{err:#}");
        };

        let empty = tempfile::tempdir().unwrap();
        fails(empty.path());
        assert_eq!(std::fs::read_dir(empty.path()).unwrap().count(), 0);

        let mine = tempfile::tempdir().unwrap();
        let data = mine.path().join("var/lib/mine/data");
        std::fs::create_dir_all(data.parent().unwrap()).unwrap();
        std::fs::write(&data, b"x").unwrap();
        fails(mine.path());
        assert_eq!(std::fs::read(&data).unwrap(), b"x");
        assert!(!mine.path().join("var/lib/dpkg").exists());
    }

    #[test]
    fn a_directory_on_a_record_path_stays_and_a_dangling_os_release_is_left_alone() {
        // A directory where a record must go makes the write fail after status.d exists.
        let owners = Owners {
            records: libc6_records(),
            ..Owners::default()
        };
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        std::fs::create_dir_all(rootfs.join("var")).unwrap();
        // Make `var/lib/dpkg/status.d/libc6` a directory by staging it first.
        std::fs::create_dir_all(rootfs.join("var/lib/dpkg/status.d/libc6")).unwrap();
        // A collision like any other, so the default packs on without the records.
        let err = stage_records(rootfs, &owners, &[]).unwrap_err();
        assert!(err.downcast_ref::<RecordsSkipped>().is_some(), "{err:#}");
        assert!(
            rootfs.join("var/lib/dpkg/status.d/libc6").is_dir(),
            "theirs stays"
        );

        let rootfs = tmp.path().join("clean");
        std::fs::create_dir(&rootfs).unwrap();
        std::fs::create_dir(rootfs.join("etc")).unwrap();
        std::os::unix::fs::symlink("/nonexistent", rootfs.join("etc/os-release")).unwrap();
        // os-release "exists" (as a dangling link), so it is left alone and staging succeeds;
        // dropping the guard must then remove var/ entirely.
        drop(stage_records(&rootfs, &owners, &[]).unwrap());
        assert!(!rootfs.join("var").exists());
        assert!(rootfs.join("etc/os-release").is_symlink());
    }

    #[test]
    fn a_record_never_replaces_a_file_the_user_added() {
        let owners = Owners {
            records: libc6_records(),
            ..Owners::default()
        };
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        let record = rootfs.join("var/lib/dpkg/status.d/libc6");
        std::fs::create_dir_all(record.parent().unwrap()).unwrap();
        std::fs::write(&record, b"the user's own file").unwrap();

        // The user staged this path with --add-file in this very pack.
        let protected = [PathBuf::from("/var/lib/dpkg/status.d/libc6")];
        let err = stage_records(rootfs, &owners, &protected).unwrap_err();
        assert!(format!("{err:#}").contains("--add-file"), "{err:#}");
        assert_eq!(std::fs::read(&record).unwrap(), b"the user's own file");
        // The same file with no such claim is still not replaced.
        let err = stage_records(rootfs, &owners, &[]).unwrap_err();
        assert!(
            format!("{err:#}").contains("already in the image"),
            "{err:#}"
        );
        assert_eq!(std::fs::read(&record).unwrap(), b"the user's own file");
    }

    #[test]
    fn what_blocks_the_records_is_named_by_its_escaped_path_in_the_image() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        std::fs::create_dir(rootfs.join("a")).unwrap();
        std::fs::write(rootfs.join("a/f\ng"), "x").unwrap();
        std::os::unix::fs::symlink("a", rootfs.join("l\nm")).unwrap();
        for (dir, want) in [
            (
                "a/f\ng/db",
                "cannot record packages: /a/f\\ng is a file in ",
            ),
            ("l\nm/db", "cannot record packages: /l\\nm is a symlink in "),
        ] {
            let err = dirs_free(rootfs, &rootfs.join(dir)).unwrap_err();
            assert!(err.to_string().starts_with(want), "{err}");
        }
    }

    #[test]
    fn records_never_follow_a_symlink_out_of_the_rootfs() {
        let owners = Owners {
            records: libc6_records(),
            ..Owners::default()
        };
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        std::fs::create_dir(&outside).unwrap();

        // A directory link: `var` points out of the rootfs.
        let rootfs = tmp.path().join("a");
        std::fs::create_dir(&rootfs).unwrap();
        std::os::unix::fs::symlink(&outside, rootfs.join("var")).unwrap();
        let err = stage_records(&rootfs, &owners, &[]).unwrap_err();
        assert!(format!("{err:#}").contains("is a symlink"), "{err:#}");
        assert!(err.is::<RecordsBlocked>(), "{err:#}");
        assert_eq!(
            std::fs::read_dir(&outside).unwrap().count(),
            0,
            "nothing escaped"
        );

        // A file link at the record's own name must not be written through either.
        let rootfs = tmp.path().join("b");
        std::fs::create_dir_all(rootfs.join("var/lib/dpkg/status.d")).unwrap();
        let target = outside.join("victim");
        std::fs::write(&target, b"untouched").unwrap();
        std::os::unix::fs::symlink(&target, rootfs.join("var/lib/dpkg/status.d/libc6")).unwrap();
        let err = stage_records(&rootfs, &owners, &[]).unwrap_err();
        assert!(err.downcast_ref::<RecordsSkipped>().is_some(), "{err:#}");
        assert_eq!(std::fs::read(&target).unwrap(), b"untouched");
    }

    #[test]
    fn a_write_error_while_staging_records_is_not_skippable() {
        // An unwritable directory is a write error in the output tree, not a collision, so
        // even the default selection fails on it, also for a root whose database is elsewhere.
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("etc")).unwrap();
        std::fs::write(root.path().join("etc/os-release"), "ID=root\n").unwrap();
        for (at, elsewhere) in [(STATUS_D, false), ("etc", false), ("etc", true)] {
            let owners = Owners {
                records: libc6_records(),
                elsewhere,
                ..Owners::default()
            };
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path().join(at);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
            let refused = std::fs::write(dir.join("probe"), b"").is_err();
            required!(
                refused.then_some(()),
                "root writes into a read-only directory"
            );
            let err = stage_records_in(tmp.path(), &owners, &[], root.path()).unwrap_err();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(err.downcast_ref::<RecordsSkipped>().is_none(), "{err:#}");
            assert!(!err.is::<RecordsBlocked>(), "{err:#}");
            assert!(format!("{err:#}").contains("writing"), "{err:#}");
        }
    }

    #[test]
    fn a_path_dpkg_would_read_as_a_pattern_is_never_asked() {
        // On a dpkg host `dpkg-query -S '/usr/bin/i?'` answers for id AND ip. Neither is
        // the file that was asked about, so the answer must be empty. A pattern is never
        // asked, so dpkg-query does not run and the answer is empty on every host.
        let found = search(
            Path::new("/"),
            Source::host(),
            &[PathBuf::from("/usr/bin/i?")],
        )
        .unwrap();
        assert_eq!(found, Default::default());
        let premise = (dpkg_available() && Path::new("/usr/bin/id").exists()).then_some(());
        required!(premise, "no dpkg database that owns /usr/bin/id");
        // Guard the premise: the literal path IS owned, so an empty answer above is the
        // filter at work and not a host that knows nothing.
        let (literal, _) = search(
            Path::new("/"),
            Source::host(),
            &[PathBuf::from("/usr/bin/id")],
        )
        .unwrap();
        assert!(
            literal.iter().all(|(_, p)| p == "/usr/bin/id"),
            "{literal:?}"
        );
        assert!(!literal.is_empty(), "dpkg owns /usr/bin/id on this host");
    }

    #[test]
    fn only_an_installed_package_is_credited_by_convention() {
        // `dpkg-query -W` lists every package the database knows. A removed package whose
        // configuration files remain reads `config-files`, and one that was never installed
        // reads `not-installed`. Neither built the file on this host.
        let rows = "ca-certificates\tinstalled\n\
                    ca-certificates-java\tconfig-files\n\
                    never-here\tnot-installed\n\
                    libfoo:amd64\tinstalled\n\
                    ../evil\tinstalled\n\
                    no-tab-in-this-row\n";
        let named: Vec<&str> = installed_packages(rows).collect();
        assert_eq!(named, ["ca-certificates", "libfoo:amd64"]);
    }

    // TASK-452: one `-S` answer holds both spellings; `credit` decides who owns each path.
    #[test]
    fn a_path_keeps_its_own_owner_and_else_takes_its_short_spellings() {
        let pair = |package: &str, path: &str| (package.to_string(), path.to_string());
        let asked = vec!["/usr/lib/x".to_string()];
        let shorts = vec![pair("/lib/x", "/usr/lib/x")];
        // (a) Both spellings owned: only the long owner is credited.
        let found = [pair("long", "/usr/lib/x"), pair("short", "/lib/x")];
        assert_eq!(
            credit(&found, &asked, &shorts),
            [pair("long", "/usr/lib/x")]
        );
        // (b) Only the short spelling owned: its owner is credited to the long path.
        let found = [pair("short", "/lib/x")];
        assert_eq!(
            credit(&found, &asked, &shorts),
            [pair("short", "/usr/lib/x")]
        );
        // (c) The long path is diverted to nobody, so `parse_search` left it no owner: the
        // short owner is credited.
        let out = "local diversion from: /usr/lib/x\nlocal diversion to: /usr/lib/x.orig\n\
                   long: /usr/lib/x\nshort: /lib/x\n";
        assert_eq!(
            credit(&parse_search(out).0, &asked, &shorts),
            [pair("short", "/usr/lib/x")]
        );
        // (d) The short spelling is asked too: both paths are credited, once each.
        let both = vec!["/lib/x".to_string(), "/usr/lib/x".to_string()];
        let found = [pair("short", "/lib/x")];
        assert_eq!(
            credit(&found, &both, &shorts),
            [pair("short", "/lib/x"), pair("short", "/usr/lib/x")]
        );
        // An answer for a path that was neither asked nor mapped is dropped.
        let found = [pair("stray", "/etc/other")];
        assert_eq!(credit(&found, &asked, &shorts), [] as [(String, String); 0]);
    }

    #[test]
    fn each_path_is_asked_once_and_a_pattern_never() {
        let host: Vec<PathBuf> = ["/usr/lib/x", "/lib/x", "/usr/lib/x", "/usr/bin/i?"]
            .iter()
            .map(PathBuf::from)
            .collect();
        let asked = asked_paths(&host);
        assert_eq!(asked, ["/usr/lib/x", "/lib/x"]);
        // The short spelling of /usr/lib/x is already asked, so it is not added again.
        let shorts = vec![
            ("/lib/x".to_string(), "/usr/lib/x".to_string()),
            ("/lib/y".to_string(), "/usr/lib/y".to_string()),
        ];
        assert_eq!(
            search_args(&asked, &shorts),
            ["/usr/lib/x", "/lib/x", "/lib/y"]
        );
    }

    #[test]
    fn a_short_spelling_is_asked_only_where_it_is_the_same_file() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir_all(root.join("usr/lib")).unwrap();
        std::fs::write(root.join("usr/lib/x"), b"x").unwrap();
        let asked = vec!["/usr/lib/x".to_string(), "/usrlocal/x".to_string()];
        // Not merged: /lib/x is missing, so it is not the same file.
        assert_eq!(short_spellings(&root, &asked), [] as [(String, String); 0]);
        std::fs::create_dir_all(root.join("lib")).unwrap();
        std::fs::write(root.join("lib/x"), b"x").unwrap();
        // Same bytes in a separate file is still not merged.
        assert_eq!(short_spellings(&root, &asked), [] as [(String, String); 0]);
        std::fs::remove_dir_all(root.join("lib")).unwrap();
        std::os::unix::fs::symlink("usr/lib", root.join("lib")).unwrap();
        // Merged: /usr/lib/x gains /lib/x, and /usrlocal/x is not under /usr.
        std::fs::create_dir_all(root.join("usrlocal")).unwrap();
        std::fs::write(root.join("usrlocal/x"), b"x").unwrap();
        // So a strip of the letters `/usr` would find /local/x to be the same file.
        std::os::unix::fs::symlink("usrlocal", root.join("local")).unwrap();
        assert_eq!(
            short_spellings(&root, &asked),
            [("/lib/x".to_string(), "/usr/lib/x".to_string())]
        );
    }

    #[test]
    fn a_package_that_lists_the_short_spelling_owns_the_merged_file() {
        let dpkg_query = Command::new("dpkg-query").arg("--version").output();
        required!(dpkg_query.ok(), "dpkg-query is not installed");
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        dpkg_root(&root);
        let admin = root.join("var/lib/dpkg");
        let mut status = std::fs::read_to_string(admin.join("status")).unwrap();
        status.push_str(
            "Package: libold1\nStatus: install ok installed\nPriority: optional\n\
             Section: libs\nInstalled-Size: 10\nMaintainer: Test <t@example.invalid>\n\
             Architecture: arm64\nMulti-Arch: same\nSource: old\nVersion: 1.0-1\n\
             Description: old library\n An old one.\n\n",
        );
        std::fs::write(admin.join("status"), status).unwrap();
        // The package ships the file as /lib/..., and this root is merged: lib -> usr/lib.
        std::fs::write(
            admin.join("info/libold1:arm64.list"),
            "/.\n/lib\n/lib/libold.so.1\n",
        )
        .unwrap();
        std::fs::write(root.join("usr/lib/libold.so.1"), b"").unwrap();
        std::os::unix::fs::symlink("usr/lib", root.join("lib")).unwrap();
        let files = vec![(
            root.join("usr/lib/libold.so.1"),
            PathBuf::from("/usr/lib/libold.so.1"),
        )];
        let db = database_in(&root, &[], false).unwrap();
        let owners = owners_in(&db, &root, &files, &[], false).unwrap();
        assert!(
            owners
                .packages
                .iter()
                .any(|p| p.name == "libold1" && p.files == ["/usr/lib/libold.so.1"]),
            "{:?}",
            owners.packages
        );
    }

    // TASK-1039. The sentences are those of real versions: 1.16.18 to 1.23.7, then 1.16.1 and 1.15.
    #[test]
    fn exit_1_of_dpkg_query_is_no_only_with_its_own_sentence() {
        let no = |path: &str| format!("dpkg-query: no path found matching pattern {path}\n");
        assert!(said_no("", &no("/x"), &["/x"]));
        let both = no("/x") + &no("/y");
        assert!(said_no("", &both, &["/x", "/y"]));
        for package in [
            "dpkg-query: no packages found matching ca-certificates\n",
            "No packages found matching ca-certificates.\n",
        ] {
            assert!(said_no("", package, &["ca-certificates"]), "{package}");
            assert!(!said_no("", package, &["other"]), "{package}");
        }
        for old in [
            "dpkg-query: no path found matching pattern /x.\n",
            "dpkg: /x not found.\n",
        ] {
            assert!(said_no("", old, &["/x"]), "{old}");
        }
        // DPKG_COLORS=always, and a path as dpkg 1.17 cuts it.
        let bold = "\u{1b}[1mdpkg-query:\u{1b}[0m no path found matching pattern /x\n";
        assert!(said_no("", bold, &["/x/."]));
        assert!(said_no("", &no("/a\nb"), &["/a\nb"]));
        assert!(said_no("", &no("/a\r"), &["/a\r"]));

        // Rows beside the sentence, a diversion's too, and a warning before it.
        let rows = "diversion by dash from: /bin/sh\ndiversion by dash to: /bin/sh.distrib\n\
                    dash: /bin/sh\nlibc6:amd64, libc6:i386: /etc/x\n";
        let warning = "dpkg-query: warning: files list file for package 'odd' missing; assuming \
                       package has no files currently installed\n";
        let asked = ["/x", "/bin/sh", "/bin/sh.distrib", "/etc/x"];
        assert!(said_no(rows, &(warning.to_string() + &no("/x")), &asked));

        // Another error is no answer, alone, with rows, or after the sentence for another path.
        let locked = "dpkg-query: error: the database is locked\n";
        assert!(!said_no("", locked, &["/x"]));
        assert!(!said_no("", warning, &["/x"]));
        assert!(!said_no(rows, locked, &["/bin/sh"]));
        assert!(!said_no("", &(no("/x") + locked), &["/x", "/y"]));
        assert!(!said_no("", &no("/xy"), &["/x"]));
        assert!(!said_no("", "sh: dpkg: /x not found.\n", &["/x"]));
        assert!(!said_no("", &no("/x"), &["/.x"]));
        // A row has one slash at the start, however many were asked.
        assert!(said_no(rows, &no("//x"), &["//x", "//bin/sh"]));

        // A wrapper that drops the messages: taken as before.
        assert!(said_no(rows, "", &["/x", "/bin/sh"]));
        assert!(said_no("", "\n", &["/x"]));
    }

    // TASK-578. More `-S` paths than one exec can take (E2BIG): the owners are the same as
    // for the owned path asked alone.
    #[test]
    fn a_search_too_long_for_one_exec_still_finds_the_owners() {
        let dpkg_query = Command::new("dpkg-query").arg("--version").output();
        required!(dpkg_query.ok(), "dpkg-query is not installed");
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        dpkg_root(&root);
        let owned = PathBuf::from("/usr/lib/aarch64-linux-gnu/libfake.so.1");
        let tools = Source {
            root: &root,
            deadline: None,
            confined: false,
        };
        let (alone, _) = search(&root, tools, std::slice::from_ref(&owned)).unwrap();
        assert_eq!(
            alone,
            [("libfake1:arm64".into(), owned.to_string_lossy().into())]
        );
        let arg_max = crate::proc::tests::exec_limit();
        // Unowned paths past ARG_MAX, the owned one in the middle. Not under /usr, so no
        // short spelling is looked up for them.
        let pad = "x".repeat(200);
        let mut host: Vec<PathBuf> = (0..arg_max / 200 + 1000)
            .map(|i| PathBuf::from(format!("/opt/{i:07}/{pad}")))
            .collect();
        let bytes: usize = host.iter().map(|p| p.as_os_str().len() + 1).sum();
        assert!(bytes > arg_max, "{bytes} bytes fit ARG_MAX {arg_max}");
        host.insert(host.len() / 2, owned);
        // The split is needed: one exec of the whole list is refused.
        let one = Command::new("dpkg-query")
            .arg("-S")
            .arg("--")
            .args(&host)
            .output();
        assert_eq!(
            one.map(|_| ()).map_err(|e| e.raw_os_error()),
            Err(Some(libc::E2BIG))
        );
        assert_eq!(search(&root, tools, &host).unwrap().0, alone);
    }

    // TASK-1039. A `--sysroot` lookup keeps a limited part of the messages, and dpkg prints a line for
    // each path with no owner. Cut, a right answer reads as a failed lookup.
    #[test]
    fn a_root_s_lookup_reads_every_no_owner_line() {
        let dpkg_query = Command::new("dpkg-query").arg("--version").output();
        required!(dpkg_query.ok(), "dpkg-query is not installed");
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        dpkg_root(&root);
        let lib = PathBuf::from("/usr/lib/aarch64-linux-gnu/libfake.so.1");
        let mut files = vec![(root.join(lib.strip_prefix("/").unwrap()), lib.clone())];
        files.extend((0..2000).map(|i| {
            let path = format!("opt/{i:060}");
            (root.join(&path), Path::new("/").join(path))
        }));
        let bytes: usize = files.iter().map(|(_, image)| image.as_os_str().len()).sum();
        assert!(bytes > crate::proc::STDERR_KEPT, "{bytes} bytes fit");
        let db = database_in(&root, &[], false).unwrap();
        assert!(db.source().unwrap().deadline.is_some());
        let owners = owners_in(&db, &root, &files, &[], true).unwrap();
        assert_eq!(owners.packages.len(), 1, "{:?}", owners.packages);
        assert_eq!(owners.packages[0].files, [lib.to_string_lossy()]);
    }

    #[test]
    fn a_short_spelling_needs_both_spellings_to_be_one_file() {
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("real");
        let link = tmp.path().join("link");
        let other = tmp.path().join("other");
        std::fs::write(&real, b"x").unwrap();
        std::fs::write(&other, b"x").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let s = |p: &Path| p.to_str().unwrap().to_string();
        assert!(
            same_file(Path::new("/"), &s(&real), &s(&link)),
            "a merged path is one file"
        );
        assert!(
            !same_file(Path::new("/"), &s(&real), &s(&other)),
            "same bytes, different file"
        );
        assert!(!same_file(Path::new("/"), &s(&real), "/no/such/path"));
    }
}
