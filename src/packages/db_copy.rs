//! The private copy of a `--sysroot` root's package database, the only one that this host's
//! dpkg-query, rpm and rpmdb open.
//!
//! These tools trust the directory that they read. rpm creates a missing file through a dangling
//! link, Berkeley DB takes paths from a `DB_CONFIG` file, and each of them waits for a writer on a
//! FIFO. So the copy holds only the files that they need, by name. What rpm makes beside them
//! (locks, region files, SQLite's `-shm`) it makes in the copy.
//!
//! A database that the tools read in place must read the same from the copy. So an entry that is no
//! file keeps its shape there, and the tool fails on it only if it needs it.

use super::Manager;
use crate::display::{printable, printable_all};
use anyhow::{bail, Context, Result};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

// The files that `rpm -q`, `rpm -qf` and `rpmdb --exportdb` open, by backend, with its main file
// first: Berkeley DB (the indexes are for a package, a file and a capability), ndb and SQLite. rpm
// builds a missing index again.
const RPM_BACKENDS: [&[&str]; 3] = [
    &["Packages", "Name", "Basenames", "Providename"],
    &["Packages.db", "Index.db"],
    &["rpmdb.sqlite"],
];
// SQLite reads this one too, and does without it. Not its `-journal`: that can name another file,
// which SQLite deletes.
const SQLITE_WAL: &str = "rpmdb.sqlite-wal";

/// The main database files in `db`, a directory of an rpm database, one per backend.
pub(super) fn rpm_main_files(db: &Path) -> Vec<&'static str> {
    let mains = RPM_BACKENDS.iter().map(|files| files[0]);
    mains
        .filter(|main| crate::resolver::own_meta_of(&db.join(main)).is_some())
        .collect()
}

// What `dpkg-query -S`, `-W` and `-s` open in the admin directory. The files of `DPKG_DIRS` are
// picked by `dpkg_reads`.
const DPKG_FILES: [&str; 3] = ["status", "arch", "diversions"];
const DPKG_DIRS: [&str; 3] = ["info", "updates", "triggers"];

fn dpkg_reads(dir: &str, name: &OsStr) -> bool {
    let name = name.as_encoded_bytes();
    match dir {
        "info" => name == b"format" || name.ends_with(b".list"),
        "updates" => name.iter().all(u8::is_ascii_digit),
        _ => name == b"File" || name == b"Unincorp",
    }
}

/// The paths where a link can hide a part of the dpkg database in `dir` under `root`: `dir` itself, each
/// of `DPKG_FILES` and `DPKG_DIRS` in it, also one that is not there, and in those directories each link
/// that `dpkg_reads` picks.
pub(super) fn dpkg_paths(root: &Path, dir: &Path) -> Vec<PathBuf> {
    let mut paths = vec![dir.to_path_buf()];
    paths.extend(DPKG_FILES.iter().chain(&DPKG_DIRS).map(|n| dir.join(n)));
    for sub in DPKG_DIRS {
        let from = dir.join(sub);
        // One that cannot be listed is refused elsewhere.
        for (name, kind) in super::entries_in(root, &from).unwrap_or_default() {
            if kind == rustix::fs::FileType::Symlink && dpkg_reads(sub, &name) {
                paths.push(from.join(name));
            }
        }
    }
    paths
}

/// The same for `dir`, a directory of an rpm database, with only the main files in it.
pub(super) fn rpm_paths(dir: &Path) -> Vec<PathBuf> {
    let mains = RPM_BACKENDS.iter().map(|files| dir.join(files[0]));
    std::iter::once(dir.to_path_buf()).chain(mains).collect()
}

// The databases of distro images take tens of megabytes.
const MAX_BYTES: u64 = 4 << 30;

/// What to do with a FIFO, a socket or a device. None can be copied, and the tool can wait on one
/// forever.
#[derive(Clone, Copy)]
enum Odd {
    /// The tool opens it.
    Refuse,
    /// The tool does without it.
    LeaveOut,
    /// Only the tool knows whether it opens it. A link to itself in its place fails that open.
    Block,
}

/// The write side of the copy failed, in this directory. Another one can work.
#[derive(Debug)]
struct NoPlace(PathBuf);

impl std::fmt::Display for NoPlace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "cannot make a private copy of the package database in {}, so set TMPDIR to a writable \
             directory with room for it, or pack with --packages none",
            printable(&self.0)
        )
    }
}

/// The copy, removed when this is dropped, or when a signal ends scratchsmith.
#[derive(Debug)]
pub(super) struct DbCopy {
    root: PathBuf,
    // The name of each `Odd::Block` file, and its refusal.
    blocked: Vec<(String, String)>,
    _dir: crate::proc::DirAtSignal,
}

impl DbCopy {
    /// Copy the database in `dir`, a directory under `root`, to `$TMPDIR`, or else to the first of
    /// `spare` that takes it. A file that is missing, or a link with no target in the root, is left
    /// out.
    pub(super) fn new(
        manager: Manager,
        root: &Path,
        dir: &Path,
        spare: &[PathBuf],
    ) -> Result<Self> {
        Self::in_first(manager, root, dir, &std::env::temp_dir(), spare)
    }

    fn in_first(
        manager: Manager,
        root: &Path,
        dir: &Path,
        place: &Path,
        spare: &[PathBuf],
    ) -> Result<Self> {
        let no_place = match Self::within(manager, root, dir, MAX_BYTES, place) {
            Err(e) if e.is::<NoPlace>() => e,
            done => return done,
        };
        for place in spare {
            match Self::within(manager, root, dir, MAX_BYTES, place) {
                Err(e) if e.is::<NoPlace>() => {}
                done => return done,
            }
        }
        Err(no_place)
    }

    fn within(manager: Manager, root: &Path, dir: &Path, limit: u64, place: &Path) -> Result<Self> {
        let no_place = || NoPlace(place.to_path_buf());
        let tmp = crate::proc::DirAtSignal::new(|| {
            crate::tempdir::private_tempdir_in(place, "scratchsmith-db-")
        })
        .with_context(no_place)?;
        // rpm ignores a `--root` that is not absolute and reads the host's database.
        let private = std::fs::canonicalize(tmp.path()).with_context(no_place)?;
        let to = private.join(dir.strip_prefix(root).unwrap_or(dir));
        if !to.starts_with(&private) || private == Path::new("/") {
            bail!("no private place for a copy of {}", printable(dir));
        }
        std::fs::create_dir_all(&to).with_context(no_place)?;
        let mut copy = Copier {
            root,
            place,
            left: limit,
            blocked: Vec::new(),
        };
        match manager {
            Manager::Rpm => copy.rpm(dir, &to)?,
            Manager::Dpkg => copy.dpkg(dir, &to)?,
        }
        Ok(DbCopy {
            root: private,
            blocked: copy.blocked,
            _dir: tmp,
        })
    }

    /// Move the files of `dir`, a directory under `root`, to `path`, where this host's rpm looks for a
    /// database. That can be in the user's home, as on Ubuntu.
    pub(super) fn moved_to(self, root: &Path, dir: &Path, path: &Path) -> Result<Self> {
        use std::path::Component;
        let now = self.root.join(dir.strip_prefix(root).unwrap_or(dir));
        let wanted = self.root.join(path.strip_prefix("/").unwrap_or(path));
        if now == wanted {
            return Ok(self);
        }
        if path.components().any(|part| part == Component::ParentDir) {
            bail!(
                "this host's rpm looks for a database in {}, and a private copy cannot have a path \
                 with `..`",
                printable(path)
            );
        }
        // In two steps, because `path` can be under the present directory.
        let between = self.root.join(".moved");
        std::fs::rename(&now, &between)
            .and_then(|()| std::fs::create_dir_all(wanted.parent().unwrap_or(&self.root)))
            .and_then(|()| std::fs::rename(&between, &wanted))
            .context("moving the private copy of the package database")?;
        Ok(self)
    }

    /// The root to give the tool in place of the `--sysroot` one.
    pub(super) fn root(&self) -> &Path {
        &self.root
    }

    /// `err`, from dpkg-query, with the refusal of the blocked list that it is about, if any. Not
    /// every dpkg names the file, but each names the package, some with its architecture.
    pub(super) fn explain(&self, err: anyhow::Error) -> anyhow::Error {
        let said = format!("{err:#}");
        let about = |list: &str| {
            let package = list.strip_suffix(".list").unwrap_or(list);
            said.contains(&format!("/{list}"))
                || said.contains("files list")
                    && (said.contains(&format!("'{package}'"))
                        || said.contains(&format!("'{package}:")))
        };
        match self.blocked.iter().find(|(name, _)| about(name)) {
            Some((_, refusal)) => err.context(refusal.clone()),
            None => err,
        }
    }
}

struct Copier<'a> {
    root: &'a Path,
    place: &'a Path,
    // The bytes that the rest of the copy may take.
    left: u64,
    blocked: Vec<(String, String)>,
}

impl Copier<'_> {
    fn rpm(&mut self, dir: &Path, to: &Path) -> Result<()> {
        let is_file = |main: &str| {
            crate::resolver::canonical_in(self.root, &dir.join(main))
                .and_then(|file| crate::resolver::meta_of(&file))
                .is_some_and(|meta| meta.is_file())
        };
        let present = RPM_BACKENDS.map(|files| is_file(files[0]));
        let others = |i: usize| (0..present.len()).any(|other| other != i && present[other]);
        for (i, files) in RPM_BACKENDS.iter().enumerate() {
            for name in *files {
                // Which backend rpm picks is up to the host, so only the one that is there alone is
                // sure to be read.
                let odd = if !others(i) && (present[i] || *name == files[0]) {
                    Odd::Refuse
                } else {
                    Odd::LeaveOut
                };
                self.file(&dir.join(name), &to.join(name), odd)?;
            }
        }
        self.file(&dir.join(SQLITE_WAL), &to.join(SQLITE_WAL), Odd::LeaveOut)
    }

    fn dpkg(&mut self, dir: &Path, to: &Path) -> Result<()> {
        for name in DPKG_FILES {
            self.file(&dir.join(name), &to.join(name), Odd::Refuse)?;
        }
        for sub in DPKG_DIRS {
            let (from, to) = (dir.join(sub), to.join(sub));
            self.file(&from, &to, Odd::Refuse)?;
            // As `from` was, if it is a directory that opens.
            if !to.is_dir() {
                continue;
            }
            let names = super::entries_in(self.root, &from)
                .with_context(|| format!("listing {}", printable(&from)))?;
            for (name, _) in names {
                if dpkg_reads(sub, &name) {
                    // dpkg-query opens the list of each package that it knows, and no other.
                    let list = sub == "info" && name != "format";
                    let odd = if list { Odd::Block } else { Odd::Refuse };
                    self.file(&from.join(&name), &to.join(&name), odd)?;
                }
            }
        }
        Ok(())
    }

    // Copy `from`, or give `to` the same shape.
    fn file(&mut self, from: &Path, to: &Path, odd: Odd) -> Result<()> {
        use std::io::{Read, Seek, Write};
        use std::os::unix::fs::OpenOptionsExt;
        let refusal = |why: &str| {
            let [under, from_shown] = printable_all([self.root, from]);
            let text = format!(
                "refusing the package database under {under}: {from_shown} {why}, or pack with --packages none"
            );
            crate::resolver::advice_on(from, text)
        };
        let too_big = || anyhow::anyhow!(refusal("takes the database past 4 GiB. Make it smaller"));
        let reading = || format!("reading {}", printable(from));
        let no_place = || NoPlace(self.place.to_path_buf());
        // A link to itself, so the tool gets the same error as from a loop in the root.
        let block = || {
            std::os::unix::fs::symlink(to.file_name().unwrap_or_default(), to)
                .with_context(no_place)
        };
        let create = |mode| {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(to)
                .with_context(no_place)
        };
        let opened = match crate::resolver::open_in(self.root, from, true) {
            Ok(file) => Some(file),
            Err(e) => match e.raw_os_error() {
                _ if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Some(libc::ELOOP) => return block(),
                // Root can get this too, as from NFS, and can then read a file of any mode here.
                Some(libc::EACCES) if rustix::process::geteuid().is_root() => return block(),
                Some(libc::EACCES) => return create(0).map(drop),
                // What the open of a socket gives.
                Some(libc::ENXIO) => None,
                _ => return Err(e).with_context(reading),
            },
        };
        let meta = opened.as_ref().map(std::fs::File::metadata).transpose();
        let meta = meta.with_context(reading)?;
        if meta.as_ref().is_some_and(std::fs::Metadata::is_dir) {
            return std::fs::create_dir(to).with_context(no_place);
        }
        let (Some(mut opened), Some(meta)) = (opened, meta.filter(std::fs::Metadata::is_file))
        else {
            let refusal = refusal("is not a regular file. Replace it");
            match odd {
                Odd::Refuse => bail!(refusal),
                Odd::LeaveOut => {}
                Odd::Block => {
                    block()?;
                    let name = to.file_name().unwrap_or_default();
                    self.blocked
                        .push((name.to_string_lossy().into_owned(), refusal));
                }
            }
            return Ok(());
        };
        if meta.len() > self.left {
            return Err(too_big());
        }
        let mut out = create(0o600)?;
        let mut left = self.left;
        let mut chunk = Vec::new();
        loop {
            chunk.clear();
            let read = (&mut opened).take(64 << 10).read_to_end(&mut chunk);
            let read = read.with_context(reading)? as u64;
            if read == 0 {
                break;
            }
            left = left.checked_sub(read).ok_or_else(too_big)?;
            // A hole stays a hole, so a sparse file takes no more room than in the root.
            if chunk.iter().all(|byte| *byte == 0) {
                out.seek_relative(read.cast_signed())
                    .with_context(no_place)?;
            } else {
                out.write_all(&chunk).with_context(no_place)?;
            }
        }
        out.set_len(self.left - left).with_context(no_place)?;
        self.left = left;
        Ok(())
    }
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    const RPM_DB: &str = "var/lib/rpm";

    // Also into a directory below the present one, and never out of the copy.
    #[test]
    fn a_copy_moves_to_the_path_that_rpm_reads() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let db = root.join(RPM_DB);
        std::fs::create_dir_all(&db).unwrap();
        std::fs::write(db.join("rpmdb.sqlite"), "x").unwrap();
        let copy = || DbCopy::new(Manager::Rpm, &root, &db, &[]).unwrap();
        for path in [
            "/var/lib/rpm",
            "/usr/lib/sysimage/rpm",
            "/home/a b/.rpmdb",
            "/var/lib/rpm/.rpmdb",
            "//.rpmdb",
        ] {
            let moved = copy().moved_to(&root, &db, Path::new(path)).unwrap();
            let at = moved.root().join(path.trim_start_matches('/'));
            assert_eq!(rpm_main_files(&at), ["rpmdb.sqlite"], "{path}");
            assert_eq!(
                rpm_main_files(&moved.root().join(RPM_DB)).len(),
                usize::from(path == "/var/lib/rpm")
            );
        }
        let up = copy().moved_to(&root, &db, Path::new("/x/../../y/.rpmdb"));
        assert!(up.unwrap_err().to_string().contains("with `..`"));
        assert_eq!(rpm_main_files(&db), ["rpmdb.sqlite"], "the root changed");
    }

    // A root with an empty `dir`, and the guard that removes it.
    fn root_with(dir: &str) -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap().join("root");
        std::fs::create_dir_all(root.join(dir)).unwrap();
        (tmp, root)
    }

    fn fifo(at: &Path) {
        special(at, rustix::fs::FileType::Fifo);
    }

    fn special(at: &Path, kind: rustix::fs::FileType) {
        let mode = rustix::fs::Mode::from_raw_mode(0o600);
        rustix::fs::mknodat(rustix::fs::CWD, at, kind, mode, 0).unwrap();
    }

    // Every file under `dir`, by its path from there, sorted.
    fn listed(dir: &Path) -> Vec<String> {
        let mut found = Vec::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap().to_string();
            if path.is_dir() {
                found.extend(listed(&path).into_iter().map(|f| format!("{name}/{f}")));
            } else {
                found.push(name);
            }
        }
        found.sort();
        found
    }

    // TASK-802. Only the named files come over, as private regular files with the root's bytes: a
    // link inside the root by its target, and nothing for a link that leads nowhere.
    #[test]
    fn an_rpm_copy_holds_only_the_database_files() {
        let (_tmp, root) = root_with(RPM_DB);
        let db = root.join(RPM_DB);
        std::fs::write(root.join("var/lib/real"), "main").unwrap();
        symlink("../real", db.join("Packages")).unwrap();
        for name in [
            "Name",
            "DB_CONFIG",
            "__db.001",
            ".rpm.lock",
            "log.0000000001",
        ] {
            std::fs::write(db.join(name), "x").unwrap();
        }
        for name in ["rpmdb.sqlite-journal", "rpmdb.sqlite-shm"] {
            std::fs::write(db.join(name), "x").unwrap();
        }
        symlink("/nowhere/planted", db.join("rpmdb.sqlite")).unwrap();

        let copy = DbCopy::new(Manager::Rpm, &root, &db, &[]).unwrap();
        let to = copy.root().join(RPM_DB);
        assert_eq!(
            listed(copy.root()),
            ["var/lib/rpm/Name", "var/lib/rpm/Packages"]
        );
        let main = to.join("Packages");
        assert_eq!(std::fs::read(&main).unwrap(), b"main");
        let meta = main.symlink_metadata().unwrap();
        assert!(meta.is_file() && meta.permissions().mode() & 0o777 == 0o600);
        let mode = copy.root().metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        let at = copy.root().to_path_buf();
        drop(copy);
        assert!(!at.exists(), "the copy stayed behind");
    }

    #[test]
    fn a_dpkg_copy_holds_what_dpkg_query_opens() {
        let (_tmp, root) = root_with("var/lib/dpkg/info");
        let db = root.join("var/lib/dpkg");
        std::fs::create_dir(db.join("updates")).unwrap();
        for name in [
            "status",
            "status-old",
            "diversions",
            "lock",
            "info/format",
            "info/a.list",
            "info/a.postinst",
            "updates/0001",
            "updates/tmp.i",
        ] {
            std::fs::write(db.join(name), name).unwrap();
        }
        let copy = DbCopy::new(Manager::Dpkg, &root, &db, &[]).unwrap();
        let to = copy.root().join("var/lib/dpkg");
        assert_eq!(
            listed(&to),
            [
                "diversions",
                "info/a.list",
                "info/format",
                "status",
                "updates/0001"
            ]
        );
        // dpkg reads a missing directory another way than an empty one, so none is added.
        assert!(!to.join("triggers").exists());
    }

    // A FIFO with no writer and a socket in place of a database file that the tool reads: each is
    // refused, also one that may be missing, and the open of the FIFO does not wait.
    #[test]
    fn a_database_file_that_is_not_regular_is_refused() {
        const DPKG: &str = "var/lib/dpkg";
        for (manager, dir, name, beside) in [
            (Manager::Rpm, RPM_DB, "Packages", "Name"),
            (Manager::Rpm, RPM_DB, "Basenames", "Packages"),
            (Manager::Rpm, RPM_DB, "rpmdb.sqlite", "Name"),
            (Manager::Rpm, RPM_DB, "Index.db", "Packages.db"),
            (Manager::Dpkg, DPKG, "status", "arch"),
            (Manager::Dpkg, DPKG, "info/format", "status"),
            (Manager::Dpkg, DPKG, "updates/0001", "status"),
            (Manager::Dpkg, DPKG, "triggers/File", "status"),
            (Manager::Dpkg, DPKG, "info", "status"),
        ] {
            // A socket from mknod: a bind takes no path over 107 bytes.
            for kind in [rustix::fs::FileType::Fifo, rustix::fs::FileType::Socket] {
                let (_tmp, root) = root_with(dir);
                let at = root.join(dir).join(name);
                std::fs::create_dir_all(at.parent().unwrap()).unwrap();
                std::fs::write(root.join(dir).join(beside), "x").unwrap();
                special(&at, kind);
                let err = DbCopy::new(manager, &root, &root.join(dir), &[]).unwrap_err();
                let err = err.to_string();
                assert!(
                    err.contains(&format!("{name} is not a regular file")),
                    "{err}"
                );
                assert!(err.contains("--packages none"), "{err}");
            }
        }
    }

    // One at the name of another format, or at SQLite's -wal, is no reason to refuse a real
    // database.
    #[test]
    fn a_fifo_at_the_name_of_another_format_or_the_wal_is_left_out() {
        for (name, mains) in [
            ("Index.db", &["rpmdb.sqlite"][..]),
            ("Packages.db", &["rpmdb.sqlite"]),
            ("Name", &["rpmdb.sqlite"]),
            ("rpmdb.sqlite-wal", &["rpmdb.sqlite"]),
            ("rpmdb.sqlite", &["Packages"]),
            // Which of the two rpm reads is up to the host.
            ("Name", &["Packages", "rpmdb.sqlite"]),
        ] {
            let (_tmp, root) = root_with(RPM_DB);
            let db = root.join(RPM_DB);
            for main in mains {
                std::fs::write(db.join(main), "x").unwrap();
            }
            fifo(&db.join(name));
            let copy = DbCopy::new(Manager::Rpm, &root, &db, &[]).unwrap();
            assert_eq!(listed(&copy.root().join(RPM_DB)), mains, "{name}");
        }
    }

    // A tool gets the error that it had from the root, and only from a file that it opens.
    #[test]
    fn an_entry_that_is_no_file_keeps_its_shape() {
        let (_tmp, root) = root_with("var/lib/dpkg/info");
        let db = root.join("var/lib/dpkg");
        symlink("arch", db.join("arch")).unwrap();
        symlink("triggers", db.join("triggers")).unwrap();
        std::fs::create_dir(db.join("diversions")).unwrap();
        std::fs::write(db.join("status"), "x").unwrap();
        std::fs::set_permissions(db.join("status"), PermissionsExt::from_mode(0o000)).unwrap();
        fifo(&db.join("info/x.list"));
        let copy = DbCopy::new(Manager::Dpkg, &root, &db, &[]).unwrap();
        let to = copy.root().join("var/lib/dpkg");
        for link in ["arch", "triggers", "info/x.list"] {
            let err = std::fs::File::open(to.join(link)).unwrap_err();
            assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "{link}");
        }
        assert!(to.join("diversions").is_dir());
        // Root reads a file of any mode, so there it is copied.
        if !rustix::process::geteuid().is_root() {
            let mode = to.join("status").metadata().unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0);
        }
        // The refusal names the blocked list, whether or not the tool does.
        for said in [
            "cannot open info/x.list",
            "files list of package 'x'",
            "files list file for package 'x:arm64'",
        ] {
            let err = format!("{:#}", copy.explain(anyhow::anyhow!(said)));
            assert!(err.contains("info/x.list is not a regular file"), "{err}");
            assert!(err.ends_with(said), "{err}");
        }
        // Not on a failure about something else, or about the list of another package.
        for said in [
            "bad format",
            "cannot open info/libx.list",
            "files list of package 'y'",
            "files list file for package 'libx:arm64'",
        ] {
            let err = format!("{:#}", copy.explain(anyhow::anyhow!(said)));
            assert_eq!(err, said);
        }
    }

    // A sparse file can claim any size, and takes no more room in the copy than in the root.
    #[test]
    fn a_hole_stays_a_hole() {
        use std::os::unix::fs::{FileExt, MetadataExt};
        const LEN: u64 = 64 << 20;
        let (_tmp, root) = root_with(RPM_DB);
        let db = root.join(RPM_DB);
        let from = std::fs::File::create(db.join("Packages")).unwrap();
        from.write_all_at(b"main", 1 << 20).unwrap();
        from.set_len(LEN).unwrap();
        let copy = DbCopy::new(Manager::Rpm, &root, &db, &[]).unwrap();
        let to = copy.root().join(RPM_DB).join("Packages");
        assert!(std::fs::read(&to).unwrap() == std::fs::read(db.join("Packages")).unwrap());
        let taken = to.metadata().unwrap().blocks() * 512;
        assert!(taken < 1 << 20, "{taken} bytes on the disk");
    }

    // Only a failed write goes on to the next place. A refusal is about the database.
    #[test]
    fn the_copy_goes_to_the_first_place_that_takes_it() {
        let (tmp, root) = root_with(RPM_DB);
        let db = root.join(RPM_DB);
        std::fs::write(db.join("Packages"), "x").unwrap();
        let missing = tmp.path().join("missing");
        let within = |limit| DbCopy::within(Manager::Rpm, &root, &db, limit, &missing);
        let err = within(MAX_BYTES).unwrap_err();
        assert!(err.is::<NoPlace>());
        let err = format!("{err:#}");
        for part in ["set TMPDIR", "--packages none", "No such file"] {
            assert!(err.contains(part), "{err}");
        }
        let first = |spare: &[PathBuf]| DbCopy::in_first(Manager::Rpm, &root, &db, &missing, spare);
        let places = ["also-missing", "second", "third"].map(|name| tmp.path().join(name));
        std::fs::create_dir(&places[1]).unwrap();
        std::fs::create_dir(&places[2]).unwrap();
        let second = std::fs::canonicalize(&places[1]).unwrap();
        let copy = first(&places).unwrap();
        assert_eq!(copy.root().parent(), Some(&*second));
        // The error is about the place that the user can set.
        let err = first(&places[..1]).unwrap_err().to_string();
        assert!(err.contains("/missing,"), "{err}");
        std::fs::remove_file(db.join("Packages")).unwrap();
        fifo(&db.join("Packages"));
        let err = DbCopy::within(Manager::Rpm, &root, &db, MAX_BYTES, tmp.path()).unwrap_err();
        assert!(!err.is::<NoPlace>(), "{err:#}");
    }

    // The limit is on the sum of the files, and a sparse file is refused by its length.
    #[test]
    fn a_database_past_the_limit_is_refused() {
        let (tmp, root) = root_with(RPM_DB);
        let db = root.join(RPM_DB);
        std::fs::write(db.join("Packages"), "12345").unwrap();
        std::fs::write(db.join("Name"), "123").unwrap();
        DbCopy::within(Manager::Rpm, &root, &db, 8, tmp.path()).unwrap();
        let err = DbCopy::within(Manager::Rpm, &root, &db, 7, tmp.path()).unwrap_err();
        assert!(
            err.to_string().contains("Name takes the database past"),
            "{err}"
        );

        let sparse = std::fs::File::create(db.join("rpmdb.sqlite")).unwrap();
        sparse.set_len(MAX_BYTES + 1).unwrap();
        let err = DbCopy::new(Manager::Rpm, &root, &db, &[]).unwrap_err();
        assert!(
            err.to_string().contains("rpmdb.sqlite takes the database"),
            "{err}"
        );
    }
}
