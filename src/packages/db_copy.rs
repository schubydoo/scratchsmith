//! The private copy of a `--sysroot` root's package database, the only one that this host's
//! dpkg-query, rpm and rpmdb open.
//!
//! These tools trust the directory that they read. rpm creates a missing file through a dangling
//! link, Berkeley DB takes paths from a `DB_CONFIG` file, and each of them waits for a writer on a
//! FIFO. So the copy holds only the files that they need, by name, each a regular file. What rpm
//! makes beside them (locks, region files, SQLite's `-shm`) it makes in the copy.

use super::Manager;
use crate::display::printable;
use anyhow::{bail, Context, Result};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

// Every file that `rpm -q`, `rpm -qf` and `rpmdb --exportdb` open, by backend: Berkeley DB (its
// main file, and the indexes for a package, a file and a capability), ndb and SQLite. rpm builds a
// missing index again. Not SQLite's `-journal`: it can name another file, which SQLite deletes.
const RPM_FILES: [&str; 8] = [
    "Packages",
    "Name",
    "Basenames",
    "Providename",
    "Packages.db",
    "Index.db",
    "rpmdb.sqlite",
    "rpmdb.sqlite-wal",
];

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

// A sparse file in the root can claim any size, and the copy would write it out. The databases of
// distro images take tens of megabytes.
const MAX_BYTES: u64 = 4 << 30;

/// The copy, removed when this is dropped.
#[derive(Debug)]
pub(super) struct DbCopy {
    root: PathBuf,
    _dir: tempfile::TempDir,
}

impl DbCopy {
    /// Copy the database in `dir`, a directory under `root`. A file that is missing, or a link
    /// with no target in the root, is left out.
    pub(super) fn new(manager: Manager, root: &Path, dir: &Path) -> Result<Self> {
        Self::within(manager, root, dir, MAX_BYTES)
    }

    fn within(manager: Manager, root: &Path, dir: &Path, limit: u64) -> Result<Self> {
        let tmp = crate::tempdir::private_tempdir("scratchsmith-db-")
            .context("creating a directory for a copy of the package database")?;
        // rpm ignores a `--root` that is not absolute and reads the host's database.
        let private = std::fs::canonicalize(tmp.path())
            .with_context(|| format!("resolving {}", printable(tmp.path())))?;
        let to = private.join(dir.strip_prefix(root).unwrap_or(dir));
        if !to.starts_with(&private) || private == Path::new("/") {
            bail!("no private place for a copy of {}", printable(dir));
        }
        let make = |dir: &Path| {
            std::fs::create_dir_all(dir).with_context(|| format!("creating {}", printable(dir)))
        };
        make(&to)?;
        let mut copy = Copier { root, left: limit };
        match manager {
            Manager::Rpm => {
                for name in RPM_FILES {
                    copy.file(&dir.join(name), &to.join(name))?;
                }
            }
            Manager::Dpkg => {
                for name in DPKG_FILES {
                    copy.file(&dir.join(name), &to.join(name))?;
                }
                for sub in DPKG_DIRS {
                    let (from, to) = (dir.join(sub), to.join(sub));
                    let Some(real) =
                        crate::resolver::canonical_in(root, &from).filter(|d| d.is_dir())
                    else {
                        continue;
                    };
                    make(&to)?;
                    // Only names come from this listing. Each file is opened inside the root.
                    for entry in std::fs::read_dir(&real)
                        .with_context(|| format!("listing {}", printable(&from)))?
                    {
                        let name = entry?.file_name();
                        if dpkg_reads(sub, &name) {
                            copy.file(&from.join(&name), &to.join(&name))?;
                        }
                    }
                }
            }
        }
        Ok(DbCopy {
            root: private,
            _dir: tmp,
        })
    }

    /// The root to give the tool in place of the `--sysroot` one.
    pub(super) fn root(&self) -> &Path {
        &self.root
    }
}

struct Copier<'a> {
    root: &'a Path,
    // The bytes that the rest of the copy may take.
    left: u64,
}

impl Copier<'_> {
    fn file(&mut self, from: &Path, to: &Path) -> Result<()> {
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;
        let refuse = |why: &str| {
            anyhow::anyhow!(
                "refusing the package database under {}: {} {why}, or pack with --packages none",
                printable(self.root),
                printable(from)
            )
        };
        let opened = match crate::resolver::open_in(self.root, from, true) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            // What the open of a socket gives.
            Err(e) if e.raw_os_error() == Some(libc::ENXIO) => {
                return Err(refuse("is not a regular file. Replace it"))
            }
            opened => opened.with_context(|| format!("reading {}", printable(from)))?,
        };
        let meta = opened
            .metadata()
            .with_context(|| format!("reading {}", printable(from)))?;
        if !meta.is_file() {
            return Err(refuse("is not a regular file. Replace it"));
        }
        let copying = || format!("copying {} to {}", printable(from), printable(to));
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(to)
            .with_context(copying)?;
        // The length first, so a sparse file is refused before any byte of it is written.
        let copied = if meta.len() > self.left {
            meta.len()
        } else {
            std::io::copy(&mut opened.take(self.left + 1), &mut out).with_context(copying)?
        };
        self.left = self
            .left
            .checked_sub(copied)
            .ok_or_else(|| refuse("takes the database past 4 GiB. Make it smaller"))?;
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

    // A root with an empty `dir`, and the guard that removes it.
    fn root_with(dir: &str) -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap().join("root");
        std::fs::create_dir_all(root.join(dir)).unwrap();
        (tmp, root)
    }

    fn fifo(at: &Path) {
        rustix::fs::mknodat(
            rustix::fs::CWD,
            at,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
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

        let copy = DbCopy::new(Manager::Rpm, &root, &db).unwrap();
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
        let copy = DbCopy::new(Manager::Dpkg, &root, &db).unwrap();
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

    // A FIFO with no writer, a directory and a socket at a database name: each is refused, and
    // the open of the FIFO does not wait.
    #[test]
    fn a_database_file_that_is_not_regular_is_refused() {
        for (manager, dir, name) in [
            (Manager::Rpm, RPM_DB, "Packages"),
            (Manager::Rpm, RPM_DB, "rpmdb.sqlite"),
            (Manager::Rpm, RPM_DB, "Index.db"),
            (Manager::Dpkg, "var/lib/dpkg", "status"),
            (Manager::Dpkg, "var/lib/dpkg/info", "x.list"),
        ] {
            for kind in ["fifo", "dir", "socket"] {
                let (_tmp, root) = root_with(dir);
                let at = root.join(dir).join(name);
                let mut socket = None;
                match kind {
                    "fifo" => fifo(&at),
                    "dir" => std::fs::create_dir(&at).unwrap(),
                    _ => socket = Some(std::os::unix::net::UnixListener::bind(&at).unwrap()),
                }
                let db = root.join(dir.trim_end_matches("/info"));
                let err = DbCopy::new(manager, &root, &db).unwrap_err().to_string();
                drop(socket);
                assert!(
                    err.contains(&format!("{name} is not a regular file")),
                    "{kind}: {err}"
                );
                assert!(err.contains("--packages none"), "{kind}: {err}");
            }
        }
    }

    // The limit is on the sum of the files, and a sparse file is refused by its length.
    #[test]
    fn a_database_past_the_limit_is_refused() {
        let (_tmp, root) = root_with(RPM_DB);
        let db = root.join(RPM_DB);
        std::fs::write(db.join("Packages"), "12345").unwrap();
        std::fs::write(db.join("Name"), "123").unwrap();
        DbCopy::within(Manager::Rpm, &root, &db, 8).unwrap();
        let err = DbCopy::within(Manager::Rpm, &root, &db, 7).unwrap_err();
        assert!(
            err.to_string().contains("Name takes the database past"),
            "{err}"
        );

        let sparse = std::fs::File::create(db.join("rpmdb.sqlite")).unwrap();
        sparse.set_len(MAX_BYTES + 1).unwrap();
        let err = DbCopy::new(Manager::Rpm, &root, &db).unwrap_err();
        assert!(
            err.to_string().contains("rpmdb.sqlite takes the database"),
            "{err}"
        );
    }
}
