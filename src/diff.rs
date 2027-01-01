//! Compare two staged rootfs directories (`diff` subcommand): the files added, removed,
//! and changed between them, the modes that changed, the empty directories in only one tree, the
//! FIFOs, sockets and devices that differ, plus the total size delta. An image-drift regression gate.
//! Pairs with `unpack` — an OCI image extracted to a directory is diffed the same way.

use crate::report::{
    DiffFile, DiffList, DiffMode, DiffReport, DiffSpecial, EscapedPath, SpecialFile, SpecialKind,
};
use anyhow::{Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _; // a write to a String cannot fail, so its result is dropped
use std::io::Read;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
// walkdir 3 returns its own `Metadata`, `FileType` and `Permissions`, with their own traits.
use walkdir::os::unix::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};

// What a path is. A symlink compares by its raw target. A regular file's content is read only
// when the other tree has a regular file of the same size there (`same_content`).
#[derive(PartialEq)]
enum Kind {
    File,
    Symlink(OsString),
}

// One file's identity for comparison: its size, its kind, and its permission bits. A symlink
// has no mode of its own on Linux, so it carries none.
struct Entry {
    size: u64,
    kind: Kind,
    mode: Option<u32>,
}

// One tree: its regular files and symlinks, its directories with their permission bits, and its
// FIFOs, sockets and devices, which are never opened.
// `unpack` strips setuid and setgid, so a mode is the only permission signal left to compare.
#[derive(Default)]
struct Tree {
    files: BTreeMap<OsString, Entry>,
    dirs: BTreeMap<OsString, u32>,
    special: BTreeMap<OsString, SpecialFile>,
}

impl Tree {
    // A directory with nothing under it. Keys sort by byte, so the first key at or after
    // `dir/` is under it if any is. `special` does not count until 3.0 (TASK-1192): without the
    // entry, `--exit-code` would go from 1 to 0 for a directory that holds only a FIFO.
    fn is_empty_dir(&self, dir: &OsStr) -> bool {
        let prefix = OsString::from_vec([dir.as_bytes(), b"/"].concat());
        let under = |map_key: Option<&OsString>| {
            map_key.is_some_and(|k| k.as_bytes().starts_with(prefix.as_bytes()))
        };
        !under(self.files.range(prefix.clone()..).next().map(|(k, _)| k))
            && !under(self.dirs.range(prefix.clone()..).next().map(|(k, _)| k))
    }
}

// Walk `root`, record every regular file, symlink, FIFO, socket and device and every directory's mode,
// keyed by path relative to `root`. Symlinks are compared by target, never followed. Keys and targets stay raw bytes:
// a lossy conversion would merge two names that differ only in non-UTF-8 bytes. An `OsString`
// key sorts by bytes, as the old `String` key did; a `PathBuf` would sort by component.
fn scan(root: &Path) -> Result<Tree> {
    let mut tree = Tree::default();
    for entry in crate::walk(root) {
        // walkdir's error, and every path below, can carry a file name out of an image
        // someone else built, so each is escaped (`shown`) before it reaches the terminal.
        // walkdir 3 keeps the OS cause in `source()`, so the whole chain is shown.
        let entry = entry.map_err(|e| {
            anyhow::anyhow!(
                "walking {}: {}",
                shown(root),
                crate::display::escape_for_display(&format!("{:#}", anyhow::Error::new(e)))
            )
        })?;
        let rel = entry
            .path()
            .strip_prefix(root)
            .with_context(|| format!("{} is not under {}", shown(entry.path()), shown(root)))?
            .as_os_str()
            .to_owned();
        if rel.is_empty() {
            continue; // the root itself
        }
        let meta = entry.metadata().map_err(|e| {
            let chain = format!("{:#}", anyhow::Error::new(e));
            anyhow::anyhow!("{}", crate::display::escape_for_display(&chain))
        })?;
        if meta.file_type().is_symlink() {
            let target = std::fs::read_link(entry.path())
                .with_context(|| format!("reading {}", shown(entry.path())))?;
            tree.files.insert(
                rel,
                Entry {
                    size: 0,
                    kind: Kind::Symlink(target.into_os_string()),
                    mode: None,
                },
            );
        } else if meta.is_file() {
            // Opened even when it is never compared, so a file that cannot be opened fails the
            // diff whether or not the other tree has it.
            open(entry.path())?;
            tree.files.insert(
                rel,
                Entry {
                    size: meta.len(),
                    kind: Kind::File,
                    mode: Some(meta.permissions().mode() & 0o7777),
                },
            );
        } else if meta.is_dir() {
            tree.dirs.insert(rel, meta.permissions().mode() & 0o7777);
        } else if let Some(special) = special_file(&meta) {
            tree.special.insert(rel, special);
        }
    }
    Ok(tree)
}

fn special_file(meta: &walkdir::Metadata) -> Option<SpecialFile> {
    let file_type = meta.file_type();
    let kind = if file_type.is_fifo() {
        SpecialKind::Fifo
    } else if file_type.is_socket() {
        SpecialKind::Socket
    } else if file_type.is_char_device() {
        SpecialKind::CharacterDevice
    } else if file_type.is_block_device() {
        SpecialKind::BlockDevice
    } else {
        return None;
    };
    let is_device = matches!(
        kind,
        SpecialKind::CharacterDevice | SpecialKind::BlockDevice
    );
    let device = is_device.then(|| {
        let number = meta.rdev();
        format!(
            "{}:{}",
            rustix::fs::major(number),
            rustix::fs::minor(number)
        )
    });
    Some(SpecialFile { kind, device })
}

// The deprecation line for an argument that exists and is not a directory. The walk reads it
// as an empty tree, so two different files compare as no change. 3.0 refuses it. A missing
// path is already an error, from the walk.
fn not_a_directory(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    (!meta.is_dir()).then(|| {
        format!(
            "{} is not a directory, so diff reads it as an empty tree. This is deprecated, and \
             3.0 will refuse it. Pass a rootfs directory, such as one from `pack --no-build \
             --output` or `unpack`",
            crate::display::escape_for_display(&path.to_string_lossy())
        )
    })
}

/// The deprecation warnings for `build`'s arguments, for the caller to print before it runs
/// `build`, so they still show when the walk fails.
pub fn warnings(a: &Path, b: &Path) -> Vec<String> {
    [a, b].into_iter().filter_map(not_a_directory).collect()
}

fn shown(path: &Path) -> String {
    crate::display::escape_for_display(&path.to_string_lossy())
}

// Open a file that the walk found to be a regular file. The content is compared well after
// the walk, so a tree that changes during the diff can put a link, a FIFO or a device at that
// name. The open, the same as the image layer's, does not follow a link at the final name and
// does not wait on a FIFO, and only a regular file is read.
fn open(path: &Path) -> Result<std::fs::File> {
    let file =
        crate::image::open_staged_file(path).with_context(|| format!("reading {}", shown(path)))?;
    let meta = file
        .metadata()
        .with_context(|| format!("reading {}", shown(path)))?;
    if !meta.is_file() {
        anyhow::bail!(
            "reading {}: it is no longer a regular file; the tree changed during the diff",
            shown(path)
        );
    }
    Ok(file)
}

// Whether the two files that `old` and `new` record at `rel` differ.
fn differs(
    roots: (&Path, &Path),
    rel: &OsStr,
    old: &Entry,
    new: &Entry,
    bufs: &mut [Vec<u8>; 2],
) -> Result<bool> {
    match (&old.kind, &new.kind) {
        (Kind::File, Kind::File) if old.size == new.size => {
            Ok(!same_content(&roots.0.join(rel), &roots.1.join(rel), bufs)?)
        }
        (Kind::File, Kind::File) => Ok(true),
        (before, after) => Ok(before != after),
    }
}

// Compare two files of the same size a chunk at a time, without holding either in memory: a
// sparse file from an unpacked hostile layer can claim far more bytes than there is RAM. This
// stops at the first difference, and needs no hashing (TASK-465).
// `bufs` is reused across the pairs of one diff.
fn same_content(a: &Path, b: &Path, bufs: &mut [Vec<u8>; 2]) -> Result<bool> {
    let (mut fa, mut fb) = (open(a)?, open(b)?);
    let [buf_a, buf_b] = bufs;
    loop {
        let na = fill(&mut fa, buf_a).with_context(|| format!("reading {}", shown(a)))?;
        let nb = fill(&mut fb, buf_b).with_context(|| format!("reading {}", shown(b)))?;
        if buf_a[..na] != buf_b[..nb] {
            return Ok(false);
        }
        if na == 0 {
            return Ok(true);
        }
    }
}

// Read until `buf` is full or the file ends, so two files are compared at the same offsets
// whatever sizes their reads return.
fn fill(file: &mut std::fs::File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut got = 0;
    while got < buf.len() {
        match file.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(got)
}

// A path for the report, which holds text. A UTF-8 name is kept as it is. A non-UTF-8 name is
// escaped whole, its invalid bytes as `\xNN`, so two names that differ only in those bytes
// still read differently.
pub(crate) fn report_path(path: &OsStr) -> String {
    let bytes = path.as_bytes();
    if let Ok(text) = std::str::from_utf8(bytes) {
        return text.to_owned();
    }
    let mut out = String::new();
    for chunk in bytes.utf8_chunks() {
        out.push_str(&crate::display::escape_for_display(chunk.valid()));
        for b in chunk.invalid() {
            let _ = write!(out, "\\x{b:02x}");
        }
    }
    out
}

// Sparse files can claim more than `u64::MAX` bytes between them, so the sum stops there: a
// wrapped total would show a huge tree as a small one.
fn total_size(files: &BTreeMap<OsString, Entry>) -> u64 {
    files
        .values()
        .fold(0, |total, e| total.saturating_add(e.size))
}

/// Compare two staged rootfs directories, reporting the files added in `b`, removed from
/// `a`, and changed between them, the files and directories whose mode changed, the empty
/// directories in only one tree, the FIFOs, sockets and devices that differ, plus each side's
/// total file size.
///
/// # Errors
///
/// Fails if a tree cannot be walked, or a file or symlink in it cannot be read.
pub fn build(a: &Path, b: &Path) -> Result<DiffReport> {
    let old_tree = scan(a)?;
    let new_tree = scan(b)?;
    let (old, new) = (&old_tree.files, &new_tree.files);

    // The text of the path that goes to `index` of the list `field`.
    let mut escaped_paths = Vec::new();
    let mut text = |field: DiffList, index: usize, path: &OsStr| {
        if path.to_str().is_none() {
            escaped_paths.push(EscapedPath { field, index });
        }
        report_path(path)
    };

    let mut added = Vec::new();
    let mut changed = Vec::new();
    let mut bufs = [vec![0u8; 64 * 1024], vec![0u8; 64 * 1024]];
    for (path, entry) in new {
        match old.get(path) {
            None => added.push(DiffFile {
                path: text(DiffList::Added, added.len(), path),
                size: entry.size,
            }),
            Some(prev) => {
                if differs((a, b), path, prev, entry, &mut bufs)? {
                    changed.push(text(DiffList::Changed, changed.len(), path));
                }
            }
        }
    }
    let removed: Vec<DiffFile> = old
        .iter()
        .filter(|(path, _)| !new.contains_key(*path))
        .enumerate()
        .map(|(i, (path, entry))| DiffFile {
            path: text(DiffList::Removed, i, path),
            size: entry.size,
        })
        .collect();

    let mode = |m: u32| format!("{m:04o}");
    let file_modes = new.iter().filter_map(|(path, entry)| {
        let (before, after) = (old.get(path)?.mode?, entry.mode?);
        Some((path, before, after))
    });
    let dir_modes = new_tree
        .dirs
        .iter()
        .filter_map(|(path, &after)| Some((path, *old_tree.dirs.get(path)?, after)));
    // Byte order across files and directories, as the other lists are.
    let mut mode_changed: Vec<_> = file_modes
        .chain(dir_modes)
        .filter(|(_, before, after)| before != after)
        .collect();
    mode_changed.sort_by(|x, y| x.0.cmp(y.0));
    let mode_changed = mode_changed
        .into_iter()
        .enumerate()
        .map(|(i, (path, before, after))| DiffMode {
            path: text(DiffList::ModeChanged, i, path),
            before: mode(before),
            after: mode(after),
        })
        .collect();
    // An empty directory in only one tree. A directory that holds anything shows through what
    // it holds.
    let mut lone_empty_dirs = |field: DiffList, tree: &Tree, other: &Tree| -> Vec<String> {
        tree.dirs
            .keys()
            .filter(|path| !other.dirs.contains_key(*path) && tree.is_empty_dir(path))
            .enumerate()
            .map(|(i, path)| text(field, i, path))
            .collect()
    };
    let dirs_added = lone_empty_dirs(DiffList::DirsAdded, &new_tree, &old_tree);
    let dirs_removed = lone_empty_dirs(DiffList::DirsRemoved, &old_tree, &new_tree);
    // By type and device number. The mode is not compared.
    let (old_special, new_special) = (&old_tree.special, &new_tree.special);
    let paths: BTreeSet<_> = old_special.keys().chain(new_special.keys()).collect();
    let special_files = paths
        .into_iter()
        .map(|path| (path, old_special.get(path), new_special.get(path)))
        .filter(|(_, before, after)| before != after)
        .enumerate()
        .map(|(i, (path, before, after))| DiffSpecial {
            path: text(DiffList::SpecialFiles, i, path),
            before: before.cloned(),
            after: after.cloned(),
        })
        .collect();
    // In the order of the lists, not in the order in which they were filled.
    escaped_paths.sort_unstable();

    Ok(DiffReport {
        added,
        removed,
        changed,
        mode_changed,
        dirs_added,
        dirs_removed,
        special_files,
        escaped_paths,
        size_before: total_size(old),
        size_after: total_size(new),
    })
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use crate::report::TextReport as _;
    use crate::test_support::required;
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn only_an_argument_that_is_not_a_directory_is_deprecated() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("a.tar");
        fs::write(&file, b"x").unwrap();
        let line = not_a_directory(&file).expect("a file is not a directory");
        assert!(line.contains("a.tar is not a directory"), "{line}");
        assert!(line.contains("3.0 will refuse it"), "{line}");
        assert_eq!(not_a_directory(tmp.path()), None);
        // A missing path stays the walk's error, with no warning ahead of it.
        assert_eq!(not_a_directory(&tmp.path().join("missing")), None);
    }

    fn write(dir: &Path, rel: &str, body: &[u8]) {
        let p = dir.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }

    #[test]
    fn build_reports_added_removed_and_changed() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        // same/unchanged, changed (content), removed (only in a), added (only in b).
        write(&a, "bin/app", b"same");
        write(&b, "bin/app", b"same");
        write(&a, "lib/libc.so.6", b"old-libc");
        write(&b, "lib/libc.so.6", b"new-libc-longer");
        write(&a, "lib/libgone.so.1", b"gone");
        write(&b, "lib/libnew.so.1", b"brand new");

        let report = build(&a, &b).unwrap();
        assert_eq!(
            report
                .added
                .iter()
                .map(|f| f.path.as_str())
                .collect::<Vec<_>>(),
            vec!["lib/libnew.so.1"]
        );
        assert_eq!(
            report
                .removed
                .iter()
                .map(|f| f.path.as_str())
                .collect::<Vec<_>>(),
            vec!["lib/libgone.so.1"]
        );
        assert_eq!(report.changed, vec!["lib/libc.so.6".to_string()]);
        assert!(report.has_changes());
        // size delta reflects the changed + added - removed bytes.
        assert_eq!(
            report.size_after,
            ("same".len() + "new-libc-longer".len() + "brand new".len()) as u64
        );
    }

    fn chmod(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn a_lost_exec_bit_is_a_mode_change() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        write(&a, "bin/app", b"same");
        write(&b, "bin/app", b"same");
        chmod(&a.join("bin/app"), 0o755);
        chmod(&b.join("bin/app"), 0o644);
        let report = build(&a, &b).unwrap();
        assert!(report.changed.is_empty(), "{:?}", report.changed);
        assert_eq!(report.mode_changed.len(), 1);
        let m = &report.mode_changed[0];
        assert_eq!(
            (m.path.as_str(), m.before.as_str(), m.after.as_str()),
            ("bin/app", "0755", "0644")
        );
        assert!(report.has_changes());
    }

    #[test]
    fn a_world_writable_directory_is_a_mode_change() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        write(&a, "srv/data", b"x");
        write(&b, "srv/data", b"x");
        chmod(&a.join("srv"), 0o755);
        chmod(&b.join("srv"), 0o777);
        let report = build(&a, &b).unwrap();
        let modes: Vec<_> = report
            .mode_changed
            .iter()
            .map(|m| (m.path.as_str(), m.before.as_str(), m.after.as_str()))
            .collect();
        assert_eq!(modes, [("srv", "0755", "0777")]);
    }

    #[test]
    fn a_symlink_has_no_mode_to_compare() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        for root in [&a, &b] {
            fs::create_dir_all(root).unwrap();
            std::os::unix::fs::symlink("target", root.join("link")).unwrap();
        }
        assert!(!build(&a, &b).unwrap().has_changes());
    }

    #[test]
    fn an_empty_directory_in_one_tree_is_reported() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        write(&a, "bin/app", b"x");
        write(&b, "bin/app", b"x");
        fs::create_dir_all(a.join("var/old")).unwrap();
        fs::create_dir_all(b.join("tmp")).unwrap();
        // Nested: only the empty leaf is listed, since it implies its parents.
        fs::create_dir_all(b.join("run/lock")).unwrap();
        let report = build(&a, &b).unwrap();
        assert_eq!(report.dirs_added, ["run/lock", "tmp"]);
        assert_eq!(report.dirs_removed, ["var/old"]);
        assert!(report.added.is_empty() && report.removed.is_empty());
        assert!(report.has_changes());
    }

    fn special(root: &Path, rel: &str, kind: rustix::fs::FileType) {
        let at = root.join(rel);
        fs::create_dir_all(at.parent().unwrap()).unwrap();
        let mode = rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR;
        rustix::fs::mknodat(rustix::fs::CWD, &at, kind, mode, 0).unwrap();
    }

    // TASK-1100. A device needs root, so `tests/cli.rs` has the devices.
    #[test]
    fn a_fifo_or_socket_that_differs_is_named() {
        use rustix::fs::FileType::{Fifo, Socket};
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        for root in [&a, &b] {
            write(root, "run/app", b"x");
            special(root, "run/same", Fifo);
        }
        chmod(&b.join("run/same"), 0o666);
        special(&a, "run/gone", Socket);
        special(&a, "run/other", Fifo);
        special(&b, "run/other", Socket);
        special(&b, "run/new", Fifo);
        let report = build(&a, &b).unwrap();
        assert_eq!(
            report.to_text(),
            "- run/gone (socket)\n+ run/new (FIFO)\n~ run/other (FIFO -> socket)\n\
             size: 1 B -> 1 B (+0 B)"
        );
        // Until 3.0, they alone do not fail `--exit-code`.
        assert!(!report.has_changes());
        assert!(report.only_special_files_differ());
        // A regular file in its place is a difference in 2.x already.
        write(&b, "run/gone", b"");
        let report = build(&a, &b).unwrap();
        assert_eq!(report.added[0].path, "run/gone");
        assert_eq!(report.special_files[0].path, "run/gone");
        assert!(report.has_changes() && !report.only_special_files_differ());
        // Equal trees name none.
        assert!(build(&a, &a).unwrap().to_text().starts_with("no changes\n"));
    }

    // Without the directory entry, `--exit-code` would go from 1 to 0.
    #[test]
    fn a_directory_with_only_a_fifo_still_counts_as_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        fs::create_dir(&a).unwrap();
        special(&b, "run/pipe", rustix::fs::FileType::Fifo);
        let report = build(&a, &b).unwrap();
        assert_eq!(report.dirs_added, ["run"]);
        assert_eq!(report.special_files[0].path, "run/pipe");
        assert!(report.has_changes());
    }

    #[test]
    fn a_new_directory_with_files_shows_through_its_files() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        fs::create_dir_all(&a).unwrap();
        write(&b, "etc/app.conf", b"x");
        // `x-1` sorts between `x` and `x/` by byte, and must not count as under `x`.
        fs::create_dir_all(b.join("x")).unwrap();
        write(&b, "x-1/file", b"y");
        let report = build(&a, &b).unwrap();
        assert_eq!(report.dirs_added, ["x"]);
        let added: Vec<_> = report.added.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(added, ["etc/app.conf", "x-1/file"]);
    }

    #[test]
    fn identical_trees_have_no_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        write(&a, "bin/app", b"x");
        write(&b, "bin/app", b"x");
        let report = build(&a, &b).unwrap();
        assert!(!report.has_changes());
        assert_eq!(report.size_before, report.size_after);
    }

    #[test]
    fn a_symlink_compares_by_its_target() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        for (root, target) in [(&a, "libx.so.1.0"), (&b, "libx.so.1.1")] {
            fs::create_dir_all(root.join("lib")).unwrap();
            std::os::unix::fs::symlink(target, root.join("lib/libx.so.1")).unwrap();
        }
        let report = build(&a, &b).unwrap();
        assert_eq!(report.changed, vec!["lib/libx.so.1".to_string()]);
        assert_eq!((report.size_before, report.size_after), (0, 0));
    }

    #[test]
    fn names_that_differ_only_in_non_utf8_bytes_stay_separate() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        let (ff, fe) = (OsStr::from_bytes(b"x\xff"), OsStr::from_bytes(b"x\xfe"));
        for root in [&a, &b] {
            fs::create_dir_all(root).unwrap();
            fs::write(root.join(ff), b"same").unwrap();
        }
        fs::write(b.join(fe), b"payload").unwrap();

        let report = build(&a, &b).unwrap();
        assert_eq!(
            report
                .added
                .iter()
                .map(|f| f.path.as_str())
                .collect::<Vec<_>>(),
            vec![r"x\xfe"]
        );
        assert!(report.removed.is_empty() && report.changed.is_empty());
        assert!(report.has_changes());
        assert_eq!(report.size_after, ("same".len() + "payload".len()) as u64);
    }

    // TASK-828. `x` + the byte 0xff reads as `x\xff`, and so does a file that is named that.
    #[test]
    fn escaped_paths_tells_apart_two_names_that_read_the_same() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        // In byte order: a name that needs no escape, another one, and the one that is escaped.
        let names = |stem: &str| {
            [&br"\xff"[..], "\u{10ffff}".as_bytes(), b"\xff"]
                .map(|end| OsString::from_vec([stem.as_bytes(), end].concat()))
        };
        let file = |root: &Path, name: &OsStr, body: &[u8], mode: u32| {
            fs::write(root.join(name), body).unwrap();
            chmod(&root.join(name), mode);
        };
        for root in [&a, &b] {
            fs::create_dir(root).unwrap();
        }
        for name in names("add") {
            file(&b, &name, b"", 0o644);
        }
        for name in names("rem") {
            file(&a, &name, b"", 0o644);
        }
        // The escaped one changes in its content and its mode, so it is in two lists.
        for (name, mode) in names("chg").iter().zip([0o644, 0o644, 0o600]) {
            file(&a, name, b"1", 0o644);
            file(&b, name, b"2", mode);
        }
        // `mode_changed` sorts files and directories together: here the escaped one is a directory.
        let [literal, other, raw] = names("mod");
        for (root, mode) in [(&a, 0o755), (&b, 0o700)] {
            file(root, &literal, b"", mode);
            fs::create_dir(root.join(&raw)).unwrap();
            chmod(&root.join(&raw), mode);
            file(root, &other, b"", mode);
        }
        for (root, stem) in [(&b, "diradd"), (&a, "dirrem")] {
            for name in names(stem) {
                fs::create_dir(root.join(name)).unwrap();
            }
        }
        for name in names("spc") {
            let (kind, mode) = (rustix::fs::FileType::Fifo, rustix::fs::Mode::RUSR);
            rustix::fs::mknodat(rustix::fs::CWD, b.join(name), kind, mode, 0).unwrap();
        }

        let json = serde_json::to_value(build(&a, &b).unwrap()).unwrap();
        // `mode_changed` starts with the entry of `chg`.
        let lists = [
            ("added", 0),
            ("removed", 0),
            ("changed", 0),
            ("mode_changed", 1),
            ("dirs_added", 0),
            ("dirs_removed", 0),
            ("special_files", 0),
        ];
        let expected = lists.map(|(field, first)| {
            let list = json[field].as_array().unwrap();
            assert_eq!(list.len(), first + 3, "{field}: {json}");
            let text = |i: usize| list[i].get("path").unwrap_or(&list[i]);
            assert_eq!(text(first), text(first + 2), "{field}: {json}");
            serde_json::json!({"field": field, "index": first + 2})
        });
        let mut expected = expected.to_vec();
        expected.insert(3, serde_json::json!({"field": "mode_changed", "index": 0}));
        assert_eq!(json["escaped_paths"], serde_json::json!(expected));
    }

    #[test]
    fn a_name_that_only_looks_escaped_is_not_in_escaped_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        fs::create_dir(&a).unwrap();
        write(&b, r"x\xff", b"1");
        write(&b, "\u{e9}t\u{e9}\n", b"2");
        let report = build(&a, &b).unwrap();
        assert_eq!(report.added.len(), 2);
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["escaped_paths"], serde_json::json!([]));
    }

    #[test]
    fn the_report_lists_paths_in_byte_order() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        fs::create_dir_all(&a).unwrap();
        // `.` sorts before `/` by byte, though `lib` sorts before `lib.d` by component.
        write(&b, "usr/lib/a.so", b"a");
        write(&b, "usr/lib.d/b", b"b");
        let report = build(&a, &b).unwrap();
        assert_eq!(
            report
                .added
                .iter()
                .map(|f| f.path.as_str())
                .collect::<Vec<_>>(),
            vec!["usr/lib.d/b", "usr/lib/a.so"]
        );
    }

    #[test]
    fn a_symlink_target_that_differs_only_in_non_utf8_bytes_is_changed() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        for (root, target) in [(&a, b"t\xff"), (&b, b"t\xfe")] {
            fs::create_dir_all(root).unwrap();
            std::os::unix::fs::symlink(OsStr::from_bytes(target), root.join("link")).unwrap();
        }
        assert_eq!(build(&a, &b).unwrap().changed, vec!["link".to_string()]);
    }

    #[test]
    fn a_report_path_keeps_utf8_and_escapes_a_non_utf8_name_whole() {
        let shown = |b: &[u8]| report_path(OsStr::from_bytes(b));
        assert_eq!(
            shown("lib/caf\u{e9}\\x.so".as_bytes()),
            "lib/caf\u{e9}\\x.so"
        );
        assert_eq!(shown(b"x\xfe"), r"x\xfe");
        assert_ne!(shown(b"x\xfe"), shown(b"x\xff"));
        // Once a name is escaped, its own backslash and controls are escaped with it.
        assert_eq!(shown(b"a\\\n\xc3"), r"a\\\n\xc3");
    }

    #[test]
    fn a_size_total_past_u64_max_stops_there() {
        // Built by hand: ext4 holds no file of 8 EiB, even a sparse one.
        let tree = |sizes: &[u64]| -> BTreeMap<OsString, Entry> {
            let entry = |(i, &size): (usize, &u64)| {
                let (kind, mode) = (Kind::File, Some(0o644));
                (i.to_string().into(), Entry { size, kind, mode })
            };
            sizes.iter().enumerate().map(entry).collect()
        };
        assert_eq!(total_size(&tree(&[1 << 63, 1 << 63, 5])), u64::MAX);
        assert_eq!(total_size(&tree(&[1 << 63, 5])), (1 << 63) + 5);
    }

    #[test]
    fn a_walk_error_escapes_the_file_name() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        // An unreadable directory whose name, from an image someone else built, holds a
        // line break and a terminal escape. walkdir's error quotes the path.
        let dir = tmp.path().join("d\nerror: forged\x1b[2J");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
        let readable = fs::read_dir(&dir).is_ok();
        let result = scan(tmp.path());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        // Root reads it anyway, so there is no error to inspect.
        let unreadable = (!readable).then_some(());
        required!(unreadable, "cannot make it unreadable (running as root?)");
        let Err(err) = result else {
            panic!("an unreadable directory must fail the walk");
        };
        let err = format!("{err:#}");
        assert!(!err.contains('\n') && !err.contains('\x1b'), "{err:?}");
        assert!(err.contains("\\nerror: forged"), "{err}");
        // The OS cause stays in the message.
        assert!(err.contains("Permission denied"), "{err}");
    }

    // TASK-465: an empty file and a symlink both have size 0, so the kind alone tells them
    // apart, in both directions.
    #[test]
    fn a_file_swapped_for_a_symlink_at_size_zero_is_changed() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        write(&a, "to-link", b"");
        write(&b, "to-file", b"");
        std::os::unix::fs::symlink("t", b.join("to-link")).unwrap();
        std::os::unix::fs::symlink("t", a.join("to-file")).unwrap();
        let report = build(&a, &b).unwrap();
        assert_eq!(report.changed, ["to-file", "to-link"]);
        assert!(report.added.is_empty() && report.removed.is_empty());
    }

    #[test]
    fn the_same_size_with_other_content_is_changed() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        write(&a, "app", b"abcd");
        write(&b, "app", b"abce");
        write(&a, "same", b"abcd");
        write(&b, "same", b"abcd");
        let report = build(&a, &b).unwrap();
        assert_eq!(report.changed, ["app"]);
        assert_eq!((report.size_before, report.size_after), (8, 8));
    }

    // TASK-465: a file that is not compared is still opened, so an unreadable one fails the
    // diff with the same error as a compared one: one-sided, or with a changed size.
    #[test]
    fn an_unreadable_file_fails_the_diff_even_when_it_is_not_compared() {
        for (old, new, side) in [
            (None, Some(&b"x"[..]), "b"),
            (Some(&b"x"[..]), Some(&b"xy"[..]), "b"),
            (Some(&b"x"[..]), None, "a"),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
            fs::create_dir_all(&a).unwrap();
            fs::create_dir_all(&b).unwrap();
            if let Some(body) = old {
                write(&a, "secret", body);
            }
            if let Some(body) = new {
                write(&b, "secret", body);
            }
            let locked = tmp.path().join(side).join("secret");
            chmod(&locked, 0o000);
            let readable = fs::File::open(&locked).is_ok();
            let result = build(&a, &b);
            chmod(&locked, 0o644);
            let unreadable = (!readable).then_some(());
            required!(unreadable, "cannot make it unreadable (running as root?)");
            let err = format!(
                "{:#}",
                result.expect_err("an unreadable file fails the diff")
            );
            assert!(
                err.contains(&format!("reading {}", locked.display()))
                    && err.contains("Permission denied"),
                "{err}"
            );
        }
    }

    // TASK-465: the compare opens a path well after the walk saw a regular file there. If the
    // tree changed in between, the open fails at once: it neither waits on a FIFO nor follows
    // a link.
    #[test]
    fn the_compare_open_refuses_a_fifo_and_a_link() {
        let tmp = tempfile::tempdir().unwrap();
        let fifo = tmp.path().join("fifo");
        let c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
        write(tmp.path(), "file", b"x");
        std::os::unix::fs::symlink("file", tmp.path().join("link")).unwrap();
        // An open that waits on the FIFO would hang the test, so it runs on its own thread.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(open(&fifo).map(drop).map_err(|e| format!("{e:#}"))));
        let fifo_err = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the open of a FIFO returns at once")
            .expect_err("a FIFO is refused");
        assert!(fifo_err.contains("no longer a regular file"), "{fifo_err}");
        // The no-follow refusal itself, not some other failed open.
        let link = open(&tmp.path().join("link")).expect_err("a link is refused");
        let cause = link
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::raw_os_error);
        assert_eq!(cause, Some(libc::ELOOP), "{link:#}");
        open(&tmp.path().join("file")).expect("a regular file opens");
    }

    #[test]
    fn a_sparse_file_compares_like_its_full_content() {
        use std::io::{Seek, SeekFrom, Write};
        // Small on purpose: this pins how a holey file compares, not the streaming, which no
        // unit test can tell apart from a whole-file read without a file larger than memory.
        const SIZE: usize = 1 << 20;
        let tmp = tempfile::tempdir().unwrap();
        let (a, b, c) = (
            tmp.path().join("a"),
            tmp.path().join("b"),
            tmp.path().join("c"),
        );
        // Mostly hole, as `unpack` writes a sparse layer entry: it compares as its zero-filled
        // content.
        fs::create_dir_all(&a).unwrap();
        let mut f = fs::File::create(a.join("big")).unwrap();
        f.write_all(b"head").unwrap();
        f.seek(SeekFrom::Start(SIZE as u64 - 4)).unwrap();
        f.write_all(b"tail").unwrap();
        drop(f);
        let mut full = vec![0u8; SIZE];
        full[..4].copy_from_slice(b"head");
        full[SIZE - 4..].copy_from_slice(b"tail");
        write(&b, "big", &full);
        // One byte set inside the hole, past the first chunk.
        full[SIZE / 2] = 1;
        write(&c, "big", &full);

        assert_eq!(scan(&a).unwrap().files[OsStr::new("big")].size, SIZE as u64);
        assert!(!build(&a, &b).unwrap().has_changes());
        assert_eq!(build(&a, &c).unwrap().changed, ["big"]);
    }
}
