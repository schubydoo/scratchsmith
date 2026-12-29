#![no_main]
// The clippy.toml bans guard production code: a fuzz input's throwaway dir needs no owner-only
// mode. The allow also covers escape_debug, which no fuzz target calls.
#![allow(clippy::disallowed_methods)]
//! Differential fuzz of the walk that stands in for openat2 under `--sysroot`
//! (`resolver::root::walk_in_root`, for a kernel without openat2 or with it blocked). A crafted root
//! of directories, files and links must open the same file both ways, or fail with the same
//! errno. Links may point at the host tree beside the root, so a walk that leaves the root
//! opens a host file the kernel does not. The 40-link limit is left to the unit test
//! `the_walk_in_the_root_follows_40_links_and_fails_the_41st_with_eloop`: a fuzzed root rarely
//! chains that many links.
//!
//! `canonical_in` also takes a path that starts outside the root and leads into it. The target gives
//! it one through links of the host tree. The host's own walk decides if it ends in the root. If that
//! walk meets a link in the root and ends outside, the answer is the file that openat2 opens from that
//! link on.
//!
//! `only_on_host` says what a path of the root leads to on this host alone. A second walk, by the same
//! rules, must give the same answer.
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use scratchsmith::resolver::{canonical_in, only_on_host, open_both_ways};
use std::ffi::OsString;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

const NAMES: [&str; 3] = ["a", "b", "c"];
// The parts of a query and of a link value. An empty part makes a `//`.
const PARTS: [&str; 6] = ["a", "b", "c", "..", ".", ""];
const ENOTDIR: i32 = 20;
const MAX_ENTRIES: usize = 24;
const MAX_PARTS: usize = 8;

#[derive(Arbitrary, Debug)]
enum Kind {
    Dir,
    File,
    // `absolute` starts the value with `/`; `host` with the host tree's real path, from `/` or, without
    // `absolute`, from the folder above. The root lacks that path. On its own, only the first form leads to
    // it. After an absolute link, `only_on_host` can name it for the second too.
    Link {
        absolute: bool,
        host: bool,
        parts: Vec<u8>,
        trailing_slash: bool,
    },
}

#[derive(Arbitrary, Debug)]
struct Entry {
    path: Vec<u8>,
    kind: Kind,
}

#[derive(Arbitrary, Debug)]
struct Case {
    entries: Vec<Entry>,
    query: Vec<u8>,
    directory: bool,
    // A path from the host tree: one of `STARTS`, then `STEPS`. Last, and a `Vec`, so an input from
    // before this field still decodes to the same root.
    outside: Vec<u8>,
}

// Links in the host tree, each with its value.
const HOST_LINKS: [(&str, &str); 4] = [
    ("in", "../root"),
    ("in_a", "../root/a"),
    ("in_b_c", "../root/b/c"),
    ("c/up", "../.."),
];
const STARTS: [&str; 6] = ["in", "in_a", "in_b_c", "c/up/root", "in/..", "../root"];
const STEPS: [&str; 8] = ["a", "b", "c", "..", ".", "", "root", "host/in"];

fn joined(parts: &[u8], from: &[&str]) -> String {
    let parts: Vec<&str> = parts
        .iter()
        .take(MAX_PARTS)
        .map(|&i| from[usize::from(i) % from.len()])
        .collect();
    parts.join("/")
}

// Makes each directory above `path` in `root`, and refuses a path through anything else, so
// building the tree never follows a link it placed.
fn parent_in_root(root: &Path, names: &[&str]) -> Option<PathBuf> {
    let mut dir = root.to_path_buf();
    for name in &names[..names.len() - 1] {
        dir.push(name);
        match std::fs::symlink_metadata(&dir) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => return None,
            Err(_) => std::fs::create_dir(&dir).ok()?,
        }
    }
    Some(dir)
}

// The parts of `path`, the first one last.
fn parts_of(path: &Path) -> Vec<OsString> {
    let parts = path.components().rev();
    parts.map(|part| part.as_os_str().to_owned()).collect()
}

// The first link in `root` that the host's walk of `path` meets, from `root` and with the rest of
// the path. As `canonical_in`, it goes on after `file/..`, which the kernel refuses.
fn first_link(root: &Path, path: &Path) -> Option<PathBuf> {
    let (mut todo, mut at) = (parts_of(path), PathBuf::new());
    while let Some(part) = todo.pop() {
        if part == ".." {
            at.pop();
            continue;
        }
        let next = at.join(&part);
        if !std::fs::symlink_metadata(&next).ok()?.is_symlink() {
            at = next;
        } else if let Ok(link) = next.strip_prefix(root) {
            todo.reverse();
            return Some(link.join(todo.iter().collect::<PathBuf>()));
        } else {
            // The first part of an absolute value is `/`, which replaces `at`.
            todo.extend(parts_of(&std::fs::read_link(&next).ok()?));
        }
    }
    None
}

// The path at which the walk of `path` in `root` finds nothing, read from `/`, if an absolute link came
// before it.
fn dead_end(root: &Path, path: &Path) -> Option<PathBuf> {
    let in_root = |at: &Path| root.join(at.strip_prefix("/").expect("an absolute path"));
    let mut todo = parts_of(path.strip_prefix(root).expect("a path in the root"));
    let (mut at, mut links, mut absolute) = (PathBuf::from("/"), 0, false);
    while let Some(part) = todo.pop() {
        if part == ".." {
            at.pop();
            continue;
        }
        let next = at.join(part);
        match in_root(&next).symlink_metadata() {
            Ok(meta) if meta.is_symlink() => {
                links += 1;
                if links > 40 {
                    return None;
                }
                let value = std::fs::read_link(in_root(&next)).ok()?;
                absolute |= value.is_absolute();
                todo.extend(parts_of(&value));
            }
            Ok(_) => at = next,
            Err(e) if absolute && e.kind() == std::io::ErrorKind::NotFound => {
                return Some(next.join(todo.iter().rev().collect::<PathBuf>()));
            }
            Err(_) => return None,
        }
    }
    None
}

// `only_on_host` for a `path` in `root`.
fn check_only_on_host(root: &Path, path: &Path) {
    let mut parts = parts_of(path.strip_prefix(root).expect("a path in the root"));
    let mut at = root.to_path_buf();
    let mut want = None;
    while let Some(part) = parts.pop() {
        at.push(part);
        if let Some(real) = canonical_in(root, &at) {
            at = real;
            continue;
        }
        at.extend(parts.iter().rev());
        let host = at.canonicalize().ok();
        want = host.or_else(|| dead_end(root, &at).filter(|end| end.exists()));
        break;
    }
    assert_eq!(only_on_host(root, path), want, "{}", path.display());
}

// `canonical_in` for a `path` that does not start with `root`.
fn check_outside(root: &Path, path: &Path) {
    let shown = path.display();
    let found = canonical_in(root, path);
    let real = path.canonicalize();
    if real.as_ref().is_ok_and(|real| real.starts_with(root)) {
        assert_eq!(found, real.ok(), "the host's walk of {shown}");
        return;
    }
    let Some(from) = first_link(root, path) else {
        let host = real.unwrap_or_else(|_| path.to_path_buf());
        assert_eq!(found, Some(host), "no link of the root is on {shown}");
        return;
    };
    if let Some(found) = &found {
        let meta = found.symlink_metadata();
        assert!(
            found.starts_with(root) && !meta.is_ok_and(|meta| meta.is_symlink()),
            "{shown} leads out of the root to {}",
            found.display()
        );
    }
    let Ok(Some([_, kernel])) = open_both_ways(root, &from, false) else {
        return;
    };
    // `canonical_in` reads `file/..`, `file/.` and `file/`, and the kernel does not.
    if kernel == Err(ENOTDIR) {
        return;
    }
    let id = found.and_then(|found| found.metadata().ok());
    let id = id.map(|meta| (meta.dev(), meta.ino()));
    assert_eq!(
        id,
        kernel.ok(),
        "{shown}, from {} in the root",
        from.display()
    );
}

fuzz_target!(|case: Case| {
    let Ok(tmp) = tempfile::tempdir() else {
        return;
    };
    let Ok(base) = tmp.path().canonicalize() else {
        return;
    };
    let (root, host) = (base.join("root"), base.join("host"));
    // The same names on the host side, so a walk that leaves the root finds a file there.
    for dir in [&root, &host.join("c")] {
        let _ = std::fs::create_dir_all(dir);
    }
    for name in ["a", "b", "c/a"] {
        let _ = std::fs::write(host.join(name), b"HOST");
    }
    for (name, value) in HOST_LINKS {
        let _ = std::os::unix::fs::symlink(value, host.join(name));
    }
    for entry in case.entries.iter().take(MAX_ENTRIES) {
        let names: Vec<&str> = entry
            .path
            .iter()
            .take(4)
            .map(|&i| NAMES[usize::from(i) % NAMES.len()])
            .collect();
        if names.is_empty() {
            continue;
        }
        let Some(dir) = parent_in_root(&root, &names) else {
            continue;
        };
        let at = dir.join(names[names.len() - 1]);
        if std::fs::symlink_metadata(&at).is_ok() {
            continue;
        }
        let _ = match &entry.kind {
            Kind::Dir => std::fs::create_dir(&at),
            Kind::File => std::fs::write(&at, b"ROOT"),
            Kind::Link {
                absolute,
                host: to_host,
                parts,
                trailing_slash,
            } => {
                let mut value = joined(parts, &PARTS);
                if *to_host {
                    let up = if *absolute { "" } else { ".." };
                    value = format!("{up}{}/{value}", host.display());
                } else if *absolute {
                    value.insert(0, '/');
                }
                if *trailing_slash {
                    value.push('/');
                }
                std::os::unix::fs::symlink(value, &at)
            }
        };
    }
    let rel = joined(&case.query, &PARTS);
    let both = open_both_ways(&root, Path::new(&rel), case.directory);
    // None: openat2 is missing or blocked here, so there is nothing to compare with.
    if let Ok(Some([walked, kernel])) = both {
        assert_eq!(walked, kernel, "query {rel:?} in {case:?}");
    }
    check_only_on_host(&root, &root.join(rel.trim_start_matches('/')));
    if let Some((start, steps)) = case.outside.split_first() {
        let start = STARTS[usize::from(*start) % STARTS.len()];
        check_outside(
            &root,
            &host
                .join(start)
                .join(joined(steps, &STEPS).trim_start_matches('/')),
        );
    }
});
