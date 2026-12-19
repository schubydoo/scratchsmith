#![no_main]
// The clippy.toml bans guard production code: a fuzz input's throwaway dir needs no owner-only
// mode. The allow also covers escape_debug, which no fuzz target calls.
#![allow(clippy::disallowed_methods)]
//! Differential fuzz of the walk that stands in for openat2 under `--sysroot`
//! (`resolver::walk_in_root`, for a kernel without openat2 or with it blocked). A crafted root
//! of directories, files and links must open the same file both ways, or fail with the same
//! errno. Links may point at the host tree beside the root, so a walk that leaves the root
//! opens a host file the kernel does not. The 40-link limit is left to the unit test
//! `the_walk_in_the_root_follows_40_links_and_fails_the_41st_with_eloop`: a fuzzed root rarely
//! chains that many links.
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use std::path::{Path, PathBuf};

const NAMES: [&str; 3] = ["a", "b", "c"];
// The parts of a query and of a link value. An empty part makes a `//`.
const PARTS: [&str; 6] = ["a", "b", "c", "..", ".", ""];
const MAX_ENTRIES: usize = 24;
const MAX_PARTS: usize = 8;

#[derive(Arbitrary, Debug)]
enum Kind {
    Dir,
    File,
    // `absolute` starts the value with `/`; `host` with the host tree's real path.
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
}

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
                    value = format!("{}/{value}", host.display());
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
    let both = scratchsmith::resolver::open_both_ways(&root, Path::new(&rel), case.directory);
    // None: openat2 is missing or blocked here, so there is nothing to compare with.
    if let Ok(Some([walked, kernel])) = both {
        assert_eq!(walked, kernel, "query {rel:?} in {case:?}");
    }
});
