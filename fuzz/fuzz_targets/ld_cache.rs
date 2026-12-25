#![no_main]
// The clippy.toml bans guard production code: a fuzz input's throwaway dir needs no owner-only
// mode. The allow also covers escape_debug, which no fuzz target calls.
#![allow(clippy::disallowed_methods)]
//! Fuzz the foreign-arch loader cache writer. `ldcache::build` scans a staged tree whose
//! libraries came from a `--sysroot`, so their bytes, names and links are untrusted: it reads
//! each library's `DT_SONAME` and makes a link named for it. A crafted tree must never panic,
//! write outside the root, or produce a cache that does not read back. `ldcache::index` also reads
//! a cache that the user or the root supplies, so it takes any bytes.
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use std::path::{Path, PathBuf};

const DIRS: [&str; 4] = ["lib", "usr/lib", "lib64", "opt/l"];

#[derive(Arbitrary, Debug)]
struct File {
    dir: u8,
    name: String,
    // Prefixed with the ELF magic, so the fuzzer starts inside the parser.
    elf: bool,
    bytes: Vec<u8>,
}

#[derive(Arbitrary, Debug)]
struct Link {
    dir: u8,
    name: String,
    value: String,
}

#[derive(Arbitrary, Debug)]
struct Tree {
    aarch64: bool,
    files: Vec<File>,
    links: Vec<Link>,
    conf: Vec<u8>,
    // What stands before a cache, such as one of the old format, and the bytes after the magic.
    before: Vec<u8>,
    cache: Vec<u8>,
}

const MAGIC: &[u8] = b"glibc-ld.so.cache1.1";

fn check_index(bytes: &[u8]) {
    let Ok(paths) = scratchsmith::ldcache::index(bytes) else {
        return;
    };
    for (name, paths) in paths {
        assert!(name.len() <= 255 && !paths.is_empty());
        assert!(paths.iter().all(|path| path.len() <= 4096));
    }
}

fn safe_name(raw: &str) -> Option<&str> {
    let ok = !raw.is_empty()
        && raw.len() <= 64
        && raw != "."
        && raw != ".."
        && !raw.contains('/')
        && !raw.contains('\0');
    ok.then_some(raw)
}

fn dir_of(root: &Path, i: u8) -> PathBuf {
    root.join(DIRS[usize::from(i) % DIRS.len()])
}

fuzz_target!(|tree: Tree| {
    check_index(&tree.cache);
    check_index(&[&tree.before, MAGIC, &tree.cache].concat());
    let Ok(tmp) = tempfile::tempdir() else {
        return;
    };
    let Ok(base) = tmp.path().canonicalize() else {
        return;
    };
    let root = base.join("root");
    for dir in DIRS {
        let _ = std::fs::create_dir_all(root.join(dir));
    }
    for file in tree.files.iter().take(16) {
        let Some(name) = safe_name(&file.name) else {
            continue;
        };
        let mut bytes = Vec::new();
        if file.elf {
            bytes.extend_from_slice(b"\x7fELF\x02\x01\x01");
        }
        bytes.extend(file.bytes.iter().take(1 << 16));
        let _ = std::fs::write(dir_of(&root, file.dir).join(name), bytes);
    }
    for link in tree.links.iter().take(16) {
        let Some(name) = safe_name(&link.name) else {
            continue;
        };
        if link.value.is_empty() || link.value.len() > 256 || link.value.contains('\0') {
            continue;
        }
        let _ = std::os::unix::fs::symlink(&link.value, dir_of(&root, link.dir).join(name));
    }
    let conf: Vec<PathBuf> = tree
        .conf
        .iter()
        .take(4)
        .map(|&i| Path::new("/").join(DIRS[usize::from(i) % DIRS.len()]))
        .collect();
    let machine = if tree.aarch64 {
        goblin_em::AARCH64
    } else {
        goblin_em::X86_64
    };
    if let Ok(cache) = scratchsmith::ldcache::build(&root, &conf, machine) {
        let entries = scratchsmith::ldcache::parse(&cache).expect("the cache reads back");
        // The first magic starts the cache.
        let before = tree.before.iter().filter(|b| **b != b'g');
        let shifted: Vec<u8> = before.copied().chain(cache).collect();
        let paths = scratchsmith::ldcache::index(&shifted).expect("the cache is found");
        for entry in entries {
            // The names and paths of this tree are short enough to be listed.
            assert!(
                paths[&entry.soname[..]].contains(&&entry.path[..]),
                "{entry:?}"
            );
            assert!(entry.path.starts_with(b"/"), "{entry:?}");
            assert!(!entry.soname.contains(&b'/'), "{entry:?}");
        }
    }
    // Nothing was made beside the root.
    let beside: Vec<_> = std::fs::read_dir(&base)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name())
        .collect();
    assert_eq!(beside, ["root"], "a link was made outside the root");
});

mod goblin_em {
    // e_machine values, so the target needs no goblin dependency of its own.
    pub const X86_64: u16 = 62;
    pub const AARCH64: u16 = 183;
}
