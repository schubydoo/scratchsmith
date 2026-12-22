#![no_main]
// The clippy.toml bans guard production code: a fuzz input's throwaway dir needs no owner-only
// mode. The allow also covers escape_debug, which no fuzz target calls.
#![allow(clippy::disallowed_methods)]
//! Fuzz the file staging of a pack. A `DT_NEEDED` name, the `PT_INTERP` string and the links
//! that an earlier stage left (`--add-file`) come from untrusted files. Whatever they hold, no
//! file, folder or link may land outside the output folder, and each link that staging makes is
//! relative and ends inside it. The resolution is musl's, so `stager::stage` runs no `ldconfig`.
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use scratchsmith::resolver::{DepEdge, MuslSearch, Resolution, ResolvedInterp, ResolvedLib, Root};
use scratchsmith::stager::{stage, SymlinkMode};
use std::collections::BTreeMap;
use std::os::unix::fs::{symlink, DirEntryExt};
use std::path::{Path, PathBuf};

// `up`, `abs` and `etc` can be planted links. No name here is a directory of a usual host, so a
// broken stager that follows `/l` on the host changes nothing there.
const PARTS: [&str; 13] = [
    "..",
    "..",
    "..",
    ".",
    "",
    "b",
    "l",
    "up",
    "abs",
    "new",
    "app",
    "libx.so.1",
    "libx.so.1.0",
];
const MAX_PARTS: usize = 6;
// The parts of a planted link's value: no name of a planted link, so links do not chain, and the
// climb of a name has a limit.
const LINK_PARTS: [&str; 5] = ["..", "..", "b", "l", "new"];
const MAX_LINK_PARTS: usize = 2;
const PLANTED: [&str; 7] = ["up", "abs", "etc", "b/up", "b/abs", "l/up", "l/abs"];
// Deeper than a name can climb, so an escape still lands in the target's own folder.
const DEPTH: usize = MAX_PARTS * MAX_LINK_PARTS + 2;

#[derive(Arbitrary, Debug)]
enum Part {
    Known(u8),
    Raw(String),
}

#[derive(Arbitrary, Debug)]
enum Start {
    Relative,
    Absolute,
    // `$ORIGIN/`, which glibc's loader expands.
    Origin,
    // A folder beside the output folder.
    Host,
}

#[derive(Arbitrary, Debug)]
struct Name {
    start: Start,
    parts: Vec<Part>,
}

#[derive(Arbitrary, Debug)]
struct Edge {
    from_lib: bool,
    name: Name,
    beside_file: bool,
}

#[derive(Arbitrary, Debug)]
struct Link {
    at: u8,
    to_host: bool,
    value: Vec<u8>,
}

#[derive(Arbitrary, Debug)]
struct Case {
    planted: Vec<Link>,
    edges: Vec<Edge>,
    interp: Option<Name>,
    // Paths that musl's search found through a link.
    found: Vec<Name>,
    path_file: bool,
}

impl Name {
    fn text(&self, host: &Path) -> String {
        let parts: Vec<&str> = self
            .parts
            .iter()
            .take(MAX_PARTS)
            .map(|part| match part {
                Part::Known(i) => PARTS[usize::from(*i) % PARTS.len()],
                // One part each, and a name in the file ends at a NUL.
                Part::Raw(raw) => raw.split(['/', '\0']).next().unwrap_or_default(),
            })
            .collect();
        let rest = parts.join("/");
        match self.start {
            Start::Relative => rest,
            Start::Absolute => format!("/{rest}"),
            Start::Origin => format!("$ORIGIN/{rest}"),
            Start::Host => format!("{}/{rest}", host.display()),
        }
    }
}

// Every entry under `dir` but `dest`, with its inode, which a rename over the name changes.
fn outside(dir: &Path, dest: &Path, found: &mut BTreeMap<PathBuf, u64>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path == dest {
            continue;
        }
        if entry.file_type()?.is_dir() {
            outside(&path, dest, found)?;
        }
        found.insert(path, entry.ino());
    }
    Ok(())
}

fn links(dir: &Path, found: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_symlink() {
            found.push(entry.path());
        } else if kind.is_dir() {
            links(&entry.path(), found)?;
        }
    }
    Ok(())
}

// Makes the links that an earlier stage could leave, and returns their paths.
fn plant(links: &[Link], dest: &Path, host: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut planted = Vec::new();
    for link in links.iter().take(4) {
        let at = dest.join(PLANTED[usize::from(link.at) % PLANTED.len()]);
        let parts = link.value.iter().take(MAX_LINK_PARTS);
        let parts: Vec<&str> = parts
            .map(|&i| LINK_PARTS[usize::from(i) % LINK_PARTS.len()])
            .collect();
        let value = if link.to_host {
            host.join(parts.join("/"))
        } else {
            PathBuf::from(parts.join("/"))
        };
        std::fs::create_dir_all(at.parent().unwrap_or(dest))?;
        // Fails for an empty value and for a name that is taken.
        if symlink(value, &at).is_ok() {
            planted.push(at);
        }
    }
    Ok(planted)
}

fn run(case: &Case) -> std::io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let base = tmp.path().canonicalize()?;
    let root = base.join("root");
    let (binary, lib) = (root.join("b/app"), root.join("l/libx.so.1.0"));
    let loader = root.join("l/ld.so");
    let deep = base.join("d/".repeat(DEPTH));
    let (dest, host) = (deep.join("dest"), deep.join("host"));
    for dir in [&root.join("b"), &root.join("l"), &dest, &host] {
        std::fs::create_dir_all(dir)?;
    }
    for file in [&binary, &lib, &loader] {
        std::fs::write(file, b"file")?;
    }
    let mut before = BTreeMap::new();
    outside(&base, &dest, &mut before)?;

    let planted = plant(&case.planted, &dest, &host)?;
    let edges: Vec<DepEdge> = case
        .edges
        .iter()
        .take(4)
        .map(|edge| {
            let from = if edge.from_lib { &lib } else { &binary };
            let soname = edge.name.text(&host);
            let opened = soname
                .strip_prefix("$ORIGIN/")
                .map(|rest| from.with_file_name("").join(rest.trim_start_matches('/')));
            DepEdge {
                from: from.clone(),
                to: Some(lib.clone()),
                declared: true,
                beside_file: edge.beside_file,
                opened,
                soname,
                ..DepEdge::default()
            }
        })
        .collect();
    // `libs` keeps the first name of a file.
    let soname = edges
        .first()
        .map_or("libx.so.1", |edge| &edge.soname)
        .into();
    let found = case.found.iter().take(2).map(|name| {
        let at = root.join(name.text(&host).trim_start_matches('/'));
        (at, lib.clone())
    });
    let resolution = Resolution {
        interpreter: case.interp.as_ref().map(|name| ResolvedInterp {
            image_path: name.text(&host).into(),
            source: loader,
        }),
        libs: vec![ResolvedLib {
            soname,
            path: lib.clone(),
        }],
        edges,
        musl: Some(MuslSearch {
            path_file: "/etc/ld-musl-x86_64.path".into(),
            system_dirs: case.path_file.then(|| "/l".into()).into_iter().collect(),
            links: found.collect(),
        }),
        sysroot: Root::new(root),
        ..Resolution::default()
    };
    // A refused name is fine. Only where the files went counts.
    let _ = stage(&binary, &resolution, &dest, SymlinkMode::CopyAll);

    let mut after = BTreeMap::new();
    outside(&base, &dest, &mut after)?;
    if after != before {
        after.retain(|path, ino| before.get(path) != Some(ino));
        panic!("staging left the output folder: {after:?}");
    }
    let mut made = Vec::new();
    links(&dest, &mut made)?;
    for link in made.iter().filter(|link| !planted.contains(link)) {
        let value = std::fs::read_link(link)?;
        let inside = link
            .canonicalize()
            .is_ok_and(|real| real.starts_with(&dest));
        assert!(
            value.is_relative() && inside,
            "{} -> {}",
            link.display(),
            value.display()
        );
    }
    Ok(())
}

fuzz_target!(|case: Case| {
    run(&case).expect("the target's own files");
});
