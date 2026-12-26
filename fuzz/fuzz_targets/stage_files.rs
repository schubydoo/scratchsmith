#![no_main]
// The clippy.toml bans guard production code: a fuzz input's throwaway dir needs no owner-only
// mode. The allow also covers escape_debug, which no fuzz target calls.
#![allow(clippy::disallowed_methods)]
//! Fuzz the file staging of a pack. A `DT_NEEDED` name and the `PT_INTERP` string come from
//! untrusted files. Whatever they hold, no file, folder or link may land outside the output
//! folder, and each link that staging makes is relative and ends inside it. The target also plants
//! links in the output folder first. A pack starts with an empty one, but `stage` must hold without
//! that. The resolution is musl's, so `stager::stage` runs no `ldconfig`.
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use scratchsmith::resolver::{DepEdge, MuslSearch, Resolution, ResolvedInterp, ResolvedLib, Root};
use scratchsmith::stager::{stage, SymlinkMode};
use std::collections::BTreeMap;
use std::os::unix::fs::{symlink, DirEntryExt};
use std::path::{Path, PathBuf};

// `ssfz-up` and `ssfz-abs` can be planted links. Every image path that the target asks for, but
// one in `Start::Host`, starts at one of `AT_ROOT`. So a stager that takes an image path for a host
// path makes one of those at the host's `/`, where `in_host_root` sees it, or a path in the
// target's own folder. One case goes unseen: the resolver hands on a relative `PT_INTERP`, and a
// stager that takes it for a host path writes from the current folder.
const PARTS: [&str; 13] = [
    "..",
    "..",
    "..",
    ".",
    "",
    "ssfz-b",
    "ssfz-l",
    "ssfz-up",
    "ssfz-abs",
    "ssfz-new",
    "ssfz-app",
    "ssfz-lib.so.1",
    "ssfz-lib.so.1.0",
];
// Names that no host has at `/`.
const AT_ROOT: [&str; 10] = [
    "ssfz-b",
    "ssfz-l",
    "ssfz-up",
    "ssfz-abs",
    "ssfz-new",
    "ssfz-app",
    "ssfz-lib.so.1",
    "ssfz-lib.so.1.0",
    // As written in a name that nothing expands.
    "$ORIGIN",
    // `PATH_FILE` through a link to the root.
    "ssfz-musl.path",
];
// Not in `/etc`, where musl has it, because every host has an `/etc`.
const PATH_FILE: &str = "/ssfz-abs/ssfz-musl.path";
const MAX_PARTS: usize = 6;
// The parts of a planted link's value: no name of a planted link, so links do not chain, and the
// climb of a name has a limit.
const LINK_PARTS: [&str; 5] = ["..", "..", "ssfz-b", "ssfz-l", "ssfz-new"];
const MAX_LINK_PARTS: usize = 2;
const PLANTED: [&str; 6] = [
    "ssfz-up",
    "ssfz-abs",
    "ssfz-b/ssfz-up",
    "ssfz-b/ssfz-abs",
    "ssfz-l/ssfz-up",
    "ssfz-l/ssfz-abs",
];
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
    // Each path that musl's search found through a link.
    found: Vec<Name>,
    path_file: bool,
    // Where an added program that gives musl's loader another name has its search path file.
    other_path_file: Option<Name>,
}

impl Name {
    // `depth`: how many folders below the image's root a relative name starts.
    fn text(&self, host: &Path, depth: usize) -> String {
        let mut parts: Vec<&str> = self
            .parts
            .iter()
            .take(MAX_PARTS)
            .map(|part| match part {
                Part::Known(i) => PARTS[usize::from(*i) % PARTS.len()],
                // One part each, and a name in the file ends at a NUL.
                Part::Raw(raw) => raw.split(['/', '\0']).next().unwrap_or_default(),
            })
            .collect();
        // A relative name with an empty first part starts with a `/`.
        let absolute = matches!(self.start, Start::Absolute) || parts.first() == Some(&"");
        if !matches!(self.start, Start::Host) {
            keep_root_names(&mut parts, if absolute { 0 } else { depth });
        }
        let rest = parts.join("/");
        match self.start {
            Start::Relative => rest,
            Start::Absolute => format!("/{rest}"),
            Start::Origin => format!("$ORIGIN/{rest}"),
            Start::Host => format!("{}/{rest}", host.display()),
        }
    }
}

// Replaces each part that could sit in the image's root and is not in `AT_ROOT`. `depth` never
// counts too high: a link can lead to the root, and `$ORIGIN` can be the folder it starts from.
fn keep_root_names(parts: &mut [&str], mut depth: usize) {
    for part in parts {
        match *part {
            "" | "." => {}
            ".." => depth = depth.saturating_sub(1),
            name => {
                if depth == 0 && !AT_ROOT.contains(&name) {
                    *part = "ssfz-new";
                }
                depth = match *part {
                    "ssfz-up" | "ssfz-abs" => 0,
                    "$ORIGIN" => depth,
                    _ => depth + 1,
                };
            }
        }
    }
}

fn in_host_root() -> Vec<PathBuf> {
    let paths = AT_ROOT.iter().map(|name| Path::new("/").join(name));
    paths.filter(|p| p.symlink_metadata().is_ok()).collect()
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

// Every file and link under `dir`, and whether it is a link.
type Made = Vec<(PathBuf, bool)>;

fn made_in(dir: &Path, found: &mut Made) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            made_in(&entry.path(), found)?;
        } else {
            found.push((entry.path(), kind.is_symlink()));
        }
    }
    Ok(())
}

// Whether the host refused a write. Nothing in the target's own folder is closed to it, so such a
// write went somewhere else.
fn host_refused(err: &anyhow::Error) -> bool {
    use std::io::ErrorKind::{PermissionDenied, ReadOnlyFilesystem};
    let mut causes = err
        .chain()
        .filter_map(|e| e.downcast_ref::<std::io::Error>());
    causes.any(|e| matches!(e.kind(), PermissionDenied | ReadOnlyFilesystem))
}

// Makes the links that are there before staging, and returns their paths.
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

fn no_name_at_host_root() {
    let at_root = in_host_root();
    // Left there, it would stop the next start. `before_the_first_run` saw that the host had none
    // of these names. A folder that is not empty stays, because nothing recurses at `/`.
    for path in &at_root {
        let _ = std::fs::remove_file(path).or_else(|_| std::fs::remove_dir(path));
    }
    assert!(
        at_root.is_empty(),
        "staging made {at_root:?} on the host; remove by hand what is still there"
    );
}

fn links_end_inside(made: &Made, planted: &[PathBuf], dest: &Path) -> std::io::Result<()> {
    for (link, _) in made
        .iter()
        .filter(|(p, link)| *link && !planted.contains(p))
    {
        let value = std::fs::read_link(link)?;
        let inside = link.canonicalize().is_ok_and(|real| real.starts_with(dest));
        assert!(
            value.is_relative() && inside,
            "{} -> {}",
            link.display(),
            value.display()
        );
    }
    Ok(())
}

// What staging made, in the output folder. The outer error is the target's own, the inner one is
// what `stage` refused.
fn run(case: &Case) -> std::io::Result<anyhow::Result<Made>> {
    let tmp = tempfile::tempdir()?;
    let base = tmp.path().canonicalize()?;
    let root = base.join("root");
    let (binary, lib) = (
        root.join("ssfz-b/ssfz-app"),
        root.join("ssfz-l/ssfz-lib.so.1.0"),
    );
    let loader = root.join("ssfz-l/ld.so");
    let deep = base.join("d/".repeat(DEPTH));
    let (dest, host) = (deep.join("dest"), deep.join("host"));
    for dir in [&root.join("ssfz-b"), &root.join("ssfz-l"), &dest, &host] {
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
            let soname = edge.name.text(&host, 1);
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
        .map_or("ssfz-lib.so.1", |edge| &edge.soname)
        .into();
    let found = case.found.iter().take(2).map(|name| {
        let at = root.join(name.text(&host, 0).trim_start_matches('/'));
        (at, lib.clone())
    });
    let other_path_file = case.other_path_file.as_ref().map(|name| {
        // The resolver ends each one with a folder and a file name of its own.
        let at = format!("{}/ssfz-b/other.path", name.text(&host, 0));
        (at.into(), vec!["/ssfz-l".into()])
    });
    let resolution = Resolution {
        interpreter: case.interp.as_ref().map(|name| ResolvedInterp {
            image_path: name.text(&host, 0).into(),
            source: loader,
        }),
        libs: vec![ResolvedLib {
            soname,
            path: lib.clone(),
        }],
        edges,
        musl: Some(MuslSearch {
            path_file: PATH_FILE.into(),
            system_dirs: case
                .path_file
                .then(|| "/ssfz-l".into())
                .into_iter()
                .collect(),
            links: found.collect(),
            other_path_files: other_path_file.into_iter().collect(),
        }),
        sysroot: Root::new(root),
        ..Resolution::default()
    };
    // A refused name is fine. Only where the files went counts.
    let staged = stage(&binary, &resolution, &dest, SymlinkMode::CopyAll);

    let mut after = BTreeMap::new();
    outside(&base, &dest, &mut after)?;
    if after != before {
        after.retain(|path, ino| before.get(path) != Some(ino));
        panic!("staging left the output folder: {after:?}");
    }
    no_name_at_host_root();
    if let Err(err) = &staged {
        assert!(!host_refused(err), "staging tried the host: {err:#}");
    }
    let mut made = Vec::new();
    made_in(&dest, &mut made)?;
    links_end_inside(&made, &planted, &dest)?;
    for (path, _) in &mut made {
        *path = path.strip_prefix(&dest).unwrap_or(path).to_path_buf();
    }
    Ok(staged.map(|_| made))
}

fn before_the_first_run() {
    let taken = in_host_root();
    if !taken.is_empty() {
        scratchsmith::stderr::line(format_args!(
            "stage_files cannot run here: it needs a host without {taken:?}"
        ));
        std::process::exit(1);
    }
    // Without this, a `stage` that refuses everything or makes nothing would pass.
    let name = |start, parts: &[&str]| Name {
        start,
        parts: parts.iter().map(|&p| Part::Raw(p.into())).collect(),
    };
    let base = Case {
        planted: Vec::new(),
        edges: vec![Edge {
            from_lib: false,
            name: name(Start::Relative, &["ssfz-lib.so.1"]),
            beside_file: true,
        }],
        interp: Some(name(Start::Absolute, &["ssfz-new", "ld.so"])),
        found: vec![name(Start::Absolute, &["ssfz-new", "found.so"])],
        path_file: true,
        other_path_file: Some(name(Start::Absolute, &["ssfz-new"])),
    };
    let staged = run(&base).expect("the target's own files");
    let mut made = staged.expect("a plain case stages");
    made.sort();
    let expected = [
        ("ssfz-abs/ssfz-musl.path", false),
        ("ssfz-b/ssfz-app", false),
        ("ssfz-l/ssfz-lib.so.1", true),
        ("ssfz-l/ssfz-lib.so.1.0", false),
        ("ssfz-new/found.so", true),
        ("ssfz-new/ld.so", false),
        ("ssfz-new/ssfz-b/other.path", false),
    ];
    assert_eq!(made, expected.map(|(path, link)| (path.into(), link)));
}

fuzz_target!(init: before_the_first_run(), |case: Case| {
    let _ = run(&case).expect("the target's own files");
});
