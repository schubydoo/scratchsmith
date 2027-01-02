#![no_main]
// The clippy.toml bans guard production code: a fuzz input's throwaway dir needs no owner-only
// mode. The allow also covers escape_debug, which no fuzz target calls.
#![allow(clippy::disallowed_methods)]
//! Fuzz the file staging of a pack. A `DT_NEEDED` name and the `PT_INTERP` string come from
//! untrusted files. Whatever they hold, no file, folder or link may land outside the output
//! folder, and each link that `stager::stage` makes is relative and ends inside it. The target also plants
//! links in the output folder first. A pack starts with an empty one, but `stage` must hold without
//! that. The resolution is musl's, so `stager::stage` runs no `ldconfig`.
//!
//! Each input also adds files and crafted links with one of the `--symlinks` modes that keep a link.
//! Nothing outside the output folder changes, no message holds a character that breaks a line, and a
//! link that `stager::correct_links` placed leads to something in the output folder.
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use scratchsmith::display::breaks_a_line;
use scratchsmith::resolver::{
    canonical_in, open_both_ways, DepEdge, MuslSearch, Resolution, ResolvedInterp, ResolvedLib,
    Root,
};
use scratchsmith::stager::{
    stage, stage_added_files_as, stage_added_files_in, AddFile, SymlinkMode,
};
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
const AT_ROOT: [&str; 11] = [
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
    ODD_NAME,
];
const ODD_NAME: &str = "ssfz-\u{1b}\n";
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
// The parts of the path and of the link value of an added file. The path takes only the names.
const ADDED_PARTS: [&str; 9] = [
    "..", "..", ".", "", "ssfz-b", "ssfz-l", "ssfz-new", "ssfz-app", ODD_NAME,
];
const MAX_ADDED: usize = 8;
// A chain of all the added links climbs less.
const ADDED_DEPTH: usize = MAX_ADDED * 4 + 2;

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

// The files of `--add-file`, in order.
#[derive(Arbitrary, Debug)]
struct Added {
    mode: u8,
    // As with `--sysroot`. No public function of `stager` corrects the links of such a pack.
    in_root: bool,
    // Whether the files of `BEHIND_A_LINK` come first. Random files rarely fit together so well.
    behind_a_link: bool,
    files: Vec<AddedFile>,
}

#[derive(Arbitrary, Clone, Copy, Debug)]
struct AddedFile {
    at: [u8; 3],
    // `None` for a plain file.
    link: Option<Value>,
    // Whether a relative link leads to a file where its source is, so that it can be copied.
    can_copy: bool,
}

#[derive(Arbitrary, Clone, Copy, Debug)]
struct Value {
    // Where it starts, and how many of the parts it takes.
    start: u8,
    parts: [u8; 4],
}

// The files `/ssfz-b/ssfz-l/ssfz-app` and `/ssfz-b/ssfz-new`, and `/ssfz-l/ssfz-app`, a link to the folder
// of the first one. So `/ssfz-l/ssfz-app/..` is `/ssfz-b`, and its text says `/ssfz-l`.
const BEHIND_A_LINK: [AddedFile; 3] = [
    AddedFile {
        at: [4, 5, 7],
        link: None,
        can_copy: true,
    },
    AddedFile {
        at: [4, 6, 0],
        link: None,
        can_copy: true,
    },
    AddedFile {
        at: [5, 7, 0],
        link: Some(Value {
            start: 0,
            parts: [0, 4, 5, 2],
        }),
        can_copy: true,
    },
];

// An input is read twice from its start, as in `pack_sysroot`: after a `Case`, few bytes are left.
#[derive(Debug)]
struct Input {
    case: Case,
    added: Added,
}

impl<'a> Arbitrary<'a> for Input {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let bytes = u.peek_bytes(u.len()).unwrap_or_default();
        Ok(Input {
            added: Added::arbitrary_take_rest(arbitrary::Unstructured::new(bytes))?,
            case: Case::arbitrary(u)?,
        })
    }

    fn arbitrary_take_rest(u: arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let bytes = u.peek_bytes(u.len()).unwrap_or_default();
        Ok(Input {
            added: Added::arbitrary_take_rest(arbitrary::Unstructured::new(bytes))?,
            case: Case::arbitrary_take_rest(u)?,
        })
    }

    fn size_hint(depth: usize) -> (usize, Option<usize>) {
        Case::size_hint(depth)
    }
}

impl AddedFile {
    fn image_path(self) -> PathBuf {
        let parts = self.at.map(added_part);
        let names = parts.iter().filter(|part| part.starts_with("ssfz-"));
        let path: PathBuf = names.collect();
        Path::new("/").join(if path.as_os_str().is_empty() {
            Path::new("ssfz-b")
        } else {
            &path
        })
    }
}

impl Value {
    fn text(self, host: &Path) -> String {
        let taken = 4 - usize::from(self.start / 6 % 4);
        // An empty last part leaves a `/` at the end.
        let rest = self.parts.map(added_part)[..taken].join("/");
        match self.start % 6 {
            0 | 1 => match rest.trim_start_matches('/') {
                "" => ".".into(),
                rest => rest.into(),
            },
            2 => format!("/{rest}"),
            3 => format!("{}/{rest}", host.display()),
            // Up from the link of `BEHIND_A_LINK`.
            4 => format!("/ssfz-l/ssfz-app/../{rest}"),
            _ => format!("../ssfz-l/ssfz-app/../{rest}"),
        }
    }
}

fn added_part(i: u8) -> &'static str {
    ADDED_PARTS[usize::from(i) % ADDED_PARTS.len()]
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

// Every entry under `dir` but the output folders `dests`, with its inode, which a rename over the name
// changes, and the bytes of a file.
type Outside = BTreeMap<PathBuf, (u64, Vec<u8>)>;

fn outside(dir: &Path, dests: &[&Path], found: &mut Outside) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if dests.contains(&path.as_path()) {
            continue;
        }
        let (kind, mut bytes) = (entry.file_type()?, Vec::new());
        if kind.is_dir() {
            outside(&path, dests, found)?;
        } else if kind.is_file() {
            bytes = std::fs::read(&path)?;
        }
        found.insert(path, (entry.ino(), bytes));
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

// `before` is what `outside` found before staging, which failed with `err`.
fn stayed_inside(
    base: &Path,
    dests: &[&Path],
    before: &Outside,
    err: Option<&anyhow::Error>,
) -> std::io::Result<()> {
    let mut after = BTreeMap::new();
    outside(base, dests, &mut after)?;
    if after != *before {
        after.retain(|path, entry| before.get(path) != Some(entry));
        panic!("staging left the output folder: {after:?}");
    }
    no_name_at_host_root();
    if let Some(err) = err {
        assert!(!host_refused(err), "staging tried the host: {err:#}");
    }
    Ok(())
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
    outside(&base, &[&dest], &mut before)?;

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
            source_dirs: Vec::new(),
            late_links: Vec::new(),
            late_dirs: Vec::new(),
        }),
        sysroot: Root::new(root),
        ..Resolution::default()
    };
    // A refused name is fine. Only where the files went counts.
    let staged = stage(&binary, &resolution, &dest, SymlinkMode::CopyAll);

    stayed_inside(&base, &[&dest], &before, staged.as_ref().err())?;
    let mut made = Vec::new();
    made_in(&dest, &mut made)?;
    links_end_inside(&made, &planted, &dest)?;
    for (path, _) in &mut made {
        *path = path.strip_prefix(&dest).unwrap_or(path).to_path_buf();
    }
    Ok(staged.map(|_| made))
}

// Makes the source of each added file, in a folder of its own under `root`, so none goes through a link.
fn added_sources(added: &Added, root: &Path, host: &Path) -> std::io::Result<Vec<AddFile>> {
    let mut files: Vec<AddFile> = Vec::new();
    let first = BEHIND_A_LINK.iter().filter(|_| added.behind_a_link);
    for (n, file) in first.chain(&added.files).take(MAX_ADDED).enumerate() {
        let dst = file.image_path();
        // Always refused. A link can still lead two of them to one place.
        if files.iter().any(|other| other.dst == dst) {
            continue;
        }
        let own = root.join(format!("ssfz-{n}"));
        let src = own.join(dst.strip_prefix("/").unwrap_or(&dst));
        let dir = src.parent().unwrap_or(&own);
        std::fs::create_dir_all(dir)?;
        if let Some(value) = file.link.map(|value| value.text(host)) {
            if file.can_copy && !value.starts_with('/') {
                let mut at = dir.to_path_buf();
                for part in value.split('/') {
                    match part {
                        "" | "." => {}
                        ".." if at == own => {}
                        ".." => {
                            // The kernel goes through it.
                            let _ = std::fs::create_dir_all(&at);
                            at.pop();
                        }
                        name => at.push(name),
                    }
                }
                std::fs::create_dir_all(at.parent().unwrap_or(&own))?;
                // Fails for a folder on the way to the link.
                let _ = std::fs::write(at, b"file");
            }
            // Fails if the value names the link itself, which is a file now, or goes on from it, which
            // makes it a folder.
            let _ = symlink(value, &src);
        } else {
            std::fs::write(&src, b"file")?;
        }
        let bare = false;
        files.push(AddFile { src, dst, bare });
    }
    Ok(files)
}

// The number of links that `correct_links` placed, or `None` if the stager refused the files.
fn run_added(added: &Added) -> std::io::Result<Option<usize>> {
    let flag = "--add-file";
    let mode = match added.mode % 3 {
        0 => SymlinkMode::Preserve,
        1 => SymlinkMode::CopyUnsafe,
        _ => SymlinkMode::SkipUnsafe,
    };
    let tmp = tempfile::tempdir()?;
    let base = tmp.path().canonicalize()?;
    let deep = base.join("d/".repeat(ADDED_DEPTH));
    let [dest, judged, host, root] = ["dest", "judged", "host", "root"].map(|dir| deep.join(dir));
    for dir in [&dest, &judged, &host, &root] {
        std::fs::create_dir_all(dir)?;
    }
    let files = added_sources(added, &root, &host)?;
    let mut before = BTreeMap::new();
    let dests = [&*dest, &*judged];
    outside(&base, &dests, &mut before)?;

    let staged = if added.in_root {
        stage_added_files_in(&dest, &files, mode, flag, &root).map(|(warnings, _)| warnings)
    } else {
        stage_added_files_as(&dest, &files, mode, flag)
    };
    // Once more, for the entries that `correct_links` got.
    let again = (staged.is_ok() && !added.in_root)
        .then(|| stage_added_files_in(&judged, &files, mode, flag, Path::new("/")));
    stayed_inside(&base, &dests, &before, staged.as_ref().err())?;
    let refusal = staged.as_ref().err().map(|err| format!("{err:#}"));
    for line in staged.iter().flatten().chain(&refusal) {
        assert!(!line.chars().any(breaks_a_line), "{line:?}");
    }
    let Some(again) = again else {
        return Ok(staged.ok().map(|_| 0));
    };
    let (_, misjudged) = again.expect("the same files stage again");
    let mut corrected = 0;
    for (file, value) in misjudged {
        let (dir, name) = (file.dst.parent(), file.dst.file_name());
        let at = dir.and_then(|dir| canonical_in(&dest, &dest.join(dir.strip_prefix("/").ok()?)));
        let Some(at) = at.zip(name).map(|(dir, name)| dir.join(name)) else {
            continue;
        };
        let holds = |at: &Path| at.read_link().is_ok_and(|own| own == value);
        // Another entry can have put an equal link there before the correction, and that one can dangle.
        let was_there = at
            .strip_prefix(&dest)
            .is_ok_and(|at| holds(&judged.join(at)));
        if !holds(&at) || was_there {
            continue;
        }
        corrected += 1;
        let rel = file.dst.strip_prefix("/").unwrap_or(&file.dst);
        // The kernel's own walk. `None` if openat2 is missing or blocked here.
        if let Some([_, end]) = open_both_ways(&dest, rel, false)? {
            assert!(
                end.is_ok(),
                "{} -> {} leads to nothing: {end:?}",
                rel.display(),
                value.display()
            );
        }
    }
    Ok(Some(corrected))
}

// A link that the text of its value misjudges.
fn check_corrected_link() {
    let [up, dot, slash, b, l, new, app, odd] = [0, 2, 3, 4, 5, 6, 7, 8];
    let file = |at, link: Option<(u8, [u8; 4])>| AddedFile {
        at,
        link: link.map(|(start, parts)| Value { start, parts }),
        can_copy: true,
    };
    let count = |mode, files| {
        let added = Added {
            mode,
            in_root: false,
            behind_a_link: true,
            files,
        };
        run_added(&added).expect("the target's own files")
    };
    let corrected = |mode, parts| count(mode, vec![file([l, odd, up], Some((0, parts)))]);
    for mode in [1, 2] {
        assert_eq!(corrected(mode, [app, up, dot, new]), Some(1));
        // A file has nothing below it. With `copy-unsafe`, its link cannot be copied either.
        for last in [dot, slash] {
            assert_ne!(corrected(mode, [app, up, new, last]), Some(1));
        }
    }
    // The link `/ssfz-new` leads the place of the first link, which is skipped, to that of the second one,
    // which dangles. Both have the value `../ssfz-l/ssfz-app/../ssfz-new`.
    let value = Some((5 + 6 * 3, [new, up, up, up]));
    let files = vec![
        file([b, l, new], None),
        file([new, app, up], value),
        file([b, b, app], value),
        file([new, up, up], Some((6 * 2, [b, b, up, up]))),
    ];
    assert_eq!(count(2, files), Some(0));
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
    check_corrected_link();
}

fuzz_target!(init: before_the_first_run(), |input: Input| {
    let _ = run(&input.case).expect("the target's own files");
    run_added(&input.added).expect("the target's own files");
});
