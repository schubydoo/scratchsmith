#![no_main]
// The clippy.toml bans guard production code: a fuzz input's throwaway dir needs no owner-only
// mode. The allow also covers escape_debug, which no fuzz target calls.
#![allow(clippy::disallowed_methods)]
//! Fuzz the ld.so-faithful resolution engine (`resolve_with`): the ':' split of RPATH/RUNPATH,
//! $ORIGIN token expansion, the search-order BFS (RPATH is inherited, RUNPATH is not), and
//! soname lookup.
//! `parse_elf_info` only reaches the parse surface; the resolution core needs a filesystem and a
//! link-info source, so this harness scripts a dependency graph over a throwaway sysroot (mirroring
//! the resolver's own unit tests) and asserts it never panics on an adversarial graph.
//! With `musl` set, the binary loads through musl's loader, so the same graph drives the musl
//! walk instead, and the bytes of musl's search path file go through its parser. One of the
//! libraries is then also resolved as an added library (`resolve_musl_library_with`), which
//! seeds the walk from the library and inherits the program's directories.
//! The throwaway sysroot is a `--sysroot`, so every lookup goes through `canonical_in`. Links
//! with arbitrary values drive its walk, and each one must resolve inside the root.
//! The loader can know itself by another name than `PT_INTERP`. A needed name that equals it (for
//! glibc, a name without a `/`) must lead to the loader, and musl's search path file must lie where that
//! name puts it.
//! Each graph is also resolved in two more ways, which must give the same: with the names of the searched
//! directories listed after the first lookup, and with each search path spelled in another way.

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use scratchsmith::display::breaks_a_line;
use scratchsmith::resolver::{
    canonical_in, parse_ld_conf, parse_musl_path_file, resolve_musl_library_with, resolve_with,
    DepEdge, ElfInfo, LdConfLine, Libc, LinkInfoSource, Resolution, Sysroot, UnparsableElf,
};
use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::{Path, PathBuf};

// The dynamic-linking facts the fuzzer controls for one object. Strings stay arbitrary — they drive
// token expansion and soname lookup, and are only ever read, never used to create files.
#[derive(Arbitrary, Debug, Default)]
struct Facts {
    interpreter: Option<String>,
    needed: Vec<String>,
    rpaths: Vec<String>,
    runpaths: Vec<String>,
    // More RPATH and RUNPATH strings, each a list of entries joined with ':' as ld joins
    // several -rpath flags. An arbitrary string rarely puts a ':' next to a token or a real
    // directory, so the split and its empty entries would stay unreached without these.
    rpath_lists: Vec<Vec<Entry>>,
    runpath_lists: Vec<Vec<Entry>>,
    soname: Option<String>,
    is_64: bool,
    machine: u16,
    big_endian: bool,
    // The float type of an ARM file: hard, soft or neither. Also for another machine, which a file never
    // has, so that a random `machine` does not hide it.
    hard_float: Option<bool>,
    // Not a shared object, so the refusal of an ET_EXEC library is reachable. A raw u16
    // would almost never be ET_DYN and would cut every graph short.
    not_shared: bool,
    // Looks like a libc to musl's loader: glibc's (refused) or musl's own (the loader).
    libc: Option<bool>,
}

// One entry of a ':' list: empty, a token, a directory the harness fills, or anything.
#[derive(Arbitrary, Debug)]
enum Entry {
    Empty,
    OriginLibs,
    OriginBraced,
    OriginPlatform,
    OriginEscape,
    Origin,
    Lib,
    Dir(LibDir),
    Missing,
    Raw(String),
}

impl Entry {
    fn text(&self) -> &str {
        match self {
            Entry::Empty => "",
            Entry::OriginLibs => "$ORIGIN/libs",
            Entry::OriginBraced => "${ORIGIN}/",
            Entry::OriginPlatform => "$ORIGIN/$PLATFORM",
            Entry::OriginEscape => "$ORIGIN/\u{1b}libs",
            Entry::Origin => "$ORIGIN",
            Entry::Lib => "/$LIB",
            Entry::Dir(dir) => dir.abs(),
            Entry::Missing => "/opt/none",
            Entry::Raw(raw) => raw,
        }
    }
}

// Join each list with ':', after the plain strings.
fn with_lists(mut plain: Vec<String>, lists: &[Vec<Entry>]) -> Vec<String> {
    plain.extend(lists.iter().take(8).map(|list| {
        let entries: Vec<&str> = list.iter().take(16).map(Entry::text).collect();
        entries.join(":")
    }));
    plain
}

impl Facts {
    fn into_elf(self) -> ElfInfo {
        // Cap the string vectors so one object can't blow up the search into a slow unit.
        let cap = |v: Vec<String>| v.into_iter().take(32).collect();
        ElfInfo {
            interpreter: self.interpreter,
            needed: cap(self.needed),
            rpaths: cap(with_lists(self.rpaths, &self.rpath_lists)),
            runpaths: cap(with_lists(self.runpaths, &self.runpath_lists)),
            soname: self.soname,
            is_64: self.is_64,
            machine: self.machine,
            big_endian: self.big_endian,
            arm_float: self
                .hard_float
                .map_or(0, |hard| if hard { 0x400 } else { 0x200 }),
            uses_dlopen: false,
            loader_name: None,
            // ET_EXEC (2) or ET_DYN (3); goblin is not a dependency of this workspace.
            e_type: if self.not_shared { 2 } else { 3 },
            pie: false,
            no_open: false,
            plain_loader: true,
            loader_fault: None,
            musl_fault: None,
            libc: self
                .libc
                .map(|glibc| if glibc { Libc::Glibc } else { Libc::Musl }),
        }
    }
}

// A library that actually exists in the sysroot, so the search can find it.
#[derive(Arbitrary, Debug)]
struct Lib {
    name: String,
    dir: LibDir,
    facts: Facts,
    // Make this library UNREADABLE to the source. Without it the map source always returns
    // Ok, so the resolver's read-failure propagation is unreachable from the fuzzer: the
    // interesting part is the PARTIALLY BUILT `Resolution` that precedes the failure, since
    // the library is pushed to `libs` before its facts are read.
    unreadable: bool,
    // Write data with no ELF magic. With `no_facts`, drives the refusal of a non-ELF file an
    // ELF names.
    non_elf: bool,
    // Script no facts, so the source judges the file by its bytes: with the ELF magic it fails
    // as "starts like an ELF and cannot be parsed" in the walk. Without this, the one file
    // with no facts is the loader, and a corrupt loader fails at PT_INTERP before the walk.
    no_facts: bool,
}

// The buckets a real file may sit in: a couple of Sysroot default dirs plus the binary's own
// $ORIGIN tree, so RPATH/$ORIGIN lookups have something to hit. `AppColon` is a directory
// whose name holds ':', reached only by the whole-string fallback and its ldconfig rule.
#[derive(Arbitrary, Debug)]
enum LibDir {
    Lib64,
    UsrLib,
    LibGnu,
    AppLibs,
    AppColon,
    // A directory whose name holds an escape, for the texts that name where a library is.
    AppEscape,
    // `/app/$PLATFORM` read as `x86_64`, and as a CPU name glibc picks on some Intel CPUs.
    AppX86_64,
    AppHaswell,
    // musl's default system dir, and one that only a path file names.
    Lib,
    OptSys,
    // Beside the binary, if it is at the top.
    Top,
    // Below a default dir, where glibc looks for a copy built for a newer CPU.
    HwcapsV3,
}

impl LibDir {
    // The bucket as an absolute search-path entry. The resolver reroots it under the sysroot.
    fn abs(&self) -> &'static str {
        match self {
            LibDir::Lib64 => "/lib64",
            LibDir::UsrLib => "/usr/lib",
            LibDir::LibGnu => "/lib/x86_64-linux-gnu",
            LibDir::AppLibs => "/app/libs",
            LibDir::AppColon => "/app/x:y",
            LibDir::AppEscape => "/app/\u{1b}libs",
            LibDir::AppX86_64 => "/app/x86_64",
            LibDir::AppHaswell => "/app/haswell",
            LibDir::Lib => "/lib",
            LibDir::OptSys => "/opt/sys",
            LibDir::Top => "/",
            LibDir::HwcapsV3 => "/usr/lib/glibc-hwcaps/x86-64-v3",
        }
    }
}

#[derive(Arbitrary, Debug, Default)]
#[allow(clippy::struct_excessive_bools)] // each is one byte of the input, and they combine freely
struct Scenario {
    root: Facts,
    libs: Vec<Lib>,
    includes: Vec<String>,
    // Place a real loader file so the interpreter branch resolves instead of only ever missing.
    place_interp: bool,
    // Make that loader a data file, to drive the PT_INTERP refusal.
    interp_non_elf: bool,
    // The loader's parsed facts: none (it does not parse, and fails), a core dump (refused), or
    // a shared object.
    interp_core: Option<bool>,
    // The binary loads through musl's loader, so the musl walk runs.
    musl: bool,
    // The bytes of musl's search path file, `/etc/ld-musl-<arch>.path`. None leaves it absent.
    musl_path_file: Option<Vec<u8>>,
    // With `musl`, which placed library to also resolve as an added one.
    added: u8,
    // Links inside the sysroot, each with an arbitrary value: absolute, relative, `..` past
    // the root, or a loop. The resolver must read every one inside the root.
    links: Vec<Link>,
    // Names that start with `$ORIGIN`, for the binary's DT_NEEDED or for `--include`.
    origin_names: Vec<OriginName>,
    // Bare names of placed libraries for the binary's DT_NEEDED or for `--include`. An arbitrary string
    // rarely is one, and without a library that is found, no warning about its architecture or its
    // directory comes.
    bare_names: Vec<BareName>,
    // Put the binary at the top of the root, where musl's loader reads `$ORIGIN` as empty.
    at_top: bool,
    // The first is the name that the loader takes for itself. Last, and a `Vec`, so an input from
    // before this field still decodes to the same graph, and is not too short.
    loader_names: Vec<LoaderName>,
    // Only for the second spelling of the search paths. Last, as `loader_names` was.
    pads: Vec<Pad>,
    // Last, as `pads` was. Only the first eight count.
    more: Vec<More>,
}

#[derive(Arbitrary, Debug)]
enum More {
    // musl reads the file with this index in another way: the program, and then the placed libraries.
    MuslFault(u8),
    // The program lies beside the root, as `graph --sysroot` takes one, and so do the libraries of the
    // folders in `/app`. One whose bit is set lies in the root instead, at that same path.
    Beside(u32),
    // The text of the root's `ld.so.conf`, and of a file that it can include: each byte is one of
    // `CONF_WORDS`, or from 192 on itself.
    LdConf(Vec<u8>),
}

#[rustfmt::skip]
const CONF_WORDS: [&str; 30] = [
    "\n", "include ", "/opt/sys", "/usr/lib", "/app/libs", "/etc/", "ld.so.conf.d/", "a.conf", "ld.so.conf",
    "*", "?", "[", "]", "[:", "!", "^", "a", "-", "z", "\\", "/", ".", "..", "#", " ", "\t", "\r", "\0",
    "hwcap ", "=libc6",
];

// In the warning on a search of 2.9.4 beside a program outside the root.
const OLD_ORDER: &str = "directories of a file outside the --sysroot root last";

// A second path of the one directory in a search path of the binary, so long that a file name in it can be
// too long to open.
#[derive(Arbitrary, Debug)]
struct Pad {
    // The low bit puts it after the plain path. The others pick the search path.
    list: u8,
    // More than `PADDED_MIN`.
    len: u8,
}

// `PATH_MAX` is 4096. The path of the root and the name of a file come on top.
const PADDED_MIN: usize = 3900;

impl Pad {
    fn apply(&self, info: &mut ElfInfo) {
        let mut lists: Vec<_> = info.rpaths.iter_mut().chain(&mut info.runpaths).collect();
        if lists.is_empty() {
            return;
        }
        let i = usize::from(self.list / 2) % lists.len();
        let dir = &mut *lists[i];
        // A string with a `:` also counts as one directory, which a second entry would change. No string of
        // an ELF file holds a NUL, and with one the two paths can differ.
        let is_dir = dir.starts_with('/') || dir.starts_with("$ORIGIN");
        if !is_dir || dir.contains([':', '\0']) || dir.len() > RESPELLED_MAX {
            return;
        }
        let more = PADDED_MIN + usize::from(self.len) - dir.len();
        let padded = format!("{dir}{}{}", "/.".repeat(more / 2), &"/"[..more % 2]);
        *dir = if self.list.is_multiple_of(2) {
            format!("{padded}:{dir}")
        } else {
            format!("{dir}:{padded}")
        };
    }
}

// The longest search path that `respell` changes: far from every limit, also with its tokens expanded.
const RESPELLED_MAX: usize = 256;

// The same directories by other paths, also where the resolver reads a whole string as one directory.
fn respell(info: &mut ElfInfo) {
    let lists = info.rpaths.iter_mut().chain(&mut info.runpaths);
    for list in lists.filter(|list| list.len() <= RESPELLED_MAX) {
        *list = list.replace('/', "/./");
    }
}

// After how many lookups the resolver lists the names in the directories. `None`: never, in a fuzz build.
fn list_after(lookups: Option<usize>) {
    #[cfg(fuzzing)]
    {
        use scratchsmith::resolver::FUZZ_LOOKUPS_MAX;
        let lookups = lookups.unwrap_or(usize::MAX);
        FUZZ_LOOKUPS_MAX.store(lookups, std::sync::atomic::Ordering::Relaxed);
    }
    #[cfg(not(fuzzing))]
    let _ = lookups;
}

// What a walk found, less the texts, which name the search paths as they are spelled.
fn found(walk: &anyhow::Result<Resolution>) -> Option<impl PartialEq + std::fmt::Debug + '_> {
    let walk = walk.as_ref().ok()?;
    let edges = walk.edges.iter();
    let edges = edges.map(|edge| (&edge.from, &edge.soname, &edge.to, edge.declared));
    let edges: Vec<_> = edges.collect();
    Some((&walk.interpreter, &walk.libs, &walk.missing, edges))
}

// A name that is not PT_INTERP's.
#[derive(Arbitrary, Debug)]
struct LoaderName {
    // The low 2 bits pick a form. The next one makes the binary need the name.
    how: u8,
    lib: u8,
    raw: Vec<u8>,
}

impl LoaderName {
    fn name(&self, placed: &[PathBuf]) -> OsString {
        let raw = || OsString::from_vec(self.raw.iter().copied().take(64).collect());
        match self.how % 4 {
            // The name of a placed library, which the loader then answers in its place.
            0 if !placed.is_empty() => {
                let library = &placed[usize::from(self.lib) % placed.len()];
                library.file_name().unwrap_or_default().to_owned()
            }
            1 => OTHER_MUSL.into(),
            2 => "ld-fuzz.so".into(),
            _ => raw(),
        }
    }
}

// The file name of a placed library, and an entry for the binary's RUNPATH.
#[derive(Arbitrary, Debug)]
struct BareName {
    // From 128 on, for `--include`. No field of its own, so that an older input still decodes.
    lib: u8,
    entry: Option<Entry>,
}

// `ORIGIN_DIRS[dir]` and the file name of a placed library.
#[derive(Arbitrary, Debug)]
struct OriginName {
    // From 128 on with `/` or `/.` after the file, and from 192 on with the library's own path, which musl's
    // walk finds too. No field of its own, as in `BareName`.
    dir: u8,
    lib: u8,
    include: bool,
}

// As glibc's loader expands them. For a binary in `/app`, the second and the third can name a placed
// library. The first and the last cannot, because none is placed in `/app` itself or in a `lib`
// directory below it. For one at the top, the first, the third and the last can, but not the second.
const ORIGIN_DIRS: [&str; 4] = [
    "$ORIGIN/",
    "$ORIGIN/libs/",
    "${ORIGIN}/../lib64/",
    "$ORIGIN/$LIB/",
];

#[derive(Arbitrary, Debug)]
struct Link {
    dir: LibDir,
    name: String,
    value: String,
}

// A fixed, safe interpreter path used when `place_interp` is set — resolution reroots it under the
// sysroot and checks existence, so a controlled path lets us exercise the "loader found" branch.
const INTERP: &str = "/lib64/ld-fuzz.so.2";
// The musl loader, where Alpine puts it. Its name is what selects the musl walk, and the program's
// machine picks one. So no field is new and an older input still decodes.
fn musl_target(machine: u16) -> (&'static str, &'static str, u16) {
    if machine % 2 == 0 {
        ("x86_64", "/lib/ld-musl-x86_64.so.1", 62) // EM_X86_64
    } else {
        ("aarch64", "/lib/ld-musl-aarch64.so.1", 183) // EM_AARCH64
    }
}
// A name of musl's loader that puts its search path file in `/opt/etc`. Only its folder counts.
const OTHER_MUSL: &str = "/opt/lib/ld-musl-x86_64.so.1";

// Where musl's loader looks for its search path file: `etc` beside the folder of its own name, if that
// is an absolute path with two slashes or more.
fn path_file(own: &OsStr, arch: &str) -> OsString {
    let own = own.as_bytes();
    let folder = own.rsplitn(3, |&b| b == b'/').nth(2);
    let folder = folder.filter(|_| own.starts_with(b"/")).unwrap_or_default();
    let name = format!("/etc/ld-musl-{arch}.path");
    OsString::from_vec([folder, name.as_bytes()].concat())
}

// An in-memory link-info source, keyed exactly as the resolver looks up (canonical real path).
struct MapSource {
    infos: HashMap<PathBuf, ElfInfo>,
    unreadable: HashSet<PathBuf>,
}

impl LinkInfoSource for MapSource {
    // The outcomes of the trait's contract:
    //   Err       -> the file could not be READ (driven by the fuzz input), or it has no
    //                facts and starts with the ELF magic, as `GoblinSource` fails a corrupt ELF
    //   Ok(None)  -> no facts and no ELF magic: not an ELF
    //   Ok(Some)  -> scripted facts
    fn read(&self, path: &Path) -> anyhow::Result<Option<ElfInfo>> {
        let key = canonical(path);
        if self.unreadable.contains(&key) {
            anyhow::bail!("fuzz: cannot read {}", key.display());
        }
        match self.infos.get(&key) {
            Some(info) => Ok(Some(info.clone())),
            None if std::fs::read(&key).is_ok_and(|b| b.starts_with(b"\x7fELF")) => {
                Err(UnparsableElf(key).into())
            }
            None => Ok(None),
        }
    }
}

// Mirror the resolver's own best-effort canonicalization so map keys match its lookups.
fn canonical(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

// Reduce a fuzzer string to one safe filename component, or reject it. Keeps every created file
// strictly inside the throwaway sysroot — no '/', '..', empty, or overlong names.
fn safe_name(raw: &str) -> Option<String> {
    let ok = !raw.is_empty()
        && raw.len() <= 64
        && raw != "."
        && raw != ".."
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_');
    ok.then(|| raw.to_string())
}

fn touch(path: &Path) -> std::io::Result<()> {
    write(path, b"\x7fELF")
}

fn write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, bytes)
}

// `own` is the name that the loader takes for itself. It answers a needed name that equals it, with no
// search. glibc's compares only a name without a slash.
fn check_own_name(resolution: &Resolution, own: Option<&OsStr>, arch: &str) {
    let Some(own) = own else { return };
    if let Some(musl) = &resolution.musl {
        assert_eq!(
            musl.path_file.as_os_str(),
            path_file(own, arch),
            "musl reads another path file"
        );
    }
    let Some(loader) = &resolution.interpreter else {
        return;
    };
    let answers = resolution.musl.is_some() || !own.as_bytes().contains(&b'/');
    for edge in resolution
        .edges
        .iter()
        .filter(|edge| edge.declared && answers)
    {
        assert!(
            OsStr::new(&edge.soname) != own || edge.to.as_ref() == Some(&loader.source),
            "the loader answers {}, but it led to {:?}",
            own.display(),
            edge.to
        );
    }
}

fn check_ld_conf_parser(bytes: &[u8]) {
    for line in parse_ld_conf(bytes) {
        let names = match line {
            LdConfLine::Folder(folder) => vec![folder],
            LdConfLine::Include(patterns) => patterns,
        };
        for name in names {
            let ends = |b: &u8| matches!(b, b'\n' | b'#' | 0);
            assert!(!name.is_empty() && !name.iter().any(ends), "{name:?}");
        }
    }
}

// Each library that fits the program is found for the same need again, if what needs it still ships.
fn assert_keeps_picks(
    before: &Resolution,
    after: &Resolution,
    exe: &Path,
    infos: &HashMap<PathBuf, ElfInfo>,
) {
    let program = &infos[exe];
    let fits = |file: &PathBuf| {
        infos.get(file).is_none_or(|info| {
            let float = info.arm_float == 0 || info.arm_float == program.arm_float;
            float
                && info.is_64 == program.is_64
                && info.machine == program.machine
                && info.big_endian == program.big_endian
        })
    };
    let need = |edge: &DepEdge| {
        let DepEdge {
            from,
            soname,
            to,
            declared,
            ..
        } = edge.clone();
        (from, soname, to, declared)
    };
    let needs: HashSet<_> = after.edges.iter().map(need).collect();
    let ships: HashSet<_> = after
        .libs
        .iter()
        .map(|lib| &*lib.path)
        .chain([exe])
        .collect();
    for edge in &before.edges {
        if edge.to.as_ref().is_some_and(fits) && ships.contains(&*edge.from) {
            let kept = needs.contains(&need(edge));
            assert!(kept, "ld.so.conf replaces {edge:?}: {:?}", after.edges);
        }
    }
}

fn write_ld_conf(root: &Path, bytes: &[u8]) {
    check_ld_conf_parser(bytes);
    for at in ["etc/ld.so.conf", "etc/ld.so.conf.d/a.conf"] {
        let _ = write(&root.join(at), bytes);
    }
}

// The warnings of the walk, or none if it fails.
#[allow(clippy::too_many_lines)] // one straight run: build the root, resolve, check
fn check(scn: Scenario) -> Vec<String> {
    // The resolver lists no directory of an overlay, which is what `/tmp` is in most containers.
    let tmp = tempfile::tempdir_in("/dev/shm").or_else(|_| tempfile::tempdir());
    let Ok(tmp) = tmp else {
        return Vec::new();
    };
    let more = || scn.more.iter().take(8);
    let beside = more().find_map(|more| match more {
        More::Beside(stay) => Some(*stay),
        _ => None,
    });
    let (root, tree) = match beside {
        Some(_) => (tmp.path().join("root"), tmp.path().join("beside")),
        None => (tmp.path().into(), tmp.path().into()),
    };
    let root = &*root;
    if std::fs::create_dir_all(root).is_err() {
        return Vec::new();
    }

    // The binary under resolution, at one of two fixed $ORIGINs.
    let exe = tree.join(if scn.at_top { "exe" } else { "app/exe" });
    if touch(&exe).is_err() {
        return Vec::new();
    }

    let mut root_facts = scn.root;
    let (musl_arch, musl_interp, musl_machine) = musl_target(root_facts.machine);
    let interp = if scn.musl { musl_interp } else { INTERP };
    if scn.musl {
        root_facts.interpreter = Some(musl_interp.to_string());
        root_facts.is_64 = true;
        root_facts.machine = musl_machine;
        // The resolver refuses a big-endian arm64 program before the walk.
        root_facts.big_endian &= musl_machine == 62;
    }
    // Optionally give the binary a real, resolvable loader.
    if scn.place_interp {
        root_facts.interpreter = Some(interp.to_string());
        // Place the file where reroot(root, interp) will look, derived from it so the two
        // can't drift: reroot strips the leading '/' and joins under the sysroot.
        let magic: &[u8] = if scn.interp_non_elf {
            b"data"
        } else {
            b"\x7fELF"
        };
        let _ = write(&root.join(interp.trim_start_matches('/')), magic);
    }
    if let Some(bytes) = &scn.musl_path_file {
        let bytes = &bytes[..bytes.len().min(4096)];
        // Every entry is one absolute directory, listed once, with no separator or NUL in it.
        let mut seen = HashSet::new();
        for entry in parse_musl_path_file(bytes) {
            let raw = entry.as_os_str().as_encoded_bytes();
            assert!(
                raw.starts_with(b"/")
                    && seen.insert(raw.to_vec())
                    && !raw.iter().any(|b| matches!(b, b':' | b'\n' | 0)),
                "path file entry {}",
                entry.display()
            );
        }
        for folder in ["etc", "opt/etc"] {
            let at = format!("{folder}/ld-musl-{musl_arch}.path");
            let _ = write(&root.join(at), bytes);
        }
    }

    let mut infos: HashMap<PathBuf, ElfInfo> = HashMap::new();
    let mut unreadable: HashSet<PathBuf> = HashSet::new();
    infos.insert(canonical(&exe), root_facts.into_elf());
    if let Some(core) = scn.interp_core {
        let loader = ElfInfo {
            interpreter: None,
            needed: Vec::new(),
            rpaths: Vec::new(),
            runpaths: Vec::new(),
            soname: None,
            is_64: true,
            machine: 0,
            big_endian: false,
            arm_float: 0,
            uses_dlopen: false,
            loader_name: None,
            // ET_CORE (4) or ET_DYN (3).
            e_type: if core { 4 } else { 3 },
            pie: false,
            no_open: false,
            plain_loader: true,
            loader_fault: None,
            musl_fault: None,
            libc: None,
        };
        infos.insert(
            canonical(&root.join(interp.trim_start_matches('/'))),
            loader,
        );
    }

    // Materialise a bounded number of libraries as real files, each mapped to its facts.
    let mut placed = Vec::new();
    for (i, lib) in scn.libs.into_iter().take(24).enumerate() {
        let Some(name) = safe_name(&lib.name) else {
            continue;
        };
        let sub = lib.dir.abs().trim_start_matches('/');
        let path = match beside {
            Some(stay) if sub.starts_with("app/") => {
                if stay >> i & 1 == 1 {
                    root.join(tree.strip_prefix("/").unwrap_or(&tree))
                } else {
                    tree.clone()
                }
            }
            _ => root.to_path_buf(),
        };
        let path = path.join(sub).join(&name);
        let magic: &[u8] = if lib.non_elf { b"data" } else { b"\x7fELF" };
        if write(&path, magic).is_err() {
            continue;
        }
        if !lib.no_facts {
            infos.insert(canonical(&path), lib.facts.into_elf());
        }
        placed.push(path.clone());
        // The library is still a real file and still resolves; only READING its facts fails.
        // That is the shape that matters: it lands in `libs` before the read, so this drives
        // the resolver's propagation out of a partially built `Resolution`.
        if lib.unreadable {
            unreadable.insert(canonical(&path));
        }
    }

    // Links are placed before the walk, so a library name can resolve through one.
    let mut placed_links = Vec::new();
    for link in scn.links.into_iter().take(16) {
        let Some(name) = safe_name(&link.name) else {
            continue;
        };
        if link.value.is_empty() || link.value.len() > 256 || link.value.contains('\0') {
            continue;
        }
        let at = root.join(link.dir.abs().trim_start_matches('/')).join(name);
        if at
            .parent()
            .is_some_and(|d| std::fs::create_dir_all(d).is_ok())
            && std::os::unix::fs::symlink(&link.value, &at).is_ok()
        {
            placed_links.push(at);
        }
    }
    // A walk ends at a file under the root that is not a link, or fails. `at` itself is a
    // link, and the host would follow it, so it is never the answer.
    for at in &placed_links {
        if let Some(real) = canonical_in(root, at) {
            assert!(
                real.starts_with(root)
                    && !std::fs::symlink_metadata(&real).is_ok_and(|m| m.file_type().is_symlink()),
                "{} resolved outside the root to {}",
                at.display(),
                real.display()
            );
        }
    }

    let mut includes: Vec<String> = scn.includes.into_iter().take(8).collect();
    for name in scn.origin_names.iter().take(8) {
        let library = match placed.len() {
            0 => None,
            n => Some(&placed[usize::from(name.lib) % n]),
        };
        let file = library.and_then(|f| f.file_name()?.to_str());
        let file = file.unwrap_or("x.so");
        let dir = ORIGIN_DIRS[usize::from(name.dir) % ORIGIN_DIRS.len()];
        let end = match name.dir {
            0..128 => "",
            _ => ["/", "/."][usize::from(name.dir / 4 % 2)],
        };
        let own = library.filter(|_| name.dir >= 192);
        let own = own.and_then(|path| path.strip_prefix(root).ok()?.to_str());
        let list = match infos.get_mut(&canonical(&exe)) {
            Some(info) if !name.include => &mut info.needed,
            _ => &mut includes,
        };
        list.push(match own {
            Some(own) => format!("/{own}{end}"),
            None => format!("{dir}{file}{end}"),
        });
    }
    if let Some(info) = infos.get_mut(&canonical(&exe)) {
        for name in scn.bare_names.iter().take(8).filter(|_| !placed.is_empty()) {
            let file = placed[usize::from(name.lib) % placed.len()].file_name();
            let list = if name.lib < 128 {
                &mut info.needed
            } else {
                &mut includes
            };
            list.extend(file.and_then(|f| f.to_str()).map(String::from));
            info.runpaths
                .extend(name.entry.as_ref().map(|entry| entry.text().to_owned()));
        }
    }
    // `ElfInfo` holds the name only if it is another one.
    let own = infos.get_mut(&canonical(&exe)).and_then(|info| {
        let interp = info.interpreter.as_ref().map(OsString::from);
        if let Some(given) = scn.loader_names.first() {
            let name = given.name(&placed);
            if given.how & 4 != 0 {
                info.needed.extend(name.to_str().map(String::from));
            }
            info.loader_name = Some(name).filter(|name| Some(name) != interp.as_ref());
        }
        info.loader_name.clone().or(interp)
    });
    let mut faulted = HashSet::new();
    for more in more() {
        if let More::MuslFault(i) = more {
            let file = usize::from(*i) % (placed.len() + 1);
            let file = canonical(file.checked_sub(1).map_or(&exe, |i| &placed[i]));
            if let Some(info) = infos.get_mut(&file) {
                info.musl_fault = Some("another reading".into());
                faulted.insert(file);
            }
        }
    }
    let mut source = MapSource { infos, unreadable };
    let conf = more().find_map(|more| match more {
        More::LdConf(words) => Some(words),
        _ => None,
    });
    if let Some(words) = conf {
        check_ld_conf_parser(words);
        let mut bytes = Vec::new();
        for byte in words.iter().take(1024) {
            match byte {
                192.. => bytes.push(*byte),
                _ => bytes.extend(CONF_WORDS[usize::from(*byte) % CONF_WORDS.len()].bytes()),
            }
        }
        let before = resolve_with(&exe, &Sysroot::new(root), &includes, &source);
        write_ld_conf(root, &bytes);
        let after = resolve_with(&exe, &Sysroot::new(root), &includes, &source);
        // Until 3.0, the file gives a library only to a walk that lacks one, and only for a name that
        // has no file, or one that the loader skips.
        let whole = |walk: &Resolution| walk.missing.is_empty() && walk.arch_warnings.is_empty();
        if scn.musl || before.as_ref().is_ok_and(whole) {
            assert_eq!(found(&before), found(&after), "a pick of ld.so.conf");
        } else if let Ok(before) = &before {
            let after = after.expect("ld.so.conf fails a walk");
            assert_keeps_picks(before, &after, &canonical(&exe), &source.infos);
        }
    }
    let sysroot = Sysroot::new(root);
    // The walk of the program, and with `musl` that of an added library.
    let walk = |source: &MapSource| {
        let library = placed.get(usize::from(scn.added) % placed.len().max(1));
        let library = library.filter(|_| scn.musl);
        let added = library.map(|at| resolve_musl_library_with(at, &exe, &sysroot, source));
        (resolve_with(&exe, &sysroot, &includes, source), added)
    };
    list_after(None);
    let (resolved, added) = walk(&source);
    list_after(Some(1));
    let (listed, listed_added) = walk(&source);
    list_after(None);
    for (each, listed) in [
        (Some(&resolved), Some(&listed)),
        (added.as_ref(), listed_added.as_ref()),
    ] {
        let texts = |walk: &anyhow::Result<Resolution>| {
            let walk = walk.as_ref().map_err(|e| format!("{e:#}"));
            walk.map(|walk| {
                (
                    walk.hints.clone(),
                    walk.notes.clone(),
                    walk.arch_warnings.clone(),
                )
            })
        };
        assert_eq!(each.map(found), listed.map(found), "listed names");
        assert_eq!(each.map(texts), listed.map(texts), "listed names");
    }
    // Only for the arm64 loader.
    if scn.musl && musl_machine == 183 {
        for walk in [Some(&resolved), added.as_ref()]
            .into_iter()
            .flatten()
            .flatten()
        {
            let mut files = walk.libs.iter().map(|lib| &lib.path).chain([&exe]);
            let file = files.find(|file| faulted.contains(&canonical(file)));
            assert!(file.is_none(), "musl reads {file:?} in another way");
        }
    }
    if let Some(Ok(added)) = &added {
        check_own_name(added, own.as_deref(), musl_arch);
        let lines = added.hints.iter().chain(&added.notes);
        for line in lines.chain(&added.arch_warnings) {
            assert!(
                !line.chars().any(breaks_a_line),
                "an added library's hint, note or warning breaks a line: {line:?}"
            );
        }
    }
    let has_token = source.infos.values().any(|info| {
        let mut entries = info.rpaths.iter().chain(&info.runpaths);
        entries.any(|entry| entry.contains('$'))
    });
    source.infos.values_mut().for_each(respell);
    if let Some(info) = source.infos.get_mut(&canonical(&exe)) {
        for pad in scn.pads.iter().take(2) {
            pad.apply(info);
        }
    }
    let (respelled, respelled_added) = walk(&source);
    assert_eq!(found(&resolved), found(&respelled), "another spelling");
    let [added, respelled] = [&added, &respelled_added].map(|walk| walk.as_ref().map(found));
    assert_eq!(added, respelled, "another spelling");
    // A hint or error quotes strings that came out of the packed binary and is printed to
    // the user's terminal as it is. None may carry a character that breaks or reorders a line:
    // a raw newline or escape would let the input forge a line of scratchsmith's own output.
    // The unit test checks one input; this checks every one the engine finds.
    //
    // Of the errors, only the `$PLATFORM` one is checked, because it is the one that quotes a
    // search-path entry, an arbitrary `String`. The names of the files here all pass `safe_name`,
    // so only the directory `AppEscape` gives a text that names a real file something to escape. The
    // missing-library text below also quotes paths, built from an arbitrary DT_NEEDED string.
    //
    // `is_control` is the Cc category only. The line and paragraph separators and the
    // bidirectional overrides are not in it, and each one also breaks or reverses a line.
    let resolution = match resolved {
        Ok(resolution) => resolution,
        Err(e) => {
            let msg = format!("{e:#}");
            if msg.starts_with("`$PLATFORM` has no value") {
                assert!(
                    !msg.chars().any(breaks_a_line),
                    "an error carries a character that breaks a line: {msg:?}"
                );
            }
            return Vec::new();
        }
    };
    check_own_name(&resolution, own.as_deref(), musl_arch);
    for hint in &resolution.hints {
        assert!(
            !hint.chars().any(breaks_a_line),
            "a hint carries a character that breaks a line: {hint:?}"
        );
    }
    // The error for an unresolved library quotes each DT_NEEDED string, which is arbitrary here,
    // and the paths it was read as.
    let missing = resolution.missing_for_display();
    assert!(
        !missing.chars().any(breaks_a_line),
        "the missing-library text carries a character that breaks a line: {missing:?}"
    );
    // The warnings name each library with its directory, and for musl a search entry as musl reads it.
    // Without an `$ORIGIN` in the search path of some object, musl reads none in another way.
    for warning in &resolution.arch_warnings {
        assert!(
            !warning.chars().any(breaks_a_line),
            "a warning carries a character that breaks a line: {warning:?}"
        );
        assert!(
            !warning.contains(OLD_ORDER) || beside.is_some(),
            "no file lies outside the root: {warning:?}"
        );
        assert!(
            !warning.contains("through `$ORIGIN`") || has_token,
            "no search path holds a token: {warning:?}"
        );
    }
    // The musl walk's note quotes a search path string out of the binary.
    if scn.musl {
        for note in &resolution.notes {
            assert!(
                !note.chars().any(breaks_a_line),
                "a note carries a character that breaks a line: {note:?}"
            );
        }
    }
    let warnings = resolution.arch_warnings.into_iter();
    warnings.map(String::from).collect()
}

// The binary needs a library from the second folder of its search path, and then one that both folders
// hold. After the first one, the resolver has the names in both. `check` compares the walks.
fn check_two_folders(musl: bool, machine: u16) {
    let lib = |name: &str, dir| Lib {
        name: name.into(),
        dir,
        facts: Facts {
            is_64: true,
            machine,
            ..Facts::default()
        },
        unreadable: false,
        non_elf: false,
        no_facts: false,
    };
    let warnings = check(Scenario {
        root: Facts {
            needed: vec!["liba.so".into(), "libb.so".into()],
            runpath_lists: vec![vec![
                Entry::Dir(LibDir::AppLibs),
                Entry::Dir(LibDir::OptSys),
            ]],
            is_64: true,
            machine,
            ..Facts::default()
        },
        libs: vec![
            lib("liba.so", LibDir::OptSys),
            lib("libb.so", LibDir::AppLibs),
            lib("libb.so", LibDir::OptSys),
        ],
        musl,
        place_interp: true,
        interp_core: Some(false),
        ..Scenario::default()
    });
    assert_eq!(warnings, Vec::<String>::new());
}

// By the rules of the loader, each program misses `libgone.so`, and by those of 2.9.3 none does. The rules
// of 2.9.2 also take the `libb.so` of another byte order, and the warning then names it.
fn check_rules_of_293() {
    let lib = |name: &str, dir, needed: &[&str], machine, big_endian| Lib {
        name: name.into(),
        dir,
        facts: Facts {
            needed: needed.iter().map(ToString::to_string).collect(),
            is_64: true,
            machine,
            big_endian,
            ..Facts::default()
        },
        unreadable: false,
        non_elf: false,
        no_facts: false,
    };
    let kept = |needed: &[&str], entry, include, libs: [Lib; 2]| {
        let mut all = vec![
            lib("libb.so", LibDir::LibGnu, &[], 62, true),
            lib("libb.so", LibDir::UsrLib, &[], 62, false),
            lib("libc.so.6", LibDir::LibGnu, &[], 62, true),
            lib("libc.so.6", LibDir::UsrLib, &[], 62, false),
        ];
        all.extend(libs);
        let warnings = check(Scenario {
            root: Facts {
                needed: needed.iter().map(ToString::to_string).collect(),
                runpath_lists: vec![vec![entry]],
                is_64: true,
                machine: 62,
                ..Facts::default()
            },
            libs: all,
            place_interp: true,
            interp_core: Some(false),
            // The first of `libs`.
            bare_names: Vec::from_iter(include),
            ..Scenario::default()
        });
        let kept = warnings
            .iter()
            .find(|w| w.contains("So Scratchsmith keeps"));
        let kept = kept.unwrap_or_else(|| panic!("no warning on the older rules: {warnings:?}"));
        assert!(!kept.contains("libb.so"), "{kept}");
        kept.clone()
    };
    // An `--include` library of another CPU, in a directory that only the cache finds.
    let include = BareName {
        lib: 130, // 130 % 6 == 4
        entry: None,
    };
    let libs = [
        lib("liba.so", LibDir::AppColon, &[], 183, false),
        lib("liba.so", LibDir::UsrLib, &["libgone.so"], 62, false),
    ];
    let entry = Entry::Dir(LibDir::AppColon);
    let misfit = kept(&["libb.so"], entry, Some(include), libs);
    assert!(misfit.contains("/app/x:y/liba.so"), "{misfit}");
    // The `$LIB` of the first `libc.so.6`, which the loader skips.
    let libs = [
        lib("liba.so", LibDir::Lib, &["libgone.so"], 62, false),
        lib("liba.so", LibDir::LibGnu, &[], 62, false),
    ];
    let value = kept(&["liba.so", "libb.so"], Entry::Lib, None, libs);
    assert!(value.contains("`$LIB` read as"), "{value}");
}

// The binary needs a library by a path with more after the file, which no loader opens.
fn check_slashes(musl: bool, dir: u8, end: &str) {
    let facts = || Facts {
        is_64: true,
        machine: 62,
        ..Facts::default()
    };
    let warnings = check(Scenario {
        root: facts(),
        libs: vec![Lib {
            name: "liba.so".into(),
            dir: LibDir::AppLibs,
            facts: facts(),
            unreadable: false,
            non_elf: false,
            no_facts: false,
        }],
        musl,
        place_interp: true,
        interp_core: Some(false),
        origin_names: vec![OriginName {
            dir,
            lib: 0,
            include: false,
        }],
        ..Scenario::default()
    });
    let [warning] = &warnings[..] else {
        panic!("not one warning for the end of a name: {warnings:?}");
    };
    let text = format!("liba.so{end}`, which ends in `{end}` after a file");
    assert!(warning.contains(&text), "{warning}");
}

// The program needs `liba.so`, which each file of `libs` is, in a folder that it searches through `$ORIGIN`.
// With `machine` in the facts of the library, and what it needs.
fn beside(machine: u16, libs: &[(u16, &[&str])], more: Vec<More>) -> Vec<String> {
    let lib = |(machine, needed): &(u16, &[&str])| Lib {
        name: "liba.so".into(),
        dir: LibDir::AppLibs,
        facts: Facts {
            needed: needed.iter().map(ToString::to_string).collect(),
            is_64: true,
            machine: *machine,
            ..Facts::default()
        },
        unreadable: false,
        non_elf: false,
        no_facts: false,
    };
    check(Scenario {
        root: Facts {
            needed: vec!["liba.so".into()],
            runpath_lists: vec![vec![Entry::OriginLibs]],
            is_64: true,
            machine,
            ..Facts::default()
        },
        libs: libs.iter().map(lib).collect(),
        musl: true,
        place_interp: true,
        interp_core: Some(false),
        more,
        ..Scenario::default()
    })
}

// A library of another machine gives a warning that names its place, so it shows which file the walk took.
fn check_beside() {
    let taken = |libs: &[(u16, &[&str])], stay| {
        let warnings = beside(62, libs, vec![More::Beside(stay)]);
        <[String; 1]>::try_from(warnings).expect("one warning")
    };
    // Beside the program, then under the root, where only the older releases looked first.
    for stay in [0, 1] {
        let [misfit] = taken(&[(183, &[])], stay);
        assert_eq!(misfit.contains("/root/"), stay == 1, "{misfit}");
    }
    // Only the copy under the root has all that it needs.
    let [old] = taken(&[(62, &["libgone.so"]), (62, &[])], 2);
    assert!(old.contains(OLD_ORDER), "{old}");
}

// `check` compares the walk with the files. Only the arm64 loader refuses the library.
fn check_musl_fault() {
    for file in [0, 1] {
        beside(183, &[(183, &[])], vec![More::MuslFault(file)]);
    }
    let warnings = beside(62, &[(183, &[])], vec![More::MuslFault(1)]);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
}

// The loader takes the copy of the folder that `ld.so.conf` names.
fn check_ld_conf() {
    let lib = |dir| Lib {
        name: "liba.so".into(),
        dir,
        facts: Facts {
            is_64: true,
            machine: 62,
            ..Facts::default()
        },
        unreadable: false,
        non_elf: false,
        no_facts: false,
    };
    let warnings = check(Scenario {
        root: Facts {
            needed: vec!["liba.so".into()],
            is_64: true,
            machine: 62,
            ..Facts::default()
        },
        libs: vec![lib(LibDir::UsrLib), lib(LibDir::OptSys)],
        // `include ld.so.conf.d/[a]*`, and `/opt/sys` on the next line.
        more: vec![More::LdConf(vec![1, 6, 11, 16, 12, 9, 0, 2])],
        ..Scenario::default()
    });
    let [warning] = &warnings[..] else {
        panic!("not one warning about ld.so.conf: {warnings:?}");
    };
    assert!(warning.contains("liba.so from /opt/sys"), "{warning}");
}

// The folder that gives `libm.so` in place of one of another CPU has a `libv.so` too. The program has one
// that ldconfig caches only by its link, in a folder whose name holds a ':'.
fn check_ld_conf_keeps_picks() {
    let lib = |name: &str, dir, machine, soname: Option<&str>| Lib {
        name: name.into(),
        dir,
        facts: Facts {
            soname: soname.map(String::from),
            is_64: true,
            machine,
            ..Facts::default()
        },
        unreadable: false,
        non_elf: false,
        no_facts: false,
    };
    for included in [false, true] {
        let (needed, includes) = if included {
            (vec!["libv.so"], vec!["libm.so".into()])
        } else {
            (vec!["libv.so", "libm.so"], vec![])
        };
        let warnings = check(Scenario {
            root: Facts {
                needed: needed.into_iter().map(String::from).collect(),
                runpath_lists: vec![vec![Entry::Dir(LibDir::AppColon)]],
                is_64: true,
                machine: 62,
                ..Facts::default()
            },
            libs: vec![
                lib("libv.so.1", LibDir::AppColon, 62, Some("libv.so.1")),
                lib("libv.so", LibDir::OptSys, 62, None),
                lib("libm.so", LibDir::OptSys, 62, None),
                lib("libm.so", LibDir::UsrLib, 183, None),
            ],
            links: vec![Link {
                dir: LibDir::AppColon,
                name: "libv.so".into(),
                value: "libv.so.1".into(),
            }],
            includes,
            // `/opt/sys`
            more: vec![More::LdConf(vec![2])],
            ..Scenario::default()
        });
        let [warning] = &warnings[..] else {
            panic!("not one warning about ld.so.conf: {warnings:?}");
        };
        assert!(warning.contains("libv.so from /opt/sys"), "{warning}");
    }
}

// Random input rarely gets to these warnings, so check that a plain case does.
fn before_the_first_run() {
    check_ld_conf();
    check_ld_conf_keeps_picks();
    check_beside();
    check_musl_fault();
    // `$ORIGIN/libs/`, which only glibc's loader expands, and the library's own path.
    for (musl, dir) in [(false, 129), (false, 192), (true, 192)] {
        check_slashes(musl, dir, "/");
        check_slashes(musl, dir + 4, "/.");
    }
    check_two_folders(false, 62);
    check_two_folders(true, 62);
    check_two_folders(true, 183);
    check_rules_of_293();
    let case = |musl, dir, entry, machine| Scenario {
        musl,
        place_interp: true,
        interp_core: Some(false),
        at_top: true,
        libs: vec![Lib {
            name: "liba.so".into(),
            dir,
            facts: Facts {
                is_64: true,
                machine,
                ..Facts::default()
            },
            unreadable: false,
            non_elf: false,
            no_facts: false,
        }],
        bare_names: vec![BareName {
            lib: 0,
            entry: Some(entry),
        }],
        ..Scenario::default()
    };
    // The loader reads `$ORIGIN` as empty.
    let [misread] = &check(case(true, LibDir::Top, Entry::Origin, 62))[..] else {
        panic!("not one warning for `$ORIGIN`");
    };
    assert!(misread.contains("through `$ORIGIN`"), "{misread}");
    // A library of another architecture, in a directory with an escape in its name.
    for musl in [false, true] {
        let entry = Entry::Dir(LibDir::AppEscape);
        let [misfit] = &check(case(musl, LibDir::AppEscape, entry, 183))[..] else {
            panic!("not one warning for the architecture");
        };
        assert!(misfit.contains("resolved to"), "{misfit}");
    }
    // The loader skips the first copy, and the second one lacks a library.
    let mut kept = case(false, LibDir::AppEscape, Entry::Empty, 62);
    kept.bare_names[0].entry = None;
    (kept.root.is_64, kept.root.machine) = (true, 62);
    kept.root.runpath_lists = vec![vec![
        Entry::Dir(LibDir::AppEscape),
        Entry::Dir(LibDir::OptSys),
    ]];
    kept.libs[0].facts.big_endian = true;
    kept.libs.push(Lib {
        name: "liba.so".into(),
        dir: LibDir::OptSys,
        facts: Facts {
            needed: vec!["libgone.so".into()],
            is_64: true,
            machine: 62,
            ..Facts::default()
        },
        unreadable: false,
        non_elf: false,
        no_facts: false,
    });
    let [misfit, kept] = &check(kept)[..] else {
        panic!("not two warnings for the copy that the loader skips");
    };
    assert!(misfit.contains("a big-endian 64-bit"), "{misfit}");
    assert!(kept.contains("which the loader skips"), "{kept}");
}

fuzz_target!(init: before_the_first_run(), |scn: Scenario| {
    check(scn);
});
