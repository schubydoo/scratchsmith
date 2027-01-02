//! The walk of a binary's libraries by the rules of glibc's loader, `ld.so`, and the check whether
//! ldconfig would cache a library (`cache_miss`). How a search path entry becomes a directory is in
//! `src/resolver.rs` (`SearchPath`).
//!
//! A bare name is searched in `DT_RPATH` (the object's own, then its ancestors' — RPATH is
//! transitive, and all of it is ignored when the object also declares RUNPATH), then in the object's
//! own `DT_RUNPATH`, then in the sysroot default dirs. A `DT_NEEDED` name that a loaded library answers
//! to is not searched. The program's own `DT_SONAME` counts only after the search (`OwnName`). After all
//! split entries miss, a string that holds ':' is also tried whole as one directory, before the default
//! dirs, or after them if a later string of the same object replaces it or the root is an image's. ld.so
//! finds a library there only through the image's ld.so.cache, so `find_cached` asks for a `DT_NEEDED`
//! name what ldconfig would cache. An `--include` file there counts as in 1.x. Some entries that ld.so
//! does not search count too (`GapKind`), for an image's root after the default dirs. In a needed name
//! with a slash, only a leading `$ORIGIN/` is expanded, when no file has the name as written.
//!
//! The folders of a root's `/etc/ld.so.conf` come where the loader has them for the root of an image: before
//! the default dirs. For a `--sysroot` directory they come last, and only if a library is missing without
//! them, until 3.0 (`Sysroot::complete`).

use super::ld_conf::{in_image, shown, Copies, MISSES_SHOWN};
#[cfg(test)]
use super::tests;
use super::{advice_on, held_image, the_root};
use super::{
    arch_fits, at_origin, build_include_hint, canonical_in, cpu_copy_hints, cpu_copy_note,
    cut_for_display, dirs_for_display, exists_in, expand_tokens, expanded_names, find_fitting,
    find_lib, float_effect, from_build, hwcaps_hints, hwcaps_loads, hwcaps_note, is_bare, is_dso,
    is_host, keep_new, last_list, lib_values, load_interpreter, loaded_at_start, loader_takes,
    mismatch, names_platform, names_token, note_slashes, push_unique, real_in,
    refuse_unless_library, refuse_unless_regular, remember_links, search_entries, surely_lacks,
    walk_real, DepEdge, ElfInfo, Entries, Expand, Folders, Gap, GapKind, GapLib, Hit, HwcapsAt,
    ImageLooks, Line, Lines, LinkInfoSource, Order, Origin, OtherCopies, Resolution, ResolvedLib,
    RpathLink, RpathView, SearchDir, SearchPath, Seen, Sysroot, WalkItem, Way, Which, GLIBC_HWCAPS,
    HWCAPS_COPY, LD_CONF, PATH_MAX, REFUSED_LIBRARY,
};
use crate::display::{escape_for_display, printable, printable_all};
use crate::ldcache::cached_name;
use anyhow::{bail, Result};
use std::cell::{Cell, OnceCell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

// What a file under a `--sysroot` root may lead to outside it. The root is untrusted. So a library whose
// real file is under it, found through a link outside, takes a file outside the root only from a folder
// that the program, or a library whose real file is outside, searches or names in a needed path. The
// folder of an `--include` path that is relative or starts with `$ORIGIN/` counts too, because the user
// names it.
#[derive(Clone, Default)]
pub(super) struct Outside {
    // Those folders, by their real path.
    folders: HashSet<PathBuf>,
    // The files that the walk did not take.
    refused: Vec<Refused>,
}

struct Passed {
    refused: Refused,
    // The real path of the refused file.
    real: PathBuf,
    // The file that the walk took.
    copy: PathBuf,
}

impl Passed {
    fn warning(&self, root: &Path, program: &Path) -> String {
        self.refused.hint(root, program, Some(&self.copy))
    }
}

// What a line about a refused file is about.
fn outside_the_root(root: &Path) -> &'static str {
    match held_image(root) {
        Some(_) => "a file outside the --sysroot-image root",
        None => "a file outside the --sysroot root",
    }
}

// The most warnings of one walk for a refused file (`GlibcWalk::passed`), as `OTHER_LOADS_MAX`, and the
// most names or copies in `kept_warning`.
pub(super) const PASSED_SHOWN: usize = 16;

#[derive(Clone)]
struct Refused {
    // The object that needs `soname`, by its real path.
    from: PathBuf,
    soname: String,
    at: PathBuf,
    folder: PathBuf,
}

impl Refused {
    // For a name that the walk did not find, or found only as `copy`.
    fn hint(&self, root: &Path, program: &Path, copy: Option<&Path>) -> String {
        let name = escape_for_display(&self.soname);
        let copied = copy.unwrap_or(&self.from);
        let [from, at, copied, program] = printable_all([&self.from, &self.at, copied, program]);
        let (taken, or) = match copy.map(|_| &copied) {
            Some(copy) => (
                format!(" Scratchsmith takes {copy} instead."),
                format!("put it in the place of {copy}"),
            ),
            None => (
                String::new(),
                format!("copy it into a directory in the root that {copied} searches"),
            ),
        };
        let text = format!(
            "{from} needs `{name}`, and its own search path leads to {at}, outside {}.{taken} A \
             library in the root can take a file outside it only from a directory that {program} or \
             another file outside the root searches or names in a path. If you want that file, add \
             its directory to the RUNPATH of {program} as a path from `$ORIGIN`, or {or}.",
            the_root(root)
        );
        advice_on(&self.from, text)
    }
}

impl Outside {
    // Whether the object `owner` can name a file outside the root that nobody else named. Under its
    // `origin_dir` in the root, every path stays in the root.
    fn guards(root: &Path, owner: &Path, origin_dir: &Path) -> bool {
        !is_host(root) && owner.starts_with(root) && !origin_dir.starts_with(root)
    }

    // The folder outside the root in which `at` may not be taken, for a file that the object `owner`
    // names through its `origin_dir`. `None` if the walk may take it, or if there is no such file.
    pub(super) fn refuses(
        &self,
        root: &Path,
        owner: &Path,
        origin_dir: &Path,
        at: &Path,
    ) -> Option<PathBuf> {
        if !Self::guards(root, owner, origin_dir) || real_in(root, at)?.starts_with(root) {
            return None;
        }
        let folder = canonical_in(root, at.parent()?)?;
        (!self.folders.contains(&folder)).then_some(folder)
    }

    // Whether the walk may read the directory `dir`, which `owner` names in the same way.
    fn opens(&self, root: &Path, owner: &Path, origin_dir: &Path, dir: &Path) -> bool {
        !Self::guards(root, owner, origin_dir)
            || canonical_in(root, dir)
                .is_some_and(|dir| dir.starts_with(root) || self.folders.contains(&dir))
    }

    // Whether a walk that starts with `folders` can take a file that this one refused: an object that
    // came later searches its folder.
    fn grew(&self) -> bool {
        self.refused
            .iter()
            .any(|refused| self.folders.contains(&refused.folder))
    }
}

// What the root of a glibc walk finds in the process: nothing for a program, and for a library that
// one opens after its start what that program loaded.
#[derive(Clone, Default)]
pub(super) struct LoadedAtStart {
    // As in `GlibcWalk`.
    pub(super) loaded: HashMap<String, PathBuf>,
    // The RPATH that the root inherits.
    pub(super) inherited: RpathView<SearchPath>,
    // As in `Outside`.
    pub(super) folders: HashSet<PathBuf>,
    pub(super) own_name: OwnName,
    // Files that the image gets in another way, so the walk does not take them.
    pub(super) staged: HashSet<PathBuf>,
    // As in `GlibcWalk`.
    pub(super) by_misfit: HashSet<String>,
}

// Whether the DT_SONAME of the root answers a need. glibc has loaded the root before what it needs, so
// there it always does, unless the program has loaded another object with that name before.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum OwnName {
    #[default]
    Unused,
    // If no search finds the name. The image keeps a copy that a search finds, as before 2.7.6.
    Fallback,
    // As glibc does. But if a search finds the root too, that path counts, as before 2.7.6.
    First,
}

// `walk_from` for a glibc binary. `root_info.needed` already holds the --include entries after its
// first `declared_needed` names. Returns also what a library finds that the root opens later, if there
// is no --include.
pub(super) fn walk_glibc(
    root: (&Path, &ElfInfo, usize),
    (keeps_host_dir, quiet, order): (bool, bool, Order),
    sysroot: &Sysroot,
    build_includes: &[(String, PathBuf)],
    start: &LoadedAtStart,
    source: &dyn LinkInfoSource,
) -> Result<(Resolution, LoadedAtStart)> {
    let _links = remember_links(sysroot.root.path());
    let walk = |rules, why: &str, conf| {
        let how = How {
            keeps_host_dir,
            quiet,
            order,
            rules,
            why,
            conf,
            round: WhichRound::First,
        };
        walk_rounds(root, how, sysroot, build_includes, start.clone(), source)
    };
    let found_all = |round: &Round| {
        let walked = round.walked.as_ref();
        walked.is_ok_and(|(resolution, _)| resolution.missing.is_empty())
    };
    // 2.9.3 gave its report also with a library missing, and not an error.
    let reports_again = |rules, first: &Round, again: &Round| {
        rules == Rules::Of293 && first.walked.is_err() && again.walked.is_ok()
    };
    let conf = match sysroot.root.image() {
        Some(_) => Some(Conf::First),
        None => sysroot.in_ld_conf.then_some(Conf::Last),
    };
    let mut round = walk(Rules::Loader, "", conf)?;
    // A program that one of these releases could pack must pack within 2.x (COMPATIBILITY.md).
    let mut differs = round.differs;
    let mut why = None;
    for rules in [Rules::Of293, Rules::Of292, Rules::Of276] {
        if !differs.from(rules) || found_all(&round) {
            continue;
        }
        let why = why.get_or_insert_with(|| not_all_found(&round.walked, root.0));
        if !quiet {
            crate::verbose::line(|| {
                "a library is missing or refused, so walk again by the rules of an older release"
                    .to_owned()
            });
        }
        let again = walk(rules, why, conf)?;
        differs = differs.or(again.differs);
        if found_all(&again) || reports_again(rules, &round, &again) {
            round = again;
        }
    }
    for line in round.lines {
        crate::verbose::line(|| line);
    }
    round.walked
}

// Why a walk of `program` does not count, for `kept_warning`.
pub(super) fn not_all_found<T>(walked: &Result<(Resolution, T)>, program: &Path) -> String {
    let program = printable(program);
    match walked {
        Ok((resolution, _)) => {
            let missing = resolution.missing.iter();
            let names = missing.map(|name| format!("`{}`", escape_for_display(name)));
            let names = first_few(names.take(PASSED_SHOWN), resolution.missing.len());
            format!("{program} misses {names}")
        }
        Err(error) => {
            let error = format!("{error:#}");
            let error = error.trim_end_matches('.');
            format!("Scratchsmith refuses a file for {program} ({error})")
        }
    }
}

// The `shown` ones of `count` items, with how many more there are.
fn first_few(shown: impl IntoIterator<Item = String>, count: usize) -> String {
    let shown: Vec<_> = shown.into_iter().collect();
    match count.saturating_sub(shown.len()) {
        0 => shown.join(", "),
        more => format!("{} and {more} more", shown.join(", ")),
    }
}

// The rounds of `walk_glibc`, until one trusts from its start each folder that it finds. A crafted chain
// can open one folder a round, so its time grows with the square of its length. `Memo` makes a round
// cheap, and that is enough: each level needs its own folder outside the root that the walk refuses first,
// and no real program has more than a few.
fn walk_rounds(
    root: (&Path, &ElfInfo, usize),
    how: How,
    sysroot: &Sysroot,
    build_includes: &[(String, PathBuf)],
    mut start: LoadedAtStart,
    source: &dyn LinkInfoSource,
) -> Result<Round> {
    let memo = RefCell::default();
    let (mut how, mut differs) = (how, Differs::default());
    loop {
        let includes = build_includes.to_vec();
        let mut round = walk_glibc_once(root, how, sysroot, includes, start.clone(), source)?;
        // A search that the memo answers does not tell it.
        differs = differs.or(round.differs);
        round.differs = differs;
        // The walk went on from each file that it had refused too early, so it knows the folders, and a
        // second round in the loader's order is normally the last. Each round adds a folder that exists,
        // so this ends. Only the last one counts, so those after the second only look for folders.
        if round.outside.grew() {
            start.folders = round.outside.folders;
            how.round = match how.round {
                WhichRound::First => WhichRound::Full(&memo),
                _ => WhichRound::Scout(&memo),
            };
        } else if how.scouts() {
            how.round = WhichRound::Full(&memo);
        } else {
            return Ok(round);
        }
    }
}

// How to walk a glibc program.
#[derive(Clone, Copy)]
struct How<'a> {
    // As in `StartFile`.
    keeps_host_dir: bool,
    quiet: bool,
    order: Order,
    rules: Rules,
    // Why the walk by the rules of the loader does not count, if `rules` are others.
    why: &'a str,
    // Where the walk looks in the folders of the root's `ld.so.conf`, if it does.
    conf: Option<Conf>,
    round: WhichRound<'a>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Conf {
    // As the loader does: before the default dirs. What only Scratchsmith searches comes after both.
    First,
    Last,
}

// What the search takes in its place although glibc's loader does not. Each one adds to the one before.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Rules {
    Loader,
    // An `--include` library of another CPU, byte order or ARM float type in a directory that only the
    // cache finds, and the `$LIB` of a libc of another byte order or ARM float type.
    Of293,
    // A copy of another byte order or ARM float type, or one of another CPU that only the cache finds.
    Of292,
    // A `GapKind::ThroughFile` entry.
    Of276,
}

// Whether a walk by older rules can take something else, because a search passed over what they take.
#[derive(Clone, Copy, Default)]
struct Differs {
    of_293: bool,
    of_292: bool,
    of_276: bool,
}

impl Differs {
    fn start(of_293: bool) -> Self {
        Self {
            of_293,
            ..Self::default()
        }
    }

    fn from(self, rules: Rules) -> bool {
        match rules {
            Rules::Loader => false,
            Rules::Of293 => self.of_293,
            Rules::Of292 => self.of_292,
            Rules::Of276 => self.of_276,
        }
    }

    fn or(self, other: Self) -> Self {
        Self {
            of_293: self.of_293 || other.of_293,
            of_292: self.of_292 || other.of_292,
            of_276: self.of_276 || other.of_276,
        }
    }
}

#[derive(Clone, Copy)]
enum WhichRound<'a> {
    First,
    Full(&'a RefCell<Memo>),
    // Only the folders of the round count: it makes no edge, note or warning.
    Scout(&'a RefCell<Memo>),
}

impl<'a> How<'a> {
    fn scouts(&self) -> bool {
        matches!(self.round, WhichRound::Scout(_))
    }

    fn memo(&self) -> Option<&'a RefCell<Memo>> {
        match self.round {
            WhichRound::First => None,
            WhichRound::Full(memo) | WhichRound::Scout(memo) => Some(memo),
        }
    }
}

// What the rounds after the first one have in common: each has the same objects, and each search finds
// the same file unless the walk has come to trust a folder that it refused.
#[derive(Default)]
struct Memo {
    objects: HashMap<ObjectKey, std::rc::Rc<GlibcObject>>,
    // By the object, which `objects` keeps, and the index of the name.
    picks: HashMap<(*const GlibcObject, usize), (Pick, Option<Hit>)>,
    // Each file that passed `refuse_and_pin`, with its `declared`.
    children: HashMap<(PathBuf, bool), Option<ElfInfo>>,
}

// The real path of an object, the path that the walk found it at, the RPATH that it inherits, and
// `declared` and `loaded` of its `WalkItem`.
type ObjectKey = (
    PathBuf,
    PathBuf,
    Option<*const RpathLink<SearchPath>>,
    usize,
    bool,
);

// One round of `walk_glibc`.
struct Round {
    // The inner error is of the walk itself: a round that refused a file can meet another one that fails.
    walked: Result<(Resolution, LoadedAtStart)>,
    outside: Outside,
    differs: Differs,
    // The `--verbose` lines under a `--sysroot` root, where only one round prints.
    lines: Vec<String>,
}

// The `$LIB` values by `rules`. If 2.9.3 read `$LIB` in another way, also a text for `kept_warning`.
fn libs_by(
    rules: Rules,
    sysroot: &Sysroot,
    root_info: &ElfInfo,
    source: &dyn LinkInfoSource,
) -> (Vec<String>, Option<String>) {
    let [new, old] = [false, true].map(|old| lib_values(sysroot, root_info, source, old));
    let other = (new != old).then(|| {
        let [old, new] = [&old, &new].map(|libs| escape_for_display(&libs[0]));
        format!("`$LIB` read as {old} (the loader reads it as {new})")
    });
    (if rules >= Rules::Of293 { old } else { new }, other)
}

fn walk_glibc_once(
    (root_path, root_info, declared_needed): (&Path, &ElfInfo, usize),
    how: How,
    sysroot: &Sysroot,
    build_includes: Vec<(String, PathBuf)>,
    LoadedAtStart {
        mut loaded,
        inherited,
        folders,
        own_name,
        staged,
        by_misfit,
    }: LoadedAtStart,
    source: &dyn LinkInfoSource,
) -> Result<Round> {
    #[cfg(test)]
    tests::ROUNDS.set(tests::ROUNDS.get() + 1);
    let (libs, other_lib) = libs_by(how.rules, sysroot, root_info, source);
    // The first round prints these lines.
    let loader_told = how.quiet || how.memo().is_some() || how.rules != Rules::Loader;

    let mut resolution = Resolution {
        sysroot: sysroot.root.clone(),
        build_includes,
        ..Resolution::default()
    };

    // Each name a loaded object answers to, with its real file. The first object loaded wins.
    // The loader answers to its own name and its DT_SONAME.
    // The loader is named by PT_INTERP, not DT_NEEDED, so resolve it separately.
    // Keep the verbatim PT_INTERP path (where it must live) alongside the real file.
    if let Some(interp) = &root_info.interpreter {
        if let Some((loader, info)) = load_interpreter(
            &mut resolution,
            sysroot,
            interp,
            root_path,
            source,
            loader_told,
        )? {
            let own = root_info
                .loader_calls_itself()
                .unwrap_or(OsStr::new(interp));
            // A name that is not UTF-8 equals no needed name.
            if let Some(own) = own.to_str() {
                loaded.insert(own.to_owned(), loader.clone());
            }
            if let Some(name) = info.soname {
                loaded.entry(name).or_insert(loader);
            }
        }
    }
    let own_name = match &root_info.soname {
        Some(name) if !loaded.contains_key(name) => own_name,
        _ => OwnName::Unused,
    };
    // Breadth-first walk. Each item carries the RPATH state it inherits (`RpathView`).
    let mut walk = GlibcWalk {
        sysroot,
        source,
        root_path,
        how,
        root_info,
        libs: &libs,
        resolution,
        visited: staged.into_iter().chain([root_path.into()]).collect(),
        taken: HashSet::new(),
        loaded,
        own_name,
        queue: VecDeque::new(),
        gaps: Vec::new(),
        cpu_notes: Vec::new(),
        hwcaps_notes: Vec::new(),
        misfits: Vec::new(),
        kept: Vec::new(),
        kept_all: HashSet::new(),
        said: Said::default(),
        by_misfit,
        differs: Cell::new(Differs::start(other_lib.is_some())),
        other_lib,
        outside: Outside {
            folders,
            refused: Vec::new(),
        },
        told: HashSet::new(),
        waiting: Vec::new(),
        passed: Vec::new(),
        held: None,
        lines: RefCell::default(),
        named: RefCell::default(),
        default_dirs: OnceCell::new(),
    };
    walk.log_dirs();
    let walked = walk.program(WalkItem {
        obj_path: root_path.to_path_buf(),
        found_at: root_path.to_path_buf(),
        obj: root_info.clone(),
        inherited,
        declared: declared_needed,
        loaded: true,
    });
    let outside = std::mem::take(&mut walk.outside);
    let (differs, lines) = (walk.differs.get(), walk.lines.take());
    let walked = walk.held.take().map_or(walked, Err);
    let walked = walked.map(|inherited| {
        let at_start = LoadedAtStart {
            loaded: std::mem::take(&mut walk.loaded),
            inherited,
            folders: outside.folders.clone(),
            own_name: OwnName::Unused,
            staged: HashSet::new(),
            by_misfit: std::mem::take(&mut walk.by_misfit),
        };
        (walk.finish(), at_start)
    });
    Ok(Round {
        walked,
        outside,
        differs,
        lines,
    })
}

// The most directories that a `--verbose` line shows.
const SHOWN_DIRS: usize = 64;

// What the walk has said, so that more objects with the same need cost nothing.
#[derive(Default)]
struct Said {
    // Each library that the root's loader takes from a folder of `ld.so.conf`, and the walk from another.
    picks: Lines,
    // Why the loader takes no copy of a missing name from these folders.
    misses: Lines,
    // The notes and the hints about the glibc-hwcaps copies there.
    hwcaps_notes: Lines,
    hwcaps_hints: Lines,
    // The text of each hint.
    hints: Seen,
}

// The glibc walk: what it reads against, and what it has found so far.
struct GlibcWalk<'a> {
    sysroot: &'a Sysroot,
    source: &'a dyn LinkInfoSource,
    root_path: &'a Path,
    how: How<'a>,
    root_info: &'a ElfInfo,
    // The `$LIB` values (see `lib_values`).
    libs: &'a [String],
    resolution: Resolution,
    // The files that the walk need not take again: with `Order::AsLoaded`, what the program loads
    // at its start and what the `--include` being walked has led to.
    visited: HashSet<PathBuf>,
    // Every file in `resolution.libs`.
    taken: HashSet<PathBuf>,
    // Each name a loaded object answers to, with its real file. The first object loaded wins. It
    // holds the names of the loader too, and with `Order::Merged` only those of what the program
    // loads at its start.
    loaded: HashMap<String, PathBuf>,
    // `Unused` too if `loaded` held the DT_SONAME of the root from the start.
    own_name: OwnName,
    queue: VecDeque<WalkItem<RpathView<SearchPath>>>,
    // Each entry that ld.so does not search, with the sonames found only through it, in the
    // order they were found, and why ldconfig would not cache one. One note per entry
    // (decision-019: no behavior change).
    gaps: Vec<(Gap, Vec<GapLib>)>,
    // A library that ships while ld.so loads another copy on some Intel CPUs (decision-018).
    cpu_notes: Vec<Line>,
    // A library that ships as its baseline build while ld.so loads a glibc-hwcaps copy on a
    // newer CPU (decision-036).
    hwcaps_notes: Vec<Line>,
    // In the order the walk found them.
    misfits: Vec<GlibcMisfit>,
    // The first copies that the rules of an older release keep, for `kept_warning`, and the name and path
    // of each.
    kept: Vec<String>,
    kept_all: HashSet<(String, PathBuf)>,
    said: Said,
    // See `note_conf_pick`.
    by_misfit: HashSet<String>,
    // For `kept_warning`, if 2.9.3 read `$LIB` in another way.
    other_lib: Option<String>,
    outside: Outside,
    // The refused files that a `--verbose` line named.
    told: HashSet<PathBuf>,
    // Each search that refused a file outside the root: the object, the index of the name, and the
    // folders. It goes again if the walk comes to trust one of them (`drain`).
    waiting: Vec<(std::rc::Rc<GlibcObject>, usize, Vec<PathBuf>)>,
    // Each refused file whose name another file answers. Each file and name once.
    passed: Vec<Passed>,
    // The first error after a refused file (see `hold`).
    held: Option<anyhow::Error>,
    // As in `Round`.
    differs: Cell<Differs>,
    lines: RefCell<Vec<String>>,
    // The folders of the needed names with a slash.
    named: RefCell<Folders>,
    // The default directories: for a `--sysroot` root those that exist, each with its `known_real`, and
    // for the host all of them, with `None`.
    default_dirs: OnceCell<Vec<(PathBuf, Option<std::rc::Rc<Path>>)>>,
}

// A library of another arch, byte order or ARM float type, with its warning less the effect, which waits
// for the whole walk: a plugin can lead to a library before the program's own needs do.
struct GlibcMisfit {
    real: PathBuf,
    // Of the `Mismatch`.
    about: &'static str,
    float: bool,
    found: String,
    advice: String,
}

// One glibc object off the walk's queue, with the dirs it searches for its names.
pub(super) struct GlibcObject {
    obj_path: PathBuf,
    obj: ElfInfo,
    declared: usize,
    // As in `WalkItem`.
    loaded: bool,
    // False when the object declares RUNPATH, so it searches no RPATH (see `search_list`).
    searches_rpath: bool,
    // The RPATH view it inherits from its ancestors.
    inherited: RpathView<SearchPath>,
    // The directory `$ORIGIN` names for it.
    origin_dir: PathBuf,
    runpath: SearchPath,
    // The RPATH view its children inherit.
    for_children: RpathView<SearchPath>,
    // What it adds to `Outside::folders`.
    folders: OnceCell<Vec<PathBuf>>,
}

impl GlibcObject {
    fn obj_dir(&self) -> &Path {
        self.obj_path.parent().unwrap_or(Path::new("/"))
    }

    // The lists it searches before the default dirs, in order: RPATH (own, then ancestors' —
    // transitive), then RUNPATH (this object only). LD_LIBRARY_PATH is deliberately omitted, and so
    // is the host's /etc/ld.so.cache: resolution never trusts the host's loader state.
    fn lists(&self) -> impl Iterator<Item = &SearchPath> {
        let rpaths = self.searches_rpath.then(|| self.for_children.lists());
        rpaths.into_iter().flatten().chain([&self.runpath])
    }

    // The split entries of `lists`. The whole-string fallbacks come after them, in the same order.
    pub(super) fn dirs<'a>(&'a self, by: Expand<'a>) -> impl Iterator<Item = SearchDir<'a>> {
        self.lists()
            .flat_map(move |list| list.dirs(&list.last, by, false))
    }

    // Those of the lists that ld.so does not use, because they are not the last one of their file.
    fn earlier_dirs<'a>(&'a self, by: Expand<'a>) -> impl Iterator<Item = SearchDir<'a>> {
        let dirs = self
            .lists()
            .flat_map(move |list| list.dirs(&list.earlier, by, false));
        dirs.map(|dir| SearchDir {
            gap: dir.gap.or(Some(GapKind::EarlierList)),
            ..dir
        })
    }

    // The entries of all the lists again, each expanded as `GapKind::Twice` says.
    fn twice_dirs<'a>(&'a self, by: Expand<'a>) -> impl Iterator<Item = SearchDir<'a>> {
        let lists = self.lists().filter(move |list| list.nests_tokens(by));
        lists.flat_map(move |list| {
            let entries = [&list.last, &list.earlier].into_iter();
            entries.flat_map(move |entries| list.dirs(entries, by, true))
        })
    }

    // The whole-string fallback that `whole` picks of each list.
    fn whole_dirs<'a>(
        &'a self,
        whole: fn(&SearchPath) -> &Entries,
        by: Expand<'a>,
    ) -> impl Iterator<Item = (&'a SearchPath, PathBuf)> + 'a {
        let lists = self.lists();
        lists.flat_map(move |list| list.whole_dirs(whole(list), by, false))
    }

    // As `twice_dirs`, for the whole strings.
    fn twice_whole_dirs<'a>(
        &'a self,
        by: Expand<'a>,
    ) -> impl Iterator<Item = (&'a SearchPath, PathBuf)> + 'a {
        let lists = self.lists().filter(move |list| list.nests_tokens(by));
        lists.flat_map(move |list| {
            let whole = [&list.last_whole, &list.earlier_whole].into_iter();
            whole.flat_map(move |whole| list.whole_dirs(whole, by, true))
        })
    }

    // The directories ld.so searches for this object's bare names, in order: every split
    // entry it searches, then the default dirs. Whole-string dirs load only through the
    // cache, so they are left out.
    fn searched_dirs<'a>(
        &'a self,
        by: Expand<'a>,
        default_dirs: &'a [PathBuf],
    ) -> impl Iterator<Item = PathBuf> + 'a {
        let own = self.dirs(by).filter(|dir| dir.gap.is_none());
        own.map(|dir| dir.path).chain(default_dirs.iter().cloned())
    }

    // Whether a list that ld.so uses names `$PLATFORM`.
    pub(super) fn names_cpu(&self) -> bool {
        let names_cpu = |list: &SearchPath| list.last.joined.as_deref().is_some_and(names_platform);
        self.lists().any(names_cpu)
    }

    // The line for `--verbose`.
    fn describe_search(&self, by: Expand, how: &How, has_conf: bool) -> String {
        const CONF_DIRS: &str = "the dirs of /etc/ld.so.conf";
        let hidden = !self.obj.rpaths.is_empty()
            || self
                .inherited
                .lists()
                .any(|list| list.last.joined.is_some());
        let skipped = if !self.searches_rpath && hidden {
            ", and no RPATH, because it has RUNPATH"
        } else {
            ""
        };
        // In the order of `search`, each with whether it comes after the default dirs, and whether it is a
        // whole string.
        let as_loader = how.conf == Some(Conf::First);
        let through_file =
            |dir: &SearchDir| how.rules < Rules::Of276 && dir.gap == Some(GapKind::ThroughFile);
        let split = |after: bool| {
            let dirs = self.dirs(by).filter(move |dir| !through_file(dir));
            let dirs = dirs.filter(move |dir| (as_loader && dir.gap.is_some()) == after);
            dirs.map(move |dir| (after, false, dir.path))
        };
        let whole = self.whole_dirs(|list| &list.last_whole, by);
        let whole = whole.map(|(_, dir)| (as_loader, true, dir));
        let last = self.dirs(by).filter(through_file);
        let last = last.map(|dir| (true, false, dir.path));
        let mut dirs = split(false).chain(split(true)).chain(whole).chain(last);
        let mut shown = [String::new(), String::new()];
        let mut in_whole = false;
        for (after, whole, dir) in dirs.by_ref().take(SHOWN_DIRS) {
            let shown = &mut shown[usize::from(after)];
            if !shown.is_empty() {
                shown.push_str(if whole == in_whole { ", " } else { ", then " });
            }
            if whole && !in_whole {
                shown.push_str("the whole-string dirs ");
            }
            in_whole = whole;
            shown.push_str(&cut_for_display(&dir));
        }
        if let Some((after, ..)) = dirs.next() {
            let shown = &mut shown[usize::from(after)];
            shown.push_str(if shown.is_empty() {
                "more"
            } else {
                " and more"
            });
        }
        let [before, mut after] = shown;
        let mut default = "the default dirs".to_owned();
        if has_conf && as_loader {
            default = format!("{CONF_DIRS} and {default}");
        } else if has_conf && how.conf == Some(Conf::Last) {
            let then = if after.is_empty() { "" } else { ", then " };
            after = format!("{after}{then}{CONF_DIRS}");
        }
        let dirs = match (before.as_str(), after.as_str()) {
            ("", "") => format!("only {default}"),
            ("", _) => format!("{default}, then {after}"),
            (_, "") => format!("{before} before {default}"),
            _ => format!("{before} before {default}, then {after}"),
        };
        format!("{} searches {dirs}{skipped}", self.obj_path.display())
    }
}

// Where the search for one name of an object landed.
#[derive(Clone, Default)]
struct Pick {
    // The file picked: the object already loaded under the name, else the first copy that
    // fits the binary, else the one that 2.9.2 took (`NotTaken::of_292`).
    found: Option<PathBuf>,
    // With the rules of an older release: the copy that fits, if `found` is another one.
    fitting: Option<PathBuf>,
    // Whether an object already loaded answers to the name, so ld.so does not search.
    matched: bool,
    // Each copy of another arch, byte order or ARM float type that the search passed over.
    skipped: Vec<PathBuf>,
    // Why ldconfig would not cache a copy in a whole-string dir.
    not_cached: Vec<Line>,
    // Each copy outside the root that the search may not take.
    refused: Vec<Refused>,
}

impl<'a> GlibcWalk<'a> {
    fn root(&self) -> &'a Path {
        self.sysroot.root.path()
    }

    fn expand<'w>(&self, which: Which<'w>) -> Expand<'w>
    where
        'a: 'w,
    {
        Expand {
            root: self.root(),
            root_info: self.root_info,
            libs: self.libs,
            which,
        }
    }

    // For the entries in whose directory a search for the bare `soname` finds `found`.
    fn expand_at<'w>(&self, soname: &str, found: &'w Path) -> Expand<'w>
    where
        'a: 'w,
    {
        // `found` itself for the name `.` or an empty one.
        let mut dirs = found.ancestors().take(2);
        let dir = dirs.find(|dir| dir.join(soname) == found);
        self.expand(Which::At(dir.unwrap_or(found)))
    }

    fn log(&self, build: impl FnOnce() -> String) {
        if self.how.quiet || self.how.scouts() {
            return;
        }
        if is_host(self.root()) {
            crate::verbose::line(build);
        } else if crate::verbose::on() {
            self.lines.borrow_mut().push(build());
        }
    }

    // The directories that hold for each object.
    fn log_dirs(&self) {
        self.log(|| {
            format!(
                "the default library dirs are {}",
                dirs_for_display(&self.sysroot.default_dirs)
            )
        });
        if !self.root_info.needed.is_empty() && !self.sysroot.ld_conf().folders().is_empty() {
            self.log(|| {
                let dirs = self.sysroot.ld_conf().folders();
                let more = if dirs.len() > SHOWN_DIRS {
                    " and more"
                } else {
                    ""
                };
                let dirs = dirs_for_display(&dirs[..dirs.len().min(SHOWN_DIRS)]);
                format!("the library dirs of /etc/ld.so.conf are {dirs}{more}")
            });
        }
    }

    // The whole walk, from the program or the added library at its root. Returns the RPATH that the
    // root hands on.
    fn program(&mut self, root: WalkItem<RpathView<SearchPath>>) -> Result<RpathView<SearchPath>> {
        let object = self.search_list(root)?;
        let (declared, includes) = object.obj.needed.split_at(object.declared);
        for (i, soname) in declared.iter().enumerate() {
            self.needed(&object, i, soname)?;
        }
        if self.how.order == Order::Merged {
            for (i, soname) in includes.iter().enumerate() {
                self.needed(&object, declared.len() + i, soname)?;
            }
            self.drain()?;
            return Ok(object.for_children.clone());
        }
        self.drain()?;
        let at_start = (self.visited.clone(), self.loaded.clone());
        let mut seen = HashSet::new();
        for (i, soname) in includes.iter().enumerate() {
            (self.visited, self.loaded) = at_start.clone();
            let edges = self.resolution.edges.len();
            self.needed(&object, declared.len() + i, soname)?;
            self.drain()?;
            keep_new(&mut self.resolution.edges, edges, &mut seen);
        }
        Ok(object.for_children.clone())
    }

    // After a search goes again, `Outside::grew` is true, and `walk_glibc` drops this round's result.
    fn drain(&mut self) -> Result<()> {
        loop {
            while let Some(item) = self.queue.pop_front() {
                self.object(item)?;
            }
            let trusted = |folder: &PathBuf| self.outside.folders.contains(folder);
            let waiting = std::mem::take(&mut self.waiting).into_iter();
            let (again, waiting): (Vec<_>, Vec<_>) =
                waiting.partition(|(_, _, folders)| folders.iter().any(trusted));
            self.waiting = waiting;
            if again.is_empty() {
                return Ok(());
            }
            #[cfg(test)]
            tests::count_retry();
            for (object, i, _) in again {
                let soname = &object.obj.needed[i];
                // Not the file that the walk took in its place, so that this one opens its folders too.
                self.loaded.remove(soname);
                self.needed(&object, i, soname)?;
            }
        }
    }

    // One object off the queue: its search list, then each name it needs, in order.
    fn object(&mut self, item: WalkItem<RpathView<SearchPath>>) -> Result<()> {
        let file = item.obj_path.clone();
        let object = match self.search_list(item) {
            Ok(object) => object,
            Err(error) => return self.hold(error, &file),
        };
        for (i, soname) in object.obj.needed.iter().enumerate() {
            self.needed(&object, i, soname)?;
        }
        Ok(())
    }

    // The dirs the object searches for its names, in ld.so's order, and the RPATH view its
    // children inherit.
    fn search_list(
        &mut self,
        item: WalkItem<RpathView<SearchPath>>,
    ) -> Result<std::rc::Rc<GlibcObject>> {
        let key = self.how.memo().map(|memo| {
            let inherited = item.inherited.0.as_ref().map(std::rc::Rc::as_ptr);
            let (at, found_at) = (item.obj_path.clone(), item.found_at.clone());
            let key = (at, found_at, inherited, item.declared, item.loaded);
            (memo, key)
        });
        let known = key.as_ref();
        let known = known.and_then(|(memo, key)| memo.borrow().objects.get(key).cloned());
        let object = match known {
            Some(object) => object,
            None => std::rc::Rc::new(self.read_search_list(item)?),
        };
        if let Some((memo, key)) = key {
            memo.borrow_mut().objects.insert(key, object.clone());
        }
        if !object.obj.needed.is_empty() {
            self.log(|| {
                let has_conf = !self.sysroot.ld_conf().folders().is_empty();
                object.describe_search(self.expand(Which::Every), &self.how, has_conf)
            });
        }
        let folders = object.folders.get_or_init(|| self.folders_of(&object));
        self.outside.folders.extend(folders.iter().cloned());
        Ok(object)
    }

    fn read_search_list(&self, item: WalkItem<RpathView<SearchPath>>) -> Result<GlibcObject> {
        let WalkItem {
            obj_path,
            found_at,
            obj,
            inherited,
            declared,
            loaded,
        } = item;
        let origin_dir = found_at.parent().unwrap_or(Path::new("/"));
        // One glibc rule, read twice below: an object that declares RUNPATH searches NO
        // RPATH for its own lookups, neither its own nor one inherited from an ancestor
        // (`_dl_map_object`: "when the object has the RUNPATH information we don't use any
        // RPATHs").
        let searches_rpath = obj.runpaths.is_empty();
        let used_rpaths: &[String] = if searches_rpath { &obj.rpaths } else { &[] };
        self.refuse_platform(&obj, &obj_path, used_rpaths, origin_dir)?;
        let own = self.entries(used_rpaths, "RPATH", &obj_path, origin_dir);
        let runpath = self.entries(&obj.runpaths, "RUNPATH", &obj_path, origin_dir);
        // Children inherit the RPATH view this object searched (own + ancestors'), never its
        // RUNPATH — that is the "RUNPATH is not inherited" rule. An object with RUNPATH
        // still passes its ANCESTORS' RPATH on. Its OWN RPATH, if it carries both tags, is
        // not passed on, and glibc agrees. `elf_get_dynamic_info` (elf/get-dynamic-info.h):
        // "If both RUNPATH and RPATH are given, the latter is ignored", and it clears the
        // DT_RPATH entry there, so no later ancestor walk sees it. Measured on glibc 2.41.
        let for_children = if own.is_empty() {
            inherited.clone()
        } else {
            inherited.clone().below(own)
        };
        Ok(GlibcObject {
            obj_path,
            obj,
            declared,
            loaded,
            searches_rpath,
            inherited,
            origin_dir: origin_dir.to_path_buf(),
            runpath,
            for_children,
            folders: OnceCell::new(),
        })
    }

    // The folders outside the root that `object` searches, if its real file is outside.
    fn folders_of(&self, object: &GlibcObject) -> Vec<PathBuf> {
        let (root, by) = (self.root(), self.expand(Which::Once(&[])));
        if is_host(root) || object.obj_path.starts_with(root) {
            return Vec::new();
        }
        let split = object.dirs(by).chain(object.earlier_dirs(by));
        let split = split.chain(object.twice_dirs(by));
        let split = split.map(|dir| (dir.list, dir.path));
        let whole = object.lists().flat_map(|list| {
            let whole = [&list.last_whole, &list.earlier_whole].into_iter();
            whole.flat_map(move |whole| list.whole_dirs(whole, by, false))
        });
        let dirs = split.chain(whole).chain(object.twice_whole_dirs(by));
        // A list that it inherits from a file under the root names no folder for others.
        let dirs = dirs.filter(|(list, _)| !list.owner.starts_with(root));
        let real = dirs.filter_map(|(_, dir)| canonical_in(root, &dir));
        let real = real.filter(|dir| !dir.starts_with(root) && dir.is_dir());
        real.collect::<HashSet<_>>().into_iter().collect()
    }

    // The directories that ld.so searches for the names of `object` (see `searched_dirs`), without those
    // that `Outside` closes or that cannot have one of `names`. `conf` has those of `ld.so.conf` that count.
    fn searched<'o>(
        &'o self,
        object: &'o GlibcObject,
        names: &'o [&'o str],
        conf: Vec<PathBuf>,
    ) -> impl Iterator<Item = PathBuf> + 'o {
        let own = object.dirs(self.expand(Which::Once(names))).filter(|dir| {
            let list = dir.list;
            let opens = |root| {
                self.outside
                    .opens(root, &list.owner, &list.origin_dir, &dir.path)
            };
            dir.gap.is_none() && opens(self.root())
        });
        let own = own.map(|dir| dir.path);
        let (first, last) = match self.how.conf {
            Some(Conf::First) => (conf, Vec::new()),
            _ => (Vec::new(), conf),
        };
        own.chain(first).chain(self.default_dirs(names)).chain(last)
    }

    // What the folders of `ld.so.conf` have for `soname`. `picked` is the real file that the walk takes, if
    // it is known.
    fn conf_copies(&self, soname: &str, picked: Option<&Path>) -> std::rc::Rc<Copies> {
        let conf = self.sysroot.ld_conf();
        conf.copies(soname, (self.root(), self.root_info), self.source, picked)
    }

    // To look for the glibc-hwcaps copies of `soname`.
    fn hwcaps_at(&self, soname: &str, picked: Option<&Path>) -> HwcapsAt<'a> {
        let conf = self.how.conf.is_some() && is_bare(soname);
        HwcapsAt {
            source: self.source,
            root_info: self.root_info,
            root: self.root(),
            conf: conf.then(|| (self.sysroot.ld_conf(), self.conf_copies(soname, picked))),
        }
    }

    // The copy of the bare `soname` that the loader takes from the folders of `ld.so.conf`. It finds
    // them only through the cache, so this asks what ldconfig would list.
    fn in_conf_dirs(&self, soname: &str) -> Option<PathBuf> {
        let (at, _) = self.conf_copies(soname, None).taken.clone()?;
        Some(at)
    }

    // A warning if the root's loader takes `soname` from a folder of `ld.so.conf`, and `hit` is another
    // file. The loader does not load a library of another CPU, so it still searches for a name that only such
    // a one has loaded here.
    fn note_conf_pick(
        &mut self,
        object: &GlibcObject,
        soname: &str,
        matched: bool,
        hit: Option<&Hit>,
    ) {
        let none = self.sysroot.ld_conf().folders().is_empty();
        if none || self.how.conf == Some(Conf::First) || !is_bare(soname) {
            return;
        }
        let Some(hit) = hit else { return };
        if !object.obj.fits(self.root_info) {
            if !matched && self.sysroot.ld_conf().has(soname) {
                self.by_misfit.insert(soname.to_owned());
            }
            return;
        }
        let searches = self.by_misfit.remove(soname) || !matched;
        let root = self.root();
        // The loader looks there first.
        let mut dirs = object.dirs(self.expand_at(soname, &hit.found));
        let first = dirs.any(|dir| dir.gap.is_none() && dir.path.join(soname) == hit.found);
        if !searches || first && loader_takes(self.source, root, &hit.real, self.root_info) {
            return;
        }
        let copies = self.conf_copies(soname, Some(&hit.real));
        let Some((at, _)) = copies.taken.as_ref().filter(|(_, real)| *real != hit.real) else {
            return;
        };
        let conf = self.sysroot.ld_conf();
        self.said.picks.add((soname, &hit.found), || {
            let folder = |path: &Path| path.parent().unwrap_or(path).to_path_buf();
            let named = conf.place(&folder(at)).map(|place| conf.named(place));
            let dir = |path: &Path| shown(&in_image(root, path));
            format!(
                "the loader of the root takes {} from {} (named in /etc/ld.so.conf), and the image gets \
                 the one in {}. 3.0 will follow the loader",
                escape_for_display(soname),
                dir(named.unwrap_or(at)),
                dir(&folder(&hit.found)),
            )
        });
    }

    // The default directories that can have a file with one of the bare `names`.
    fn default_dirs<'o>(&'o self, names: &'o [&'o str]) -> impl Iterator<Item = PathBuf> + 'o {
        let (root, all) = (self.root(), &self.sysroot.default_dirs);
        let known = self.default_dirs.get_or_init(|| {
            // Those of the host lead through a link or two at most.
            let there = |dir: &&PathBuf| is_host(root) || exists_in(root, dir);
            let real = |dir: &Path| walk_real(root, dir, &mut Way::default(), &mut 0);
            let real = |dir| (!is_host(root)).then(|| real(dir)).flatten();
            let dirs = all.iter().filter(there);
            dirs.map(|dir| (dir.clone(), real(dir))).collect()
        });
        let lacks = move |real: &std::rc::Rc<Path>| {
            let mut names = names.iter();
            names.all(|name| surely_lacks(root, real, name))
        };
        let known = known
            .iter()
            .filter(move |(_, real)| !real.as_ref().is_some_and(lacks));
        known.map(|(dir, _)| dir.clone())
    }

    // `$PLATFORM` has no value here, so the entry is searched with the token gone and a
    // same-named file in that other directory can stage in place of the arch-specific
    // one. Refuse only where a search can use the entry. A soname with a slash is a path
    // and skips the search list, so a RUNPATH entry needs a bare soname on this object.
    // An RPATH entry is also handed to every child, so any DT_NEEDED at all is enough.
    fn refuse_platform(
        &self,
        obj: &ElfInfo,
        obj_path: &Path,
        used_rpaths: &[String],
        origin_dir: &Path,
    ) -> Result<()> {
        if !self.root_info.platform().is_empty() {
            return Ok(());
        }
        let bare_soname = obj.needed.iter().any(|n| is_bare(n));
        let rpaths = search_entries(used_rpaths).filter(|_| !obj.needed.is_empty());
        let runpaths = search_entries(&obj.runpaths).filter(|_| bare_soname);
        for entry in rpaths.chain(runpaths) {
            if names_platform(entry) {
                bail!(
                    "`$PLATFORM` has no value for this architecture ({}), so the search \
                     path `{}` in {} would be searched as `{}` and a library from the \
                     wrong directory could ship. Write the directory name in the search \
                     path in place of `$PLATFORM`, and link that file again.",
                    goblin::elf::header::machine_to_str(self.root_info.machine),
                    escape_for_display(entry),
                    printable(obj_path),
                    escape_for_display(&expand_tokens(
                        entry,
                        origin_dir,
                        self.root_info,
                        &self.libs[0]
                    ))
                );
            }
        }
        Ok(())
    }

    // One tag's lists of `owner`, found at `origin_dir`.
    fn entries(
        &self,
        raw: &[String],
        tag: &'static str,
        owner: &Path,
        origin_dir: &Path,
    ) -> SearchPath {
        let root = self.root();
        let origins: &[Origin] = if is_host(root) || !origin_dir.starts_with(root) {
            &[Origin::Image]
        } else if self.how.keeps_host_dir && owner == self.root_path {
            &[Origin::Host]
        } else {
            &[Origin::Image, Origin::Host]
        };
        let last = last_list(raw);
        let earlier = &raw[..raw.len() - last.len()];
        SearchPath {
            owner: owner.to_path_buf(),
            tag,
            origin_dir: origin_dir.to_path_buf(),
            origins,
            last: Entries::of(last),
            last_whole: Entries::whole(last),
            earlier: Entries::of(earlier),
            earlier_whole: Entries::whole(earlier),
        }
    }

    // One name the object needs: find it, note what ld.so does with it, then refuse, pin and
    // queue the file it names. `i` is its index in the object's `needed`.
    fn needed(&mut self, object: &std::rc::Rc<GlibcObject>, i: usize, soname: &str) -> Result<()> {
        let declared = i < object.declared;
        let (pick, hit) = self.pick(object, i, soname);
        if !self.how.scouts() {
            self.note_gap(object, soname, &pick);
        }
        let Pick {
            fitting,
            matched,
            not_cached,
            refused,
            ..
        } = pick;
        for new in &refused {
            // Once per file, however many objects need it.
            if !self.how.scouts() && self.told.insert(new.at.clone()) {
                self.log(|| {
                    let (from, at) = (new.from.display(), new.at.display());
                    format!(
                        "{from} needs `{soname}`: not {at}, which is outside {}",
                        the_root(self.root())
                    )
                });
            }
        }
        if !refused.is_empty() {
            let folders = refused.iter().map(|refused| refused.folder.clone());
            self.waiting.push((object.clone(), i, folders.collect()));
        }
        if let Some(hit) = hit.as_ref().filter(|_| !self.how.scouts()) {
            self.note_passed(&refused, &hit.real);
        }
        self.outside.refused.extend(refused);
        if !self.how.scouts() {
            self.note_kept(soname, fitting.as_deref(), hit.as_ref());
            self.note_misfit(soname, (matched, fitting.is_some()), hit.as_ref());
            self.note_conf_pick(object, soname, matched, hit.as_ref());
        }
        let Some(hit) = hit else {
            if !self.how.scouts() {
                self.note_miss(object, declared, soname, not_cached);
            }
            return Ok(());
        };
        // See `Outside`.
        let from_root = declared && object.obj_path.starts_with(self.root());
        if !is_bare(soname) && !from_root {
            let folder = hit.found.parent();
            let folder = folder.and_then(|folder| canonical_in(self.root(), folder));
            let folder = folder.filter(|folder| !folder.starts_with(self.root()));
            self.outside.folders.extend(folder);
        }
        // The program can open an --include by its path, so its name here answers no other. Its
        // DT_SONAME does.
        let loaded = self.how.order == Order::AsLoaded || (object.loaded && declared);
        if !self.record_hit(object, soname, &hit, matched, declared) {
            return Ok(());
        }
        match self.refuse_and_pin(object, soname, &hit.real, declared) {
            Ok(Some(child)) => self.queue_child(object, hit, child, loaded),
            Ok(None) => {}
            Err(error) => return self.hold(error, &hit.real),
        }
        Ok(())
    }

    // What the search for one name finds, and the file that the walk takes for it.
    fn pick(
        &self,
        object: &std::rc::Rc<GlibcObject>,
        i: usize,
        soname: &str,
    ) -> (Pick, Option<Hit>) {
        let declared = i < object.declared;
        let key = (std::rc::Rc::as_ptr(object), i);
        // `find` tells of no refused folder for a name that ldconfig does not cache.
        let searches = !declared || is_dso(soname.as_bytes()) && !self.loaded.contains_key(soname);
        let memo = self.how.memo().filter(|_| searches);
        if let Some(memo) = memo {
            let refuses = |refused: &Refused| !self.outside.folders.contains(&refused.folder);
            let known = memo.borrow().picks.get(&key).cloned();
            if let Some(known) = known.filter(|(pick, _)| pick.refused.iter().all(refuses)) {
                return known;
            }
        }
        let build = from_build(&self.resolution.build_includes, soname, declared);
        let pick = match build {
            Some(at) => Pick {
                found: exists_in(self.root(), &at).then_some(at),
                ..Pick::default()
            },
            None if is_bare(soname) => self.find(object, declared, soname),
            None => self.find_named(object, soname),
        };
        let hit = self.walk_pick(pick.found.clone(), &pick.skipped);
        if let Some(memo) = memo {
            let known = (pick.clone(), hit.clone());
            memo.borrow_mut().picks.insert(key, known);
        }
        (pick, hit)
    }

    fn note_passed(&mut self, refused: &[Refused], copy: &Path) {
        for new in refused {
            // One more than the warnings that show.
            if self.passed.len() > PASSED_SHOWN {
                return;
            }
            let real = real_in(self.root(), &new.at).unwrap_or_else(|| new.at.clone());
            let same = |old: &Passed| old.real == real && old.refused.soname == new.soname;
            if real != copy && !self.passed.iter().any(same) {
                self.passed.push(Passed {
                    refused: new.clone(),
                    real,
                    copy: copy.to_path_buf(),
                });
            }
        }
    }

    fn passed_warnings(&self) -> impl Iterator<Item = String> + '_ {
        let shown = self.passed.iter().take(PASSED_SHOWN);
        let shown = shown.map(|passed| passed.warning(self.root(), self.root_path));
        let more = (self.passed.len() > PASSED_SHOWN).then(|| {
            format!(
                "{} needs more than {PASSED_SHOWN} libraries for which Scratchsmith takes another copy \
                 than one outside {}. It shows no warning for the others",
                printable(self.root_path),
                the_root(self.root())
            )
        });
        shown.chain(more)
    }

    // An error after a refused file can come from a copy that a round with more folders does not take. So
    // the walk goes on to find them, and returns the first error at its end. Before a refused file, each
    // round meets the same error.
    fn hold(&mut self, error: anyhow::Error, file: &Path) -> Result<()> {
        if self.outside.refused.is_empty() {
            return Err(error);
        }
        if self.held.is_none() {
            let why = self.copy_above(file);
            let why = why.map(|passed| passed.warning(self.root(), self.root_path));
            self.held = Some(match why {
                Some(why) => error.context(why.trim_end_matches('.').to_owned()),
                None => error,
            });
        }
        Ok(())
    }

    // Why the walk took `file`, if it is a copy that stands in for a refused file or was reached through one.
    fn copy_above(&self, file: &Path) -> Option<&Passed> {
        // The first edge to a file led the walk there.
        let mut above: HashMap<&Path, &Path> = HashMap::new();
        for edge in &self.resolution.edges {
            if let Some(to) = &edge.to {
                above.entry(to).or_insert(&edge.from);
            }
        }
        let mut at = Some(file);
        while let Some(file) = at {
            let mut passed = self.passed.iter();
            if let Some(passed) = passed.find(|passed| passed.copy == file) {
                return Some(passed);
            }
            // Without the edge, so that a cycle ends.
            at = above.remove(file);
        }
        None
    }

    // Whether the DT_SONAME of the root answers `soname`, which a search finds at `found`.
    fn is_own_name(&self, soname: &str, found: Option<&Path>) -> bool {
        let root = self.sysroot.root().path();
        let is_root = |at: &Path| canonical_in(root, at).as_deref() == Some(self.root_path);
        self.root_info.soname.as_deref() == Some(soname)
            && match self.own_name {
                OwnName::Unused => false,
                OwnName::Fallback => found.is_none(),
                OwnName::First => !found.is_some_and(is_root),
            }
    }

    // The one file that `soname` names, which has a slash, or the one that `$ORIGIN/` leads to. ld.so never
    // opens a `$ORIGIN/` name as written, and `pack` warns when the file at that name won.
    fn find_named(&self, object: &GlibcObject, soname: &str) -> Pick {
        let root = self.root();
        let mut refused = Vec::new();
        let found = find_lib(soname, &[], object.obj_dir(), root, &self.named).or_else(|| {
            let (owner, origin_dir) = (&object.obj_path, &object.origin_dir);
            let at =
                at_origin(soname, origin_dir).filter(|at| self.named.borrow_mut().has(root, at))?;
            let Some(folder) = self.outside.refuses(root, owner, origin_dir, &at) else {
                return Some(at);
            };
            refused.push(Refused {
                from: owner.clone(),
                soname: soname.to_owned(),
                at,
                folder,
            });
            None
        });
        Pick {
            found,
            refused,
            ..Pick::default()
        }
    }

    // The file ld.so takes for the bare `soname`, or none.
    fn find(&self, object: &GlibcObject, declared: bool, soname: &str) -> Pick {
        let rules = self.how.rules;
        let mut pick = self.search(object, declared, soname, rules);
        if rules != Rules::Loader && !pick.matched {
            let new = self.search(object, declared, soname, Rules::Loader);
            // So that `walk_pick` releases them.
            pick.skipped.extend(new.skipped);
            pick.skipped.extend(new.found.clone());
            pick.fitting = new.found.filter(|new| pick.found.as_ref() != Some(new));
        }
        pick
    }

    // `find` by `rules`. A `GapKind::ThroughFile` entry goes by those of the walk.
    fn search(&self, object: &GlibcObject, declared: bool, soname: &str, rules: Rules) -> Pick {
        let (source, root, root_info) = (self.source, self.root(), self.root_info);
        let mut not_taken = NotTaken::default();
        let refused = std::cell::RefCell::new(Vec::new());
        // ld.so uses an object that is already loaded under this name and does not search,
        // so the notes about a search (a gap entry, a CPU copy) do not apply to the edge.
        let already = declared.then(|| self.loaded.get(soname).cloned()).flatten();
        let matched = already.is_some();
        // ld.so skips a file of another class or machine and keeps searching (glibc's
        // open_verify), so a 32-bit copy early on the path does not hide the right one.
        // When every copy is of another arch, the first stays the pick, as before, and a
        // warning says the image cannot load it: refusing would fail a pack that passes.
        // A copy of another byte order or ARM float type is skipped too.
        let has_arch = |path: &Path| arch_fits(source, root, path, root_info);
        let fits = |path: &Path| {
            if rules >= Rules::Of292 {
                has_arch(path)
            } else {
                loader_takes(source, root, path, root_info)
            }
        };
        let any_cached = if declared { Rules::Of292 } else { Rules::Of293 };
        let fits_cached = |path: &Path| rules >= any_cached || fits(path);
        let names = [soname];
        let by = self.expand(Which::Once(&names));
        let may = |owner: &Path, origin_dir: &Path, at: PathBuf| {
            let Some(folder) = self.outside.refuses(root, owner, origin_dir, &at) else {
                return true;
            };
            refused.borrow_mut().push(Refused {
                from: object.obj_path.clone(),
                soname: soname.to_owned(),
                at,
                folder,
            });
            false
        };
        let split = |dir: SearchDir| {
            let list = dir.list;
            may(&list.owner, &list.origin_dir, dir.path.join(soname)).then_some(dir.path)
        };
        let through_file = |dir: &SearchDir| dir.gap == Some(GapKind::ThroughFile);
        let in_place = |dir: &SearchDir| {
            let passes = self.how.rules < Rules::Of276 && through_file(dir);
            self.note_differs(Differs {
                of_276: passes,
                ..Differs::default()
            });
            !passes
        };
        // ldconfig caches no such name, so no copy outside the root is refused for it.
        let may_cache = !declared || is_dso(soname.as_bytes());
        let whole = |(list, dir): (&SearchPath, PathBuf)| {
            if !may_cache && Outside::guards(root, &list.owner, &list.origin_dir) {
                let opens = self
                    .outside
                    .opens(root, &list.owner, &list.origin_dir, &dir);
                return opens.then_some(dir);
            }
            may(&list.owner, &list.origin_dir, dir.join(soname)).then_some(dir)
        };
        let in_split = |dirs: &mut dyn Iterator<Item = SearchDir>, not_taken: &mut NotTaken| {
            let dirs = dirs.filter_map(split);
            find_fitting(soname, dirs, root, &fits, &mut not_taken.skipped)
        };
        let in_whole = |dirs: &mut dyn Iterator<Item = _>, not_taken: &mut NotTaken| {
            let mut dirs = dirs.filter_map(whole);
            self.in_whole_dirs(declared, soname, &mut dirs, &fits_cached, not_taken)
        };
        let in_default = |not_taken: &mut NotTaken| {
            let dirs = self.default_dirs(&names);
            find_fitting(soname, dirs, root, &fits, &mut not_taken.skipped)
        };
        let in_conf = |at| (self.how.conf == Some(at)).then(|| self.in_conf_dirs(soname));
        let as_loader = self.how.conf == Some(Conf::First);
        let found = already
            .or_else(|| {
                let mut dirs = object.dirs(by).filter(in_place);
                if !as_loader {
                    return in_split(&mut dirs, &mut not_taken);
                }
                let mut searched = object.dirs(by).filter(|dir| dir.gap.is_none());
                in_split(&mut searched, &mut not_taken)
                    .or_else(|| in_conf(Conf::First).flatten())
                    .or_else(|| in_default(&mut not_taken))
                    .or_else(|| in_split(&mut dirs.filter(|dir| dir.gap.is_some()), &mut not_taken))
            })
            .or_else(|| {
                let mut dirs = object.whole_dirs(|list| &list.last_whole, by);
                in_whole(&mut dirs, &mut not_taken)
            })
            .or_else(|| (!as_loader).then(|| in_default(&mut not_taken)).flatten())
            .or_else(|| in_split(&mut object.earlier_dirs(by), &mut not_taken))
            .or_else(|| {
                let mut dirs = object.whole_dirs(|list| &list.earlier_whole, by);
                in_whole(&mut dirs, &mut not_taken)
            })
            .or_else(|| in_split(&mut object.twice_dirs(by), &mut not_taken))
            .or_else(|| in_whole(&mut object.twice_whole_dirs(by), &mut not_taken))
            // Up to 2.7.6 the walk searched it in its place.
            .or_else(|| in_split(&mut object.dirs(by).filter(through_file), &mut not_taken))
            .or_else(|| in_conf(Conf::Last).flatten());
        let found = (found, matched);
        self.choose(
            (declared, soname),
            found,
            rules,
            not_taken,
            refused.into_inner(),
        )
    }

    // The pick of `search`. `found` is what it found, and whether an object already loaded answers.
    fn choose(
        &self,
        (declared, soname): (bool, &str),
        (found, matched): (Option<PathBuf>, bool),
        rules: Rules,
        mut not_taken: NotTaken,
        refused: Vec<Refused>,
    ) -> Pick {
        let (source, root, root_info) = (self.source, self.root(), self.root_info);
        let of_293 = not_taken.include.is_some();
        // With no better copy, it stays.
        let found = found.or(not_taken.include.take());
        let of_292 = not_taken.of_292(root, |at| arch_fits(source, root, at, root_info));
        let passed = if found.is_some() {
            of_292.is_some()
        } else {
            let others = !not_taken.skipped.is_empty() || not_taken.late_misfit.is_some();
            not_taken.late.is_some() && others
        };
        self.note_differs(Differs {
            of_293,
            of_292: passed,
            of_276: false,
        });
        let misfit = of_292.or_else(|| not_taken.skipped.first().cloned());
        let first = found.as_deref().or(misfit.as_deref());
        if declared && !matched && self.is_own_name(soname, first) {
            return Pick {
                found: Some(self.root_path.to_path_buf()),
                matched: true,
                skipped: not_taken.skipped,
                ..Pick::default()
            };
        }
        Pick {
            found: found
                .or(not_taken.late.take_if(|_| rules < Rules::Of292))
                .or(misfit)
                .or(not_taken.late)
                .or(not_taken.late_misfit),
            fitting: None,
            matched,
            skipped: not_taken.skipped,
            not_cached: not_taken.hints,
            refused,
        }
    }

    fn note_differs(&self, differs: Differs) {
        self.differs.set(self.differs.get().or(differs));
    }

    // A DT_NEEDED name in a whole-string dir loads only through the cache. An
    // --include is the operator's file, which the program may open by path or by its
    // SONAME, so it stages from there as in 1.x, if it fits the binary.
    fn in_whole_dirs(
        &self,
        declared: bool,
        soname: &str,
        dirs: impl Iterator<Item = PathBuf>,
        fits: &dyn Fn(&Path) -> bool,
        not_taken: &mut NotTaken,
    ) -> Option<PathBuf> {
        if declared {
            find_cached(soname, dirs, self.source, fits, not_taken, self.root())
        } else {
            let skipped = &mut not_taken.skipped;
            let before = skipped.len();
            let found = find_fitting(soname, dirs, self.root(), fits, skipped);
            if let Some(first) = skipped.get(before) {
                not_taken.include.get_or_insert_with(|| first.clone());
            }
            found
        }
    }

    // The gap note is about the copy that was picked, so a wrong-arch copy skipped in a
    // gap entry does not raise one.
    fn note_gap(&mut self, object: &GlibcObject, soname: &str, pick: &Pick) {
        let Some(hit) = pick.found.as_ref().filter(|_| !pick.matched) else {
            return;
        };
        let Some(gap) = self.gap_hit(object, soname, hit) else {
            return;
        };
        // The note says the image's cache loads it, so check that ldconfig caches it.
        let lib = (
            soname.to_owned(),
            cache_miss(soname, hit, self.source, self.root()),
        );
        match self.gaps.iter_mut().find(|(g, _)| *g == gap) {
            Some((_, libs)) if !libs.iter().any(|(s, _)| s == soname) => libs.push(lib),
            Some(_) => {}
            None => self.gaps.push((gap, vec![lib])),
        }
    }

    // The entry a bare `soname` resolved through to `found`, when ld.so would not search it there.
    // A slash soname skips the search list. A hit counts only when neither an entry that ld.so does
    // search nor a default directory names the same directory, because then ld.so finds the same file.
    fn gap_hit(&self, object: &GlibcObject, soname: &str, found: &Path) -> Option<Gap> {
        if !is_bare(soname) {
            return None;
        }
        let by = self.expand_at(soname, found);
        let mut entries = object
            .dirs(by)
            .chain(object.earlier_dirs(by))
            .chain(object.twice_dirs(by));
        let hit = entries.find(|dir| dir.path.join(soname) == found)?;
        let gap = hit.describe_gap(by)?;
        let mut searched = object.searched_dirs(by, &self.sysroot.default_dirs);
        let in_conf = self.how.conf.is_some() && self.sysroot.ld_conf().place(&hit.path).is_some();
        (!in_conf && !searched.any(|dir| dir == hit.path)).then_some(gap)
    }

    // A walk that fails inside the sysroot is a missing library, never a host one. The
    // arch check reads the walked file, so a link out of the root reads no host file.
    fn walk_pick(&self, found: Option<PathBuf>, skipped: &[PathBuf]) -> Option<Hit> {
        let root = self.root();
        let known = |found: &Path| {
            self.how.conf?;
            self.sysroot.ld_conf().real_of(found, self.root_info)
        };
        let walked = found.and_then(|found| {
            Some(Hit {
                real: known(&found).or_else(|| canonical_in(root, &found))?,
                found,
            })
        });
        // A skipped copy the walk does not take gives its pin back now, not when the walk
        // ends, so a wrong-arch directory early on the path does not hold a slot per library.
        let picked = walked.as_ref().map(|hit| hit.real.as_path());
        for copy in skipped {
            if canonical_in(root, copy).as_deref() != picked {
                self.source.release(root, copy);
            }
        }
        walked
    }

    // A library for which the walk keeps the copy of an older release, for the warning.
    fn note_kept(&mut self, soname: &str, fitting: Option<&Path>, hit: Option<&Hit>) {
        let (Some(fitting), Some(hit)) = (fitting, hit) else {
            return;
        };
        let copy = (soname.to_owned(), hit.found.clone());
        if self.kept_all.insert(copy) && self.kept.len() < PASSED_SHOWN {
            let [found, fitting] = printable_all([&hit.found, fitting]);
            self.kept.push(format!(
                "`{}` resolved to {found} (the loader goes on to {fitting})",
                escape_for_display(soname),
            ));
        }
    }

    // One warning for all of them: the rules hold for the whole walk, so a copy named here can have
    // a sound one that the loader takes.
    fn kept_warning(&self) -> Option<String> {
        let why = self.how.why;
        if !self.kept.is_empty() {
            let kept = first_few(self.kept.iter().cloned(), self.kept_all.len());
            return Some(format!(
                "with the copies that the loader takes, {why}. So Scratchsmith keeps these copies, which \
                 the loader skips because they are for another CPU, byte order or ARM float type, and the \
                 program can fail: {kept}"
            ));
        }
        let lib = self.other_lib.as_ref();
        let lib = lib.filter(|_| self.how.rules >= Rules::Of293);
        lib.map(|lib| {
            format!(
                "with the value that the loader has for `$LIB`, {why}. So Scratchsmith keeps the old \
                 value, and the program can fail: {lib}"
            )
        })
    }

    // A warning when the pick is of another arch, byte order or ARM float type. What that costs waits for
    // the end of the walk (`arch_warnings`).
    fn note_misfit(&mut self, soname: &str, (matched, kept): (bool, bool), hit: Option<&Hit>) {
        let (source, root, root_info) = (self.source, self.root(), self.root_info);
        let Some(Hit { real, found: path }) = hit.filter(|_| !matched) else {
            return;
        };
        let Some(other) = mismatch(source, root, real, root_info) else {
            return;
        };
        // ld.so searches for no copy of a name with a slash.
        let (how, place) = if kept {
            ("a copy on the search path", "there")
        } else if is_bare(soname) {
            ("the only copy found", "on the search path")
        } else {
            ("named by path", "at that path")
        };
        self.misfits.push(GlibcMisfit {
            real: real.clone(),
            about: other.about,
            float: other.float,
            found: format!(
                "`{}` resolved to {}, {how}, which is a {} library. {} is {}",
                escape_for_display(soname),
                printable(path),
                other.theirs,
                printable(self.root_path),
                other.ours,
            ),
            advice: advice_on(path, format!("Put a {} copy {place}.", other.fitting)),
        });
    }

    // The warning for each library of another arch, byte order or ARM float type, which 3.0 refuses. A root
    // with no loader is a static program, which loads only an `--include` library, or a library that a
    // program opens after its start, such as an `--add-binary` one. So nothing it needs stops the start.
    fn arch_warnings(&self) -> Vec<Line> {
        if self.misfits.is_empty() {
            return Vec::new();
        }
        let at_start = if self.root_info.interpreter.is_some() {
            loaded_at_start(&self.resolution.edges, self.root_path)
        } else {
            HashSet::new()
        };
        let mut warnings = Vec::new();
        for misfit in &self.misfits {
            let effect = if at_start.contains(misfit.real.as_path()) {
                "cannot start"
            } else {
                "cannot open it"
            };
            let effect = if misfit.float {
                float_effect(effect)
            } else {
                format!(", so the loader will not load it and the program {effect}")
            };
            let warning = format!(
                "{}{effect}. {REFUSED_LIBRARY} {}",
                misfit.found, misfit.advice
            );
            let line = Line {
                misfit: Some(misfit.real.clone()),
                ..Line::new(misfit.about, warning)
            };
            push_unique(&mut warnings, line);
        }
        warnings
    }

    // Why the loader takes none of `copies`, those of `soname` in the folders of `ld.so.conf`.
    fn note_conf_misses(&mut self, soname: &str, copies: &Copies) {
        let root = self.root();
        let conf = self.sysroot.ld_conf();
        let misses = &mut self.said.misses;
        for miss in &copies.misses {
            misses.add((soname, miss.place), || {
                let dir = conf.named(miss.place);
                let dir = match held_image(root) {
                    Some(_) => shown(dir),
                    None => shown(&in_image(root, dir)),
                };
                let (soname, why) = (escape_for_display(soname), miss.why(soname));
                format!("`{soname}` is in {dir}, which /etc/ld.so.conf names, {why}")
            });
        }
        if copies.more > 0 {
            misses.add((soname, usize::MAX), || {
                format!(
                    "`{}` is in {}{} more folders that /etc/ld.so.conf names, and Scratchsmith takes none \
                     of these copies.",
                    escape_for_display(soname),
                    if copies.is_cut { "at least " } else { "" },
                    copies.more
                )
            });
        }
    }

    // A name no search found: the hints for why, then it is missing, with an edge to nothing.
    fn note_miss(
        &mut self,
        object: &GlibcObject,
        declared: bool,
        soname: &str,
        not_cached: Vec<Line>,
    ) {
        let root = self.root();
        let mut hints = not_cached;
        let names = [soname];
        let by = self.expand(Which::Once(&names));
        let refused = self.outside.refused.iter();
        let mut refused = refused.filter(|r| r.from == object.obj_path && r.soname == soname);
        hints.extend(
            refused
                .next()
                .map(|refused| refused.hint(root, self.root_path, None))
                .map(|hint| Line::new(outside_the_root(root), hint)),
        );
        hints.extend(cpu_copy_hints(
            soname,
            object,
            self.expand(Which::Existing(&names)),
            &self.outside,
        ));
        let at = self.hwcaps_at(soname, None);
        let dirs = at.conf.iter().flat_map(|(conf, copies)| {
            let places = copies.hwcaps.keys().take(MISSES_SHOWN);
            places.map(|&place| conf.real(place).to_path_buf())
        });
        let mut of_conf = std::mem::take(&mut self.said.hwcaps_hints);
        let searched = self.searched(object, &[GLIBC_HWCAPS], dirs.collect());
        hints.extend(hwcaps_hints(soname, searched, &at, &mut of_conf));
        self.said.hwcaps_hints = of_conf;
        if let Some((_, copies)) = &at.conf {
            self.note_conf_misses(soname, copies);
        }
        let opened = at_origin(soname, &object.origin_dir);
        if opened.is_none() && names_token(soname) {
            let fix = if declared {
                ""
            } else {
                " Give --include a path with no token."
            };
            let hint = format!(
                "ld.so expands the token in the name `{}`. Scratchsmith expands only a `$ORIGIN/` \
                 at the start of a name, and no other token after it.{fix}",
                escape_for_display(soname)
            );
            hints.push(Line::new("a needed name with a token", hint));
        }
        let built = from_build(&self.resolution.build_includes, soname, declared);
        hints.extend(built.iter().map(|_| build_include_hint(soname, root)));
        // RUNPATH hides an ancestor's RPATH from this object. If the library sits
        // there, say so, so the user is not told only that it is missing. The probe
        // names the cause and nothing more: the soname stays missing. An inherited
        // whole-string dir counts only as a RUNPATH entry of this object would count.
        if !object.searches_rpath && built.is_none() && is_bare(soname) {
            let lists = || object.inherited.lists();
            let dirs = lists().flat_map(|list| list.dirs(&list.last, by, false));
            let may = |list: &SearchPath, dir: &Path| {
                let at = dir.join(soname);
                let (outside, owner) = (&self.outside, &list.owner);
                outside
                    .refuses(root, owner, &list.origin_dir, &at)
                    .is_none()
            };
            let dirs = dirs.filter(|dir| may(dir.list, &dir.path));
            let dirs = dirs.map(|dir| dir.path);
            let any = |_: &Path| true;
            let probe = find_fitting(soname, dirs, root, &any, &mut Vec::new());
            let probe = probe.or_else(|| {
                let whole = lists().flat_map(|list| list.whole_dirs(&list.last_whole, by, false));
                let whole = whole.filter(|(list, dir)| may(list, dir));
                let whole = whole.map(|(_, dir)| dir);
                self.in_whole_dirs(declared, soname, whole, &any, &mut NotTaken::default())
            });
            if let Some(hit) = probe {
                let dir = hit.parent().unwrap_or(Path::new("/"));
                let obj = &object.obj_path;
                let [dir, obj, dir_again] = printable_all([dir, obj, dir]);
                let hint = format!(
                    "`{}` is in {dir}, an RPATH that {obj} inherits from a parent. {obj} \
                     has RUNPATH, so the loader does not search an inherited RPATH \
                     for it. Give {obj} a RUNPATH that lists {dir_again}.",
                    escape_for_display(soname),
                );
                let hint = advice_on(&object.obj_path, hint);
                hints.push(Line::new("an RPATH that a RUNPATH hides", hint));
            }
        }
        for hint in hints {
            if self.said.hints.is_new(&*hint) {
                self.resolution.hints.push(hint);
            }
        }
        self.log(|| format!("{} needs `{soname}`: not found", object.obj_path.display()));
        self.resolution.missing.push(soname.to_owned());
        self.resolution.edges.push(DepEdge {
            from: object.obj_path.clone(),
            soname: soname.to_owned(),
            declared,
            opened: built.or(opened),
            ..DepEdge::default()
        });
    }

    // A name that resolved: what ld.so would load on another CPU, the edge, and the library,
    // once per real file. False when the walk need not take the file (`visited`).
    fn record_hit(
        &mut self,
        object: &GlibcObject,
        soname: &str,
        hit: &Hit,
        matched: bool,
        declared: bool,
    ) -> bool {
        let (source, root_info) = (self.source, self.root_info);
        let Hit { real, found } = hit;
        if object.loaded && declared {
            self.loaded
                .entry(soname.to_owned())
                .or_insert_with(|| real.clone());
        }
        if self.how.scouts() {
            return self.visited.insert(real.clone());
        }
        if !matched {
            let names = [soname, GLIBC_HWCAPS];
            let default_dirs = &self.sysroot.default_dirs;
            if let Some(note) = cpu_copy_note(
                soname,
                hit,
                object,
                (self.expand(Which::Existing(&names)), &self.outside),
                default_dirs,
                source,
            ) {
                push_unique(&mut self.cpu_notes, Line::new("a copy for some CPUs", note));
            }
            let at = self.hwcaps_at(soname, Some(real));
            // Only the first folder with another copy counts.
            let dir = at.conf.as_ref().and_then(|(conf, copies)| {
                let end = found.parent().and_then(|dir| conf.place(dir));
                let place = copies.first_other(real)?;
                (place < end.unwrap_or(usize::MAX)).then(|| conf.real(place).to_path_buf())
            });
            let searched = self.searched(object, &names, Vec::from_iter(dir));
            if let Some(loads) = hwcaps_loads(soname, hit, searched, &at) {
                let note = || hwcaps_note(soname, hit, &loads);
                match &loads {
                    (dir, OtherCopies::OfConf(_)) => {
                        self.said.hwcaps_notes.add((soname, found, dir), note);
                    }
                    (_, OtherCopies::Read(_)) => {
                        push_unique(&mut self.hwcaps_notes, Line::new(HWCAPS_COPY, note()));
                    }
                }
            }
        }
        self.log(|| {
            let how = if matched { ", already loaded" } else { "" };
            format!(
                "{} needs `{soname}`: {}{how}",
                object.obj_path.display(),
                real.display()
            )
        });
        // Record the edge before the visited check, so a diamond or a repeat keeps its
        // edge even though the target is staged only once.
        let opened = from_build(&self.resolution.build_includes, soname, declared)
            .or_else(|| at_origin(soname, &object.origin_dir));
        let expanded = if opened.is_none() && names_token(soname) {
            let origin_dir = if self.how.keeps_host_dir && object.obj_path == self.root_path {
                object.origin_dir.clone()
            } else {
                self.resolution.image_path(&object.origin_dir)
            };
            expanded_names(soname, &origin_dir, root_info, &self.libs[0])
        } else {
            Vec::new()
        };
        // Each entry that names the place, by whether the loader in the image looks there.
        let mut entries = object
            .dirs(self.expand_at(soname, found))
            .filter(|dir| is_bare(soname) && dir.gap.is_none() && dir.path.join(soname) == *found)
            .map(|dir| dir.in_image);
        let first = entries.next();
        let opens = self.resolution.image_path(found).as_os_str().len() < PATH_MAX;
        let in_image = opens && (first == Some(true) || entries.any(|in_image| in_image));
        self.resolution.edges.push(DepEdge {
            from: object.obj_path.clone(),
            soname: soname.to_owned(),
            to: Some(real.clone()),
            declared,
            beside_file: !matched,
            as_written: opened
                .as_ref()
                .map_or(!expanded.is_empty(), |at| at != found),
            opened,
            expanded,
            placed: None,
            searched: first.map(|_| found.clone()),
            image_looks: if first.is_none() || in_image {
                ImageLooks::There
            } else {
                ImageLooks::Elsewhere
            },
            program: self.resolution.image_path(self.root_path),
        });
        if !self.visited.insert(real.clone()) {
            return false;
        }
        if self.taken.insert(real.clone()) {
            self.resolution.libs.push(ResolvedLib {
                soname: soname.to_owned(),
                path: real.clone(),
            });
        }
        true
    }

    // The security steps for a file a name led to, in this order: refuse a file that is not
    // regular, read and pin it, then refuse one that is not a shared library. Returns its
    // ELF info, if it is an ELF.
    //
    // An --include'd data file is kept as a leaf rather than aborting the whole
    // resolution. A file that cannot be READ, or a corrupt ELF, is not: its own
    // DT_NEEDED children are never queued, never resolved and never staged, and they
    // never reach `missing` either, because nothing asked for them.
    //
    // What the user saw depended on the command. `graph` resolves without staging, so
    // it exited 0 and reported a tree with a whole branch absent. `pack` did fail, but
    // only later and for the wrong reason: the library is pushed to `resolution.libs`
    // first (`record_hit`), and the stager's copy of that same unreadable file failed, so the
    // error named a copy. `check_lib_policy` runs after `stager::stage_with_includes`, so the
    // --require/--deny gate was never reached rather than blind.
    fn refuse_and_pin(
        &mut self,
        object: &GlibcObject,
        soname: &str,
        real: &Path,
        declared: bool,
    ) -> Result<Option<ElfInfo>> {
        let known = self
            .how
            .memo()
            .map(|memo| (memo, (real.to_path_buf(), declared)));
        if let Some((memo, key)) = known.as_ref().filter(|_| self.how.scouts()) {
            if let Some(info) = memo.borrow().children.get(key) {
                return Ok(info.clone());
            }
        }
        // A name out of an ELF that reaches a file that is not a regular one is refused unread.
        refuse_unless_regular(&object.obj_path, soname, real, declared)?;
        // A corrupt ELF fails here. A corrupt loader already failed in load_interpreter.
        // A FIFO swapped in after `refuse_unless_regular`'s stat is not waited on (TASK-562).
        let (info, pin) = self.source.read_pinned_in(self.root(), real, declared)?;
        self.resolution.pins.insert(real.to_path_buf(), pin);
        // A library the ELF named must be a shared object: glibc (2.17 to 2.41 at least)
        // fails any other type with "cannot dynamically load executable". The name came out
        // of an ELF: a path, or a bare name found through a search path the ELF set, can
        // point at any host file, which would then ship in the image. Only the operator's
        // --include may stage a file that is not an ELF, or an ELF of another type.
        refuse_unless_library(&object.obj_path, soname, real, info.as_ref(), declared)?;
        if let Some((memo, key)) = known {
            memo.borrow_mut().children.insert(key, info.clone());
        }
        Ok(info)
    }

    // Queue a library the walk took, to walk its own names in turn.
    fn queue_child(&mut self, object: &GlibcObject, hit: Hit, child: ElfInfo, loaded: bool) {
        // An --include'd ELF too: a copy with no pin entry is checked like any other.
        self.resolution
            .elf_types
            .insert(hit.real.clone(), child.e_type);
        if let (true, Some(name)) = (loaded, &child.soname) {
            self.loaded
                .entry(name.clone())
                .or_insert_with(|| hit.real.clone());
        }
        // Each `$ORIGIN` of a search entry puts the whole directory into the next path, so a chain of
        // libraries could double it each time. The loader opens no path this long, and the walk leads
        // from the real directory to the same files.
        let found = if hit.found.as_os_str().len() < PATH_MAX {
            hit.found
        } else {
            let dir = hit
                .found
                .parent()
                .and_then(|dir| canonical_in(self.root(), dir));
            let short = dir.and_then(|dir| Some(dir.join(hit.found.file_name()?)));
            short.unwrap_or(hit.found)
        };
        self.queue.push_back(WalkItem::child_of(
            hit.real,
            found,
            child,
            object.for_children.clone(),
            loaded,
        ));
    }

    // The resolution, with the notes in their order: the gap notes, then the CPU copy notes,
    // then the glibc-hwcaps notes.
    fn finish(mut self) -> Resolution {
        let mut arch_warnings = self.arch_warnings();
        let picks = std::mem::take(&mut self.said.picks);
        arch_warnings.extend(picks.end(LD_CONF, "warnings about"));
        let deprecated = arch_warnings.clone();
        let passed = self.passed_warnings();
        let about = outside_the_root(self.root());
        arch_warnings.extend(passed.map(|text| Line::new(about, text)));
        let kept = self.kept_warning();
        arch_warnings.extend(kept.map(|text| Line::new("copies that the loader skips", text)));
        let mut resolution = self.resolution;
        keep_new(&mut resolution.missing, 0, &mut HashSet::new());
        resolution.deprecated = deprecated;
        resolution.arch_warnings = arch_warnings;
        note_slashes(&mut resolution);
        resolution.needs_host_dir = self.gaps.iter().any(|(gap, libs)| {
            gap.kind == GapKind::HostOrigin
                && gap.owner == self.root_path
                && libs.iter().any(|(_, miss)| miss.is_some())
        });
        for (gap, sonames) in &self.gaps {
            let note = gap.note(sonames);
            if gap.kind == GapKind::ThroughFile {
                let note = Line::new("a search path entry through a file", note);
                resolution.arch_warnings.push(note);
            } else {
                let note = Line::new("a search path entry that the loader does not search", note);
                resolution.notes.push(note);
            }
        }
        resolution.notes.extend(self.cpu_notes);
        resolution.notes.extend(self.hwcaps_notes);
        let of_conf = self.said.hwcaps_notes.end(HWCAPS_COPY, "notes about");
        resolution.notes.extend(of_conf);
        let of_conf = self.said.hwcaps_hints.end(HWCAPS_COPY, "notes about");
        resolution.hints.extend(of_conf);
        let misses = self.said.misses;
        let misses = misses.end("a folder of ld.so.conf", "notes about");
        resolution.hints.extend(misses);
        resolution
    }
}

// The first copy of `soname` in a whole-string directory that ld.so finds through the cache.
// ld.so looks up the NEEDED name there. Each copy that ldconfig does not cache under it adds a hint to
// `not_taken`, but one whose name ldconfig skips is taken (`Cached::Skipped`), and `pack` warns. A file
// whose name passes but that is not regular, or does not read as an ELF, is kept: the walk refuses it
// with its own error. A copy that `fits` refuses is passed over: ld.so takes from the cache only a
// library for its own CPU.
pub(super) fn find_cached(
    soname: &str,
    dirs: impl IntoIterator<Item = impl AsRef<Path>>,
    source: &dyn LinkInfoSource,
    fits: &dyn Fn(&Path) -> bool,
    not_taken: &mut NotTaken,
    root: &Path,
) -> Option<PathBuf> {
    if !is_bare(soname) {
        return None;
    }
    let candidates = dirs.into_iter().map(|dir| dir.as_ref().join(soname));
    for candidate in candidates {
        let Some(real) = real_in(root, &candidate) else {
            continue;
        };
        let why = match cached_as(soname, &candidate, source, root) {
            // Up to 2.7.6 the walk did not know that ldconfig skips the name.
            Cached::Listed | Cached::Skipped if fits(&real) => return Some(candidate),
            Cached::Listed | Cached::Skipped => {
                not_taken.cached.push(candidate.clone());
                not_taken.skipped.push(candidate);
                continue;
            }
            Cached::ByOtherName => {
                let late = if fits(&real) {
                    &mut not_taken.late
                } else {
                    &mut not_taken.late_misfit
                };
                late.get_or_insert_with(|| candidate.clone());
                source.release(root, &candidate);
                continue;
            }
            Cached::No(why) => why,
        };
        // ld.so cannot find this copy, so the walk does not take it from this directory.
        source.release(root, &candidate);
        let hint = format!(
            "`{}` is in {}, a directory whose name holds ':'. ld.so splits RPATH and RUNPATH on \
             ':', so only the image's ld.so.cache can find it there, and ldconfig does not cache \
             it under that name: {why}. Move the library to a directory with no ':' in its \
             name, and list that directory in RUNPATH.",
            escape_for_display(soname),
            printable(candidate.parent().unwrap_or(Path::new("/")))
        );
        let hint = Line::new(
            "a directory whose name holds ':'",
            advice_on(&candidate, hint),
        );
        not_taken.hints.push(hint);
    }
    None
}

// What a search passes over.
#[derive(Default)]
pub(super) struct NotTaken {
    // Why ldconfig would not cache a copy.
    pub(super) hints: Vec<Line>,
    // Each copy that does not fit the binary, in the order of the search.
    skipped: Vec<PathBuf>,
    // Those of `skipped` that `find_cached` took up to 2.9.2.
    cached: Vec<PathBuf>,
    // The first copy for an `--include` in a whole-string directory that does not fit the binary. Up to
    // 2.9.3 the walk took it.
    include: Option<PathBuf>,
    // The first copy that is `Cached::ByOtherName` and fits the binary, and the first that does not fit.
    late: Option<PathBuf>,
    late_misfit: Option<PathBuf>,
}

impl NotTaken {
    // The one of `skipped` that the walk took up to 2.9.2 before any later copy: the first of the right
    // arch or from the cache. With no later copy, it took the first of any.
    fn of_292(&self, root: &Path, arch_fits: impl Fn(&Path) -> bool) -> Option<PathBuf> {
        let mut copies = self.skipped.iter();
        let taken = copies.find(|copy| {
            self.cached.contains(copy) || real_in(root, copy).is_some_and(|at| arch_fits(&at))
        });
        taken.cloned()
    }
}

// Whether ldconfig caches a library under a needed name.
pub(super) enum Cached {
    Listed,
    // By a rule that the walk did not know up to 2.7.6: the name is a `.so` link that starts the
    // DT_SONAME, or the DT_SONAME of a file whose link ldconfig skips. The walk takes such a copy only
    // where it found none before.
    ByOtherName,
    // Not, because `ldcache::cached_name` skips the name.
    Skipped,
    No(String),
}

// Why ldconfig would not cache `candidate` under the name `soname`, or `None` when it would.
pub(super) fn cache_miss(
    soname: &str,
    candidate: &Path,
    source: &dyn LinkInfoSource,
    root: &Path,
) -> Option<String> {
    cached_as(soname, candidate, source, root).miss()
}

impl Cached {
    // Why not.
    pub(super) fn miss(self) -> Option<String> {
        match self {
            Cached::Listed | Cached::ByOtherName => None,
            Cached::Skipped => Some(
                "it skips a name that holds `;` or ends as a temporary file of prelink, rpm or dpkg \
                 does"
                    .to_owned(),
            ),
            Cached::No(why) => Some(why),
        }
    }
}

// Whether ldconfig caches `candidate` under the name `soname`. The image has the real file with a link
// `soname` beside it. A file that is not regular, or does not read as an ELF, has no DT_SONAME here: the
// walk refuses it with its own error.
fn cached_as(soname: &str, candidate: &Path, source: &dyn LinkInfoSource, root: &Path) -> Cached {
    #[cfg(test)]
    let _swapped = tests::swap_before("cache_miss");
    // Read through the walk inside the root, so a link out of a sysroot reads no host file.
    let file = canonical_in(root, candidate).filter(|file| file.is_file());
    let read = file.as_ref().map(|file| source.read_regular_in(root, file));
    let own = match read {
        Some(Ok(Some(info))) => info.soname,
        _ => None,
    };
    let file = file.as_deref().and_then(Path::file_name);
    let file = file.map_or(soname.as_bytes(), OsStr::as_bytes);
    cached_by(soname, own.as_deref(), file)
}

// `cached_as` for a link `soname` to a file with the name `file` and the DT_SONAME `own`.
pub(super) fn cached_by(soname: &str, own: Option<&str>, file: &[u8]) -> Cached {
    let is_own = own.is_none_or(|own| own == soname);
    let cached = |name: &[u8], is_link| {
        let own = own.map(str::as_bytes);
        cached_name(name, own, is_link) == Some(soname.as_bytes())
    };
    let cached = cached(soname.as_bytes(), file != soname.as_bytes()) || cached(file, false);
    let is_dso = is_dso(soname.as_bytes());
    match (cached, is_dso && is_own) {
        (true, true) => Cached::Listed,
        (true, false) => Cached::ByOtherName,
        (false, true) => Cached::Skipped,
        // Restates `is_dso` in words; keep the two in step.
        (false, false) if !is_dso => Cached::No(
            "it caches only names that start with `lib` or `ld-` and hold `.so`, or start with \
             `ld.so.` or `ld64.so.`"
                .to_owned(),
        ),
        (false, false) => {
            let own = escape_for_display(own.unwrap_or_default());
            Cached::No(format!("it lists the file by its SONAME `{own}`"))
        }
    }
}
