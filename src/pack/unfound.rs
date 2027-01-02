//! Whether the image's own loader finds each library that the resolver found, and the same one. The
//! resolver searches the host or a `--sysroot` root, and the image does not have every link of it.
//! Under a root, a search entry can also lead elsewhere: the root's prefix in it is no directory in the
//! image, and `$ORIGIN` follows the place of an added file.

use super::add_binary::{Finds, OpenedBy, Opening};
use super::{prose, shell_pair, PackOptions};
use crate::display::{escape_for_display, printable};
use crate::ldcache;
use crate::resolver::{self, last_list, search_entries, DepEdge, ElfInfo, StartFile};
use crate::stager;
use anyhow::{bail, Context, Result};
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ffi::OsStr;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;

/// What the check needs of the resolution, without its open files.
// Facts of the pack that do not depend on each other.
#[allow(clippy::struct_excessive_bools)]
pub(super) struct Loads {
    // The real path and the image path of the packed binary, then of each `--add-binary` file.
    files: Vec<(PathBuf, PathBuf)>,
    // For each `--add-binary` file, the indexes in `files` of `AddedLibs::openers`.
    openers: Vec<OpenedBy>,
    // By real path.
    objects: BTreeMap<PathBuf, ElfInfo>,
    // The edges of each object, by its real path, each with the image path of the library.
    edges: HashMap<PathBuf, Vec<(DepEdge, PathBuf)>>,
    // The real path of each library of `Resolution::libs`, by its place in the image, so not that of an
    // added one that is only at its `DST`. A library of the host and one of the root can have one place.
    // The stager copies them in the order of `Resolution::libs`, so the last one stays, here too.
    libs: HashMap<PathBuf, PathBuf>,
    // The names that the loader itself answers to, but for the one that each program gives it.
    loader: HashSet<PathBuf>,
    // The value of `$LIB`.
    lib: String,
    default_dirs: Vec<PathBuf>,
    // The `DST` of each `--add-file` and `--add-binary`.
    added: Vec<PathBuf>,
    // The program and the name of each edge that `pack` can have found in a directory with a `:` in its
    // name, where the loader of the host does not look.
    whole_dirs: HashSet<(PathBuf, String)>,
    is_host: bool,
    is_musl: bool,
    // Whether `warnings` tells only of `twins`.
    only_twins: bool,
    // The places of each `--add-binary` library as a library of the image, if its `DST` leads to that
    // file on the host, through a link or as a hard link. A hard link has the real path of the
    // library too, as `--add-binary` must name that one for the place.
    twins: Vec<Vec<(PathBuf, Option<PathBuf>)>>,
    // See `include_links`.
    include_links: BTreeSet<IncludeLink>,
    // See `Resolution::start_refused`.
    start_refused: bool,
}

// On the source, the link `at` leads to the library `lib` by its soname. `staged` is the place of the
// library. Both are paths in the image.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct IncludeLink {
    lib: PathBuf,
    staged: PathBuf,
    at: PathBuf,
}

// How a loader knows a file, so a hard link is the same file too.
fn file_id(real: &Path) -> Option<(u64, u64)> {
    let meta = real.symlink_metadata().ok()?;
    Some((meta.dev(), meta.ino()))
}

// The soname links to each library that only an `--include` names, and not by its soname: beside the
// library, and beside the path that the user gave. `Search::other_library` covers a name that a file
// needs or the user gave. Not a link that leads to another file on the source: there a program did not get
// this library by that name either. The image can still differ, if that other file is not included.
fn include_links(
    program: &Path,
    resolution: &resolver::Resolution,
    root: &Path,
) -> BTreeSet<IncludeLink> {
    let soname = |lib: &Path| {
        let name = resolution.objects.get(lib)?.info.soname.as_deref();
        name.filter(|name| !name.is_empty() && resolver::is_bare(name))
    };
    let searched = resolution.edges.iter().filter(|e| {
        let name = e.to.as_deref().and_then(soname);
        e.declared || name == Some(&e.soname)
    });
    let searched: HashSet<_> = searched.filter_map(|e| e.to.as_deref()).collect();
    let is_include = |e: &DepEdge| !e.declared && e.from == program;
    let given = resolution.opened_paths();
    let given = given.filter_map(|(e, at, lib)| is_include(e).then_some((at, lib)));
    let includes = resolution.edges.iter().filter(|e| is_include(e));
    let beside = includes.filter_map(|e| Some((e.to.clone()?, e.to.as_deref()?)));
    let paths = given.chain(beside);
    let links = paths.filter(|(_, lib)| !searched.contains(lib));
    let links = links.filter_map(|(path, lib)| {
        let at = path.with_file_name(soname(lib)?);
        let leads = file_id(&resolver::canonical_in(root, &at)?)?;
        (at != lib && file_id(lib) == Some(leads)).then(|| IncludeLink {
            lib: lib.to_path_buf(),
            staged: resolution.image_path(lib),
            at: resolution.image_path(&at),
        })
    });
    links.collect()
}

// See `Loads::whole_dirs`. `lib` is the value of `$LIB`, and `libraries` has the `DST` of each added
// library.
fn whole_dirs(
    resolution: &resolver::Resolution,
    libraries: &HashSet<PathBuf>,
    root: &Path,
    lib: &str,
) -> HashSet<(PathBuf, String)> {
    let mut found = Vec::new();
    for (real, object) in &resolution.objects {
        let (info, at) = (&object.info, resolution.image_path(real));
        let lists = [&info.rpaths, &info.runpaths].into_iter();
        let lists = lists.flat_map(|raw| last_list(raw));
        // A longer one can expand to gigabytes, so this does not look at it.
        for list in lists.filter(|list| list.contains(':') && list.len() < 4096) {
            for dir in resolver::loader_paths(list, &at, info, lib) {
                if stager::end_of_links(root, &dir).is_some_and(|end| end.is_dir()) {
                    found.push((real, at.clone(), dir));
                }
            }
        }
    }
    let edges = resolution.edges.iter().filter(|e| e.searched.is_none());
    let unsure = edges.filter(|e| {
        // A library inherits the RPATH of its program, and an added one that of any program.
        let mut dirs = found.iter().filter(|(real, at, _)| {
            **real == e.from || *at == e.program || libraries.contains(&e.program)
        });
        dirs.any(|(.., dir)| stager::opens_file(root, &dir.join(&e.soname)))
    });
    unsure
        .map(|e| (e.program.clone(), e.soname.clone()))
        .collect()
}

// An object that the loader has opened, at its path in the image.
struct Opened<'a> {
    real: PathBuf,
    at: PathBuf,
    // The RPATHs of the objects that led to it, the nearest one first.
    rpath: Rc<[Rc<Dirs<'a>>]>,
}

// The RPATH or the RUNPATH of an object at `at`. Each directory is made when it is read, because a
// list of 1 MiB can expand to gigabytes.
struct Dirs<'a> {
    entries: Vec<&'a str>,
    // The indexes of the entries that lead to a directory of the image. Most of a long list leads to
    // none, and each name goes over it.
    present: OnceCell<Vec<usize>>,
    at: PathBuf,
    info: &'a ElfInfo,
    is_musl: bool,
}

impl<'a> Dirs<'a> {
    // One path, the RUNPATH if there is one, which musl ignores if it holds a token but `$ORIGIN`.
    fn for_musl(info: &'a ElfInfo, at: &Path) -> Self {
        let raw = last_list(resolver::musl_lists(info)).iter();
        let raw = raw.filter(|list| resolver::other_token(list).is_none());
        let entries = raw.flat_map(|list| list.split([':', '\n']));
        Self {
            entries: entries.filter(|entry| !entry.is_empty()).collect(),
            present: OnceCell::new(),
            at: at.to_path_buf(),
            info,
            is_musl: true,
        }
    }

    // The loader uses only the last list of a file, and ignores a wholly empty string.
    fn new(raw: &'a [String], at: &Path, info: &'a ElfInfo) -> Self {
        let mut seen = HashSet::new();
        let entries = search_entries(last_list(raw));
        let entries = entries.filter(|entry| !entry.is_empty() && seen.insert(*entry));
        Self {
            entries: entries.collect(),
            present: OnceCell::new(),
            at: at.to_path_buf(),
            info,
            is_musl: false,
        }
    }

    fn read(&self, entry: &str, lib: &str) -> Vec<PathBuf> {
        if self.is_musl {
            return resolver::musl_entry_dirs(entry, &self.at);
        }
        resolver::loader_paths(entry, &self.at, self.info, lib)
    }

    // Whether it names the same directories, so an RPATH that each library repeats does not add up.
    fn repeats(&self, other: &Dirs) -> bool {
        let fixed = || !self.entries.iter().any(|entry| entry.contains('$'));
        self.entries == other.entries && (self.at.parent() == other.at.parent() || fixed())
    }
}

// The directories of a search to go over: all, or those that the image can have.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Which {
    Every,
    Present,
}

// The RPATHs, the LD_LIBRARY_PATH and the RUNPATH that the loader searches for an object. For musl, the
// first has the RUNPATHs too.
type Lists<'b> = (&'b [Rc<Dirs<'b>>], &'b [PathBuf], &'b Dirs<'b>);

// One process: what it has loaded, and where its loader searches for every object.
#[derive(Clone)]
struct Process<'a> {
    // The `program` of its edges.
    program: PathBuf,
    // The program, if its edges are those of an added library that it opens, and which of them.
    opener: Option<(&'a Path, &'a Finds)>,
    // The names that need no search, each with its tokens expanded.
    names: HashSet<PathBuf>,
    // The files, so that a library that names itself by ever longer paths is loaded once: the staged
    // file, or for a library that the loader misses its file in the root.
    files: HashSet<PathBuf>,
    // The loader expands it once, with the `$ORIGIN` of the program.
    library_path: Rc<[PathBuf]>,
    default_dirs: Rc<[PathBuf]>,
    // Whether something that it loads at its start can open a library by its path.
    opens: bool,
}

/// The staged image, and what of its config the loader reads.
pub(super) struct Image<'a> {
    pub(super) dest: &'a Path,
    pub(super) workdir: Option<&'a str>,
    pub(super) env: &'a [String],
    /// See `stager::RuntimeResult::lost_libs`.
    pub(super) lost: &'a HashSet<PathBuf>,
}

impl Image<'_> {
    /// The directories that the loader reads in `LD_LIBRARY_PATH` for the program that the image
    /// holds at `at`. `lib` is the value of `$LIB`.
    pub(super) fn library_path(&self, at: &Path, info: &ElfInfo, lib: &str) -> Vec<PathBuf> {
        // The loader reads a relative path from the working directory.
        let workdir = Path::new("/").join(self.workdir.unwrap_or("/"));
        let at = self.program_at(at);
        let env = self.env.iter();
        let mut env = env.filter_map(|var| var.strip_prefix("LD_LIBRARY_PATH="));
        // The image keeps the last one. An empty entry is the working directory, but the loader
        // ignores an empty list.
        let env = env.next_back().filter(|list| !list.is_empty());
        if info.is_musl() {
            // musl skips an empty entry, and expands no token.
            let entries = env.into_iter().flat_map(|list| list.split([':', '\n']));
            let entries = entries.filter(|entry| !entry.is_empty());
            return entries.map(|entry| workdir.join(entry)).collect();
        }
        let entries = env.into_iter().flat_map(|list| list.split([':', ';']));
        entries
            .flat_map(|entry| resolver::loader_paths(entry, &at, info, lib))
            .map(|dir| workdir.join(dir))
            .collect()
    }

    // The kernel names the program by its path with no link.
    fn program_at(&self, at: &Path) -> PathBuf {
        self.plain(at).unwrap_or_else(|| at.to_path_buf())
    }

    // `at` with each link of the image followed, but for its last part, and with no `..`. `None` if a
    // `..` leaves a folder that the image does not have.
    fn plain(&self, at: &Path) -> Option<PathBuf> {
        let staged = stager::staged_path(self.dest, at, false).ok()?;
        Some(Path::new("/").join(staged.strip_prefix(self.dest).ok()?))
    }
}

impl Loads {
    /// `None` for a musl program of the host with no such twin, as `warnings` then has none. Nor does
    /// its image give a soname link to another file: musl has no `ldconfig`, and each file of the host
    /// keeps its own path.
    pub(super) fn new(
        program: &StartFile,
        (added, openers): (&[StartFile], Vec<OpenedBy>),
        resolution: &resolver::Resolution,
        opts: &PackOptions,
    ) -> Option<Self> {
        let only_twins = opts.sysroot.is_host() && resolution.musl.is_some();
        Self::with(program, (added, openers), resolution, opts, only_twins)
    }

    /// For the tini of `--init`, whose libraries `pack` adds only if its loader finds them, also for
    /// musl on the host.
    pub(super) fn of_tini(
        tini: &StartFile,
        resolution: &resolver::Resolution,
        opts: &PackOptions,
    ) -> Option<Self> {
        Self::with(tini, (&[], Vec::new()), resolution, opts, false)
    }

    fn with(
        program: &StartFile,
        (added, openers): (&[StartFile], Vec<OpenedBy>),
        resolution: &resolver::Resolution,
        opts: &PackOptions,
        only_twins: bool,
    ) -> Option<Self> {
        let sysroot = opts.sysroot();
        let (is_host, is_musl) = (sysroot.root().is_host(), resolution.musl.is_some());
        let packed = (program.path.clone(), resolution.image_path(&program.path));
        let added = opts.add_binaries.iter().zip(added);
        let added: Vec<_> = added
            .map(|(add, read)| (read.path.clone(), add.dst.clone()))
            .collect();
        let root = sysroot.root().path();
        let twins = added.iter().map(|(real, dst)| {
            let file = file_id(real);
            let is_file = |path: &Path| path == real || (file.is_some() && file_id(path) == file);
            let leads = resolver::canonical_in(root, &stager::under(root, dst));
            let libs = resolution.libs.iter().map(|lib| &lib.path);
            let twins = libs.filter(|lib| is_file(lib));
            let twins = twins.filter(|_| leads.as_deref().is_some_and(is_file));
            twins
                .map(|lib| {
                    let source = (lib != real).then(|| lib.clone());
                    (resolution.image_path(lib), source)
                })
                .collect()
        });
        let twins: Vec<Vec<_>> = twins.collect();
        if only_twins && twins.iter().all(Vec::is_empty) {
            return None;
        }
        let objects = resolution.objects.iter();
        let mut edges: HashMap<_, Vec<_>> = HashMap::new();
        for edge in &resolution.edges {
            if let Some(to) = &edge.to {
                let of = edges.entry(edge.from.clone()).or_default();
                let mut edge = edge.clone();
                // The walk of musl leaves it empty for the packed program.
                if is_musl && edge.program.as_os_str().is_empty() {
                    edge.program.clone_from(&packed.1);
                }
                of.push((edge, resolution.image_path(to)));
            }
        }
        let loader = resolution.interpreter.iter().flat_map(|interp| {
            let own = resolution.objects.get(&interp.source);
            let own = own.and_then(|object| object.info.soname.as_ref());
            own.map(PathBuf::from)
                .into_iter()
                .chain([interp.image_path.clone()])
        });
        let lib = resolver::lib_value(&sysroot, &program.object.info);
        let libraries = opts.add_binaries.iter().zip(&openers);
        let libraries = libraries.filter(|(_, openers)| !openers.is_empty());
        let libraries = libraries.map(|(add, _)| add.dst.clone()).collect();
        // musl splits each list at a `:`, also one from `$ORIGIN`.
        let whole_dirs = if is_musl {
            HashSet::new()
        } else {
            whole_dirs(resolution, &libraries, root, &lib)
        };
        Some(Self {
            files: std::iter::once(packed).chain(added).collect(),
            openers,
            objects: objects
                .map(|(real, object)| (real.clone(), object.info.clone()))
                .collect(),
            edges,
            libs: (resolution.libs.iter())
                .map(|lib| (resolution.image_path(&lib.path), lib.path.clone()))
                .collect(),
            loader: loader.collect(),
            lib,
            whole_dirs,
            default_dirs: sysroot.image_default_dirs(),
            added: {
                let files = opts.add_files.iter().chain(&opts.add_binaries);
                files.map(|add| add.dst.clone()).collect()
            },
            is_host,
            is_musl,
            only_twins,
            twins,
            include_links: include_links(&program.path, resolution, root),
            start_refused: resolution.start_refused,
        })
    }

    /// A warning for each library that the loader does not find in the staged image, with the
    /// `--add-file` that puts it where the loader looks, for each one in whose place it opens another
    /// library of the image, for each `--include` one whose soname link leads to another file there, and
    /// for each added one that a program can load twice because its `DST` leads to the library on the
    /// host, by a link or a hard link. With `only_twins`, only the last kind.
    ///
    /// Then those that say that a program cannot start, but for a need that another line tells 3.0
    /// refuses.
    pub(super) fn warnings(&self, image: &Image) -> (Vec<String>, Vec<String>) {
        let Some((packed, added)) = self.files.split_first() else {
            return Default::default();
        };
        // Each look at a path starts at this folder.
        let _held = resolver::hold_root(image.dest, None);
        let mut search = Search {
            loads: self,
            image,
            cache_file: &OnceCell::new(),
            cache: OnceCell::new(),
            default_dirs: self.default_dirs_of(image.dest).into(),
            staged: self.staged(image.dest),
            quiet: self.only_twins,
            warnings: Vec::new(),
            no_start: Vec::new(),
            joined: Vec::new(),
        };
        let (main, rpath) = search.program(packed, !self.start_refused);
        let mut programs = BTreeMap::from([(0, (main.clone(), rpath.clone()))]);
        for (i, program) in self.files.iter().enumerate().skip(1) {
            let info = self.objects.get(&program.0);
            if info.is_some_and(|info| info.interpreter.is_some()) {
                programs.insert(i, search.program(program, true));
            }
        }
        let packed_at = &packed.1;
        for (i, (process, _)) in &programs {
            search.note_twins(&self.files[*i].1, process);
        }
        // The packed program opens an `--include` library, or an added one, after its start.
        let edges = self.edges.get(&packed.0).into_iter().flatten();
        let includes = edges.filter(|(edge, _)| !edge.declared);
        for include in includes.clone() {
            search.include(packed, include, &main, &rpath);
        }
        for link in &self.include_links {
            search.include_link(link);
        }
        let includes = includes.filter_map(|(e, at)| Some((e.to.clone()?, at.clone())));
        // No program finds all that such a library needs, or the image has other copies.
        let unopened = added.iter().enumerate().filter(|(i, _)| {
            let is_program = programs.contains_key(&(i + 1));
            !is_program && self.openers.get(*i).is_none_or(Vec::is_empty)
        });
        for (real, at) in includes.chain(unopened.map(|(_, file)| file.clone())) {
            let effect = Effect::of(format!("a program cannot open {}", prose(&at)));
            let rpath = rpath.clone();
            let mut process = main.clone();
            search.walk(Opened { real, at, rpath }, &mut process, &effect);
            search.note_twins(packed_at, &process);
        }
        for ((real, at), openers) in added.iter().zip(&self.openers) {
            for Opening {
                program: opener,
                after,
                finds,
            } in openers
            {
                let Some((process, rpath)) = programs.get(opener) else {
                    continue;
                };
                let mut process = process.clone();
                // What it does not find for them, it tells in their own turn.
                let quiet = std::mem::replace(&mut search.quiet, true);
                for i in after {
                    let (real, at) = self.files[i + 1].clone();
                    let rpath = rpath.clone();
                    let effect = Effect::of(String::new());
                    search.walk(Opened { real, at, rpath }, &mut process, &effect);
                }
                search.quiet = quiet;
                let program = &self.files[*opener].1;
                let effect = Effect {
                    program: Some(prose(program)),
                    what: format!(" cannot open {}", prose(at)),
                    no_start: false,
                };
                let mut process = Process {
                    program: at.clone(),
                    opener: Some((program, finds)),
                    ..process
                };
                let library = Opened {
                    real: real.clone(),
                    at: at.clone(),
                    rpath: rpath.clone(),
                };
                search.walk(library, &mut process, &effect);
                search.note_twins(program, &process);
            }
        }
        let joined = search.joined.into_iter();
        let joined = joined.map(|(head, programs, tail)| head + &some_of(&programs) + &tail);
        let warnings = search.warnings.into_iter().chain(joined).collect();
        (warnings, search.no_start)
    }

    // The real path of the library that each file of the staged image is, for the files that the places of
    // the libraries open. Two places can open one file, for example if one is of an `--add-binary` library
    // that is only at its `DST`, and holds a soname link to the other. Then the file is the library that
    // was copied there. A file that only one place opens counts as the library of that place.
    fn staged(&self, dest: &Path) -> HashMap<PathBuf, PathBuf> {
        let edges = self.edges.values().flatten();
        let places: BTreeSet<_> = edges
            .filter_map(|(edge, at)| Some((at, edge.to.as_ref()?)))
            .collect();
        let mut found: HashMap<_, Vec<_>> = HashMap::new();
        for (at, to) in places {
            if let Some(file) = stager::opened_file(dest, at) {
                found.entry(file).or_default().push((at, to));
            }
        }
        let is_copy = |file: &Path, (at, to): (&PathBuf, &PathBuf)| {
            self.libs.get(at) == Some(to)
                || self.added_at(to, dest).any(|(_, opened)| opened == file)
        };
        let found = found.into_iter().filter_map(|(file, places)| {
            let to = match places[..] {
                [(_, to)] => to,
                // With no copy among them, this cannot tell.
                _ => places.into_iter().find(|place| is_copy(&file, *place))?.1,
            };
            Some((file, to.clone()))
        });
        found.collect()
    }

    // Each place of the packed binary or of the `--add-binary` file `real`, and the file that it opens.
    fn added_at<'a>(
        &'a self,
        real: &'a Path,
        dest: &'a Path,
    ) -> impl Iterator<Item = (&'a Path, PathBuf)> + 'a {
        let files = self.files.iter().filter(move |(path, _)| path == real);
        files.filter_map(move |(_, at)| Some((&**at, stager::opened_file(dest, at)?)))
    }

    // The directories that the image's loader has built in: that of its libc with and without `usr`,
    // and on a multiarch system `lib` too. With the libc elsewhere they are not known, so each one
    // that the resolver searches counts.
    fn default_dirs_of(&self, dest: &Path) -> Vec<PathBuf> {
        let own = ["/", "/usr"].map(|dir| Path::new(dir).join(&self.lib));
        if !own
            .iter()
            .any(|dir| stager::opens_file(dest, &dir.join("libc.so.6")))
        {
            return self.default_dirs.clone();
        }
        let multiarch = self.lib.starts_with("lib/");
        let more = ["/lib", "/usr/lib"].map(PathBuf::from);
        own.into_iter()
            .chain(more.into_iter().filter(|_| multiarch))
            .collect()
    }
}

type Paths<'a> = HashMap<&'a [u8], Vec<&'a [u8]>>;

struct Search<'a> {
    loads: &'a Loads,
    image: &'a Image<'a>,
    // The bytes that `cache` borrows.
    cache_file: &'a OnceCell<Vec<u8>>,
    // The paths for each name. `None` if the cache does not tell.
    cache: OnceCell<Option<Paths<'a>>>,
    default_dirs: Rc<[PathBuf]>,
    // See `Loads::staged`.
    staged: HashMap<PathBuf, PathBuf>,
    // Whether to drop what the loader misses.
    quiet: bool,
    warnings: Vec<String>,
    // Those of `warnings` that `--smoke` names 3.0 for.
    no_start: Vec<String>,
    // The warnings that can hold for many programs: the text before them, they, and the text after.
    joined: Vec<(String, Vec<String>, String)>,
}

// What a missing library does. With a `program`, the warnings of all such programs are one.
struct Effect {
    program: Option<String>,
    what: String,
    // Whether it goes to `Search::no_start`.
    no_start: bool,
}

impl Effect {
    fn of(what: String) -> Self {
        Self {
            program: None,
            what,
            no_start: false,
        }
    }
}

// The first of `programs`, and how many more there are.
fn some_of(programs: &[String]) -> String {
    const NAMED: usize = 3;
    let more = programs.len().saturating_sub(NAMED);
    let named = programs[..programs.len() - more].join(", ");
    if more == 0 {
        return named;
    }
    format!("{named} and {more} more")
}

// The file that the loader opens for a name.
struct Hit {
    file: PathBuf,
    at: PathBuf,
    from_cache: bool,
}

impl<'a> Search<'a> {
    // Walk a program from its start. Returns the process then, and its RPATH. `no_start` is that of its
    // `Effect`.
    fn program(
        &mut self,
        (real, at): &(PathBuf, PathBuf),
        no_start: bool,
    ) -> (Process<'a>, Rc<[Rc<Dirs<'a>>]>) {
        let info = self.loads.objects.get(real);
        let library_path = info.map_or(Vec::new(), |info| {
            self.image.library_path(at, info, &self.loads.lib)
        });
        let musl = info.filter(|_| self.loads.is_musl);
        let default_dirs = musl.map(|info| resolver::musl_image_dirs(self.image.dest, info).into());
        let own = info.and_then(|info| info.loader_name.as_ref());
        let names = self.loads.loader.iter().cloned();
        let mut process = Process {
            program: at.clone(),
            opener: None,
            names: names.chain(own.map(PathBuf::from)).collect(),
            files: HashSet::new(),
            library_path: library_path.into(),
            default_dirs: default_dirs.unwrap_or_else(|| self.default_dirs.clone()),
            opens: false,
        };
        let at = self.image.program_at(at);
        let effect = Effect {
            no_start,
            ..Effect::of(format!("{} cannot start", prose(&at)))
        };
        let rpath = info.map_or(Rc::default(), |info| {
            self.rpath_below(info, &at, &Rc::default())
        });
        let program = Opened {
            real: real.clone(),
            at,
            rpath: Rc::default(),
        };
        self.walk(program, &mut process, &effect);
        let reals = process
            .files
            .iter()
            .filter_map(|file| self.staged.get(file));
        let mut objects = reals
            .chain([real])
            .filter_map(|real| self.loads.objects.get(real));
        // These two define `dlopen`.
        let defines =
            |info: &ElfInfo| info.libc.is_some() || info.soname.as_deref() == Some("libdl.so.2");
        process.opens = objects.any(|info| info.uses_dlopen && !defines(info));
        (process, rpath)
    }

    // Warn of each added library that the image holds twice, if the program at `program` can load both:
    // it has one, and opens the other by its path. On the host, both paths lead to one file.
    fn note_twins(&mut self, program: &Path, process: &Process) {
        if !process.opens {
            return;
        }
        let loads = self.loads;
        let file = |at: &Path| stager::opened_file(self.image.dest, at);
        // If the `DST` is the place of a library that a file needs, the image needs both copies.
        let files = loads.files[1..].iter().zip(&loads.twins);
        let files = files.filter(|((_, dst), twins)| {
            let added = file(dst);
            added.is_none() || twins.iter().all(|(twin, _)| file(twin) != added)
        });
        let pairs = files.flat_map(|((_, dst), twins)| twins.iter().map(move |twin| (dst, twin)));
        for (dst, (twin, source)) in pairs {
            if file(dst).is_none() || !file(twin).is_some_and(|lib| process.files.contains(&lib)) {
                continue;
            }
            let (dst, twin) = (printable(dst), printable(twin));
            let lib = source.as_deref();
            let source = lib.map(printable);
            let source = source.map_or(String::new(), |lib| format!("the SRC to {lib} and "));
            let tail = format!(
                " can load both copies, by opening {dst}. For one copy, set {source}the DST to {twin}, \
                 and open the library there"
            );
            let tail = resolver::advice_on(lib.unwrap_or(Path::new("/")), tail);
            self.join_warning(
                format!(
                    "the image has {twin} a second time at {dst}, which leads to the same file on the \
                     host. So "
                ),
                printable(program),
                tail,
            );
        }
    }

    fn expand(&self, text: &str, at: &Path, info: &ElfInfo) -> Vec<PathBuf> {
        if self.loads.is_musl {
            return vec![text.into()];
        }
        resolver::loader_paths(text, at, info, &self.loads.lib)
    }

    // The name by which glibc knows a library, however it was found. musl does not.
    fn own_name(&self, info: &ElfInfo) -> Option<PathBuf> {
        let soname = info.soname.as_ref().filter(|_| !self.loads.is_musl);
        soname.map(PathBuf::from)
    }

    // The lists that an object at `at` searches and hands on: its own one before those of `above`. For
    // glibc, those are the RPATHs, and the loader ignores its own one if it has a RUNPATH.
    fn rpath_below(
        &self,
        info: &'a ElfInfo,
        at: &Path,
        above: &Rc<[Rc<Dirs<'a>>]>,
    ) -> Rc<[Rc<Dirs<'a>>]> {
        let is_musl = self.loads.is_musl;
        let own = if is_musl {
            Dirs::for_musl(info, at)
        } else {
            Dirs::new(&info.rpaths, at, info)
        };
        if own.entries.is_empty() || !is_musl && !info.runpaths.is_empty() {
            return above.clone();
        }
        let above = above.iter().filter(|list| !own.repeats(list)).cloned();
        let above: Vec<_> = above.collect();
        std::iter::once(Rc::new(own)).chain(above).collect()
    }

    // Load `first` and all that it needs, breadth first as the loader does.
    fn walk(&mut self, first: Opened<'a>, process: &mut Process, effect: &Effect) {
        let file = stager::opened_file(self.image.dest, &first.at);
        if !process.files.insert(file.unwrap_or(first.at.clone())) {
            return;
        }
        let mut queue = VecDeque::from([first]);
        while let Some(object) = queue.pop_front() {
            let Some(info) = self.loads.objects.get(&object.real) else {
                continue;
            };
            process.names.extend(self.own_name(info));
            let rpath = self.rpath_below(info, &object.at, &object.rpath);
            let runpath = Dirs::new(&info.runpaths, &object.at, info);
            let library_path = process.library_path.clone();
            for name in &info.needed {
                if self.loads.is_musl && resolver::musl_reserved(name) {
                    continue;
                }
                let names = self.expand(name, &object.at, info);
                // The usual one, if `$PLATFORM` gives it more.
                if !names
                    .first()
                    .is_some_and(|name| process.names.insert(name.clone()))
                {
                    continue;
                }
                let lists = (&*rpath, &*library_path, &runpath);
                let found = self.needed(&object, name, &names, lists, process, effect);
                let Some((real, at, file)) = found else {
                    continue;
                };
                // Known before the next name, as the loader opens the libraries in this order.
                let child = self.loads.objects.get(&real);
                process
                    .names
                    .extend(child.and_then(|child| self.own_name(child)));
                if process.files.insert(file) {
                    let rpath = rpath.clone();
                    queue.push_back(Opened { real, at, rpath });
                }
            }
        }
    }

    // The library that `object` gets for `name`, which the loader reads as one of `names`: its real
    // path, where the loader opens it, and its key in `Process::files`. With a warning if it opens
    // none or another one. After one for none, it goes on as if the image had it where that says.
    fn needed(
        &mut self,
        object: &Opened,
        name: &str,
        names: &[PathBuf],
        lists: Lists,
        process: &Process,
        effect: &Effect,
    ) -> Option<(PathBuf, PathBuf, PathBuf)> {
        let edges = self.loads.edges.get(&object.real)?;
        let edges = edges.iter().filter(|(e, _)| e.soname == name && e.declared);
        let edges: Vec<_> = edges.collect();
        let (edge, staged) = edges.first()?;
        let to = edge.to.clone()?;
        let bare = names
            .iter()
            .all(|name| resolver::is_bare(&name.to_string_lossy()));
        let tried = |which| self.paths(object, lists, names, bare, which);
        let mut hit = self.open(tried(Which::Present), names, bare, process, true);
        // If the library that `pack` found is such a file, it found no better one, so its place counts.
        if hit.is_none() && self.passes_over(staged) {
            hit = self.open(tried(Which::Present), names, bare, process, false);
        }
        if let Some(hit) = hit {
            // Two programs can lead an added library to two files.
            let finds = |e: &DepEdge| {
                let find = || (e.from.clone(), e.soname.clone(), e.to.clone());
                process
                    .opener
                    .is_none_or(|(_, finds)| finds.contains(&find()))
            };
            let mut own = edges.iter();
            let own = own.find(|(e, _)| e.program == process.program && finds(e));
            let warning = own.and_then(|(edge, staged)| {
                self.other_library(edge, staged, &hit, tried(Which::Present), process)
            });
            self.warn_of_other(warning, process);
            // Two programs can find a library of one name in two places.
            let same = edges.iter().find(|(_, staged)| *staged == hit.at);
            let to = same.and_then(|(edge, _)| edge.to.clone()).unwrap_or(to);
            let to = self.staged.get(&hit.file).cloned().unwrap_or(to);
            return Some((to, hit.at, hit.file));
        }
        if bare {
            self.cache()?;
        }
        // For a pack from the host, only a bare name gets this warning.
        if self.loads.is_host && !bare {
            return None;
        }
        // `token_warnings` covers the first kind. For an image `workdir_warnings` covers the other, and
        // with `--no-build` the working directory is not known.
        if edge.as_written || Path::new(name).is_relative() && !bare && edge.opened.is_none() {
            return None;
        }
        let known = self.is_refused(&object.real, &to, staged);
        let needs = format!("{} needs `{}`", prose(&object.at), prose(Path::new(name)));
        if self.is_blocked(staged) {
            let place = prose(staged);
            self.warn_of(
                format!("{needs}. Another file or link is in the way of {place}, so "),
                effect,
                ". Leave that one out, or give it another DST",
                known,
            );
            return Some((to.clone(), staged.clone(), to));
        }
        // --add-file takes no `..` in DST.
        let tried = || {
            let defaults = self.defaults(process, if bare { names } else { &[] });
            tried(Which::Every).chain(defaults)
        };
        let first = tried().next()?;
        // Not where a file is that the loader passes over: it stays there.
        let free = tried().filter(|at| !self.passes_over(at));
        let found = free
            .chain(tried())
            .find_map(|at| Some((self.image.plain(&at)?, at)));
        let (dst, at, folders) = match found {
            Some((dst, at)) => (dst, at, String::new()),
            None => (
                stager::lexical_image_path(Path::new("/"), &first),
                first.clone(),
                format!(
                    ". The loader opens it as {}, so the image also needs each folder before a `..`",
                    prose(&first)
                ),
            ),
        };
        // Both paths can hold text from a crafted file, and the option is there to be pasted.
        // Nor can it name a file of an image.
        let pair = shell_pair(&to, &dst).filter(|_| resolver::path_in_image(&to).is_none());
        let fix = match pair {
            Some(pair) => format!("`--add-file {pair}`{folders}"),
            None if resolver::path_in_image(&to).is_some() => format!(
                "add {} with --add-file SRC:DST, where DST is {}{folders}",
                prose(&to),
                prose(&dst),
            ),
            None => format!(
                "add {} with --add-file SRC:DST, where DST is {}{folders}. A path holds characters \
                 that cannot be pasted safely, so no command is given",
                prose(&to),
                prose(&dst),
            ),
        };
        let place = prose(staged);
        let why = if self.image.lost.contains(&to) {
            format!("In the image, another file replaced it at {place}")
        } else {
            format!("The image has it at {place}, where the loader does not look for it")
        };
        self.warn_of(
            format!("{needs}. {why}, so "),
            effect,
            &resolver::advice_on(&to, format!(". Put it where the loader looks: {fix}")),
            known,
        );
        Some((to.clone(), at, to))
    }

    // Whether another line says that 3.0 refuses the library at `to`, or `from`, which needs it: one of
    // another architecture, byte order or ARM float type (`Resolution::arch_warnings`), or one in a
    // directory that the image's ld.so.conf leaves out (`stager::left_out_warnings`).
    fn is_refused(&self, from: &Path, to: &Path, staged: &Path) -> bool {
        let own = self.loads.objects.get(&self.loads.files[0].0);
        let is_foreign = |real: &Path| {
            let info = self.loads.objects.get(real);
            info.is_some_and(|info| own.is_none_or(|own| !info.fits(own)))
        };
        let dir = staged.parent().unwrap_or(staged).as_os_str();
        let left_out = dir.as_bytes().contains(&b'\n')
            && own.is_some_and(|own| own.machine == resolver::host_machine());
        left_out || is_foreign(from) || is_foreign(to)
    }

    // Once for each warning.
    fn warn(&mut self, warning: Option<String>) {
        if self.quiet {
            return;
        }
        let warning = warning.filter(|warning| !self.warnings.contains(warning));
        self.warnings.extend(warning);
    }

    // `known` is that of `is_refused`.
    fn warn_of(&mut self, head: String, effect: &Effect, tail: &str, known: bool) {
        let Some(program) = &effect.program else {
            let warning = head + &effect.what + tail;
            if effect.no_start && !known && !self.quiet && !self.no_start.contains(&warning) {
                self.no_start.push(warning.clone());
            }
            return self.warn(Some(warning));
        };
        if !self.quiet {
            self.join_warning(head, program.clone(), effect.what.clone() + tail);
        }
    }

    // One warning for all programs with the same `head` and `tail`.
    fn join_warning(&mut self, head: String, program: String, tail: String) {
        let mut known = self.joined.iter_mut();
        match known.find(|(h, _, t)| *h == head && *t == tail) {
            Some((_, programs, _)) if programs.contains(&program) => {}
            Some((_, programs, _)) => programs.push(program),
            None => self.joined.push((head, vec![program], tail)),
        }
    }

    // Whether a dangling link is at `at`, or a file or such a link where a directory of `at` must be.
    fn is_blocked(&self, at: &Path) -> bool {
        let dest = self.image.dest;
        let is_link =
            |at: &Path| stager::staged_path(dest, at, false).is_ok_and(|p| p.is_symlink());
        let is_dir = |at: &Path| stager::end_of_links(dest, at).is_some_and(|end| end.is_dir());
        let mut dirs = at.ancestors().skip(1);
        !stager::opens_file(dest, at)
            && (is_link(at)
                || dirs.any(|dir| stager::opens_file(dest, dir) || is_link(dir) && !is_dir(dir)))
    }

    // Whether the image has nothing at `at`, found with one call where it can.
    fn misses(&self, at: &Path) -> bool {
        resolver::surely_missing(self.image.dest, &stager::under(self.image.dest, at))
    }

    // Whether the image has a file at `at` that a search of the loader passes over, because it is for
    // another architecture. musl's loader stops there.
    fn passes_over(&self, at: &Path) -> bool {
        let program = self.loads.objects.get(&self.loads.files[0].0);
        let program = program.filter(|_| !self.loads.is_musl);
        program.is_some_and(|program| {
            // A file swapped for a FIFO since does not block the open.
            let file = stager::opened_file(self.image.dest, at)
                .and_then(|file| resolver::open_in(Path::new("/"), &file, true).ok());
            file.is_some_and(|file| resolver::passed_over(file, program))
        })
    }

    // Where the loader looks for one of `names` before the cache, or for a name with a `/`. It reads a
    // relative path from the working directory.
    fn paths<'b>(
        &'b self,
        object: &Opened,
        lists: Lists<'b>,
        names: &'b [PathBuf],
        bare: bool,
        which: Which,
    ) -> impl Iterator<Item = PathBuf> + use<'a, 'b> {
        let dirs = bare.then(|| self.search_dirs(object, lists, which));
        let no_dir = (!bare).then(PathBuf::new);
        self.join(dirs.into_iter().flatten().chain(no_dir), names)
    }

    fn workdir(&self) -> PathBuf {
        Path::new("/").join(self.image.workdir.unwrap_or("/"))
    }

    fn join<'b>(
        &self,
        dirs: impl Iterator<Item = PathBuf> + 'b,
        names: &'b [PathBuf],
    ) -> impl Iterator<Item = PathBuf> + 'b {
        let workdir = self.workdir();
        dirs.flat_map(move |dir| {
            let dir = workdir.join(dir);
            names.iter().map(move |name| dir.join(name))
        })
    }

    // Where the loader looks for a bare name last.
    fn defaults<'b>(
        &'b self,
        process: &'b Process,
        names: &'b [PathBuf],
    ) -> impl Iterator<Item = PathBuf> + 'b {
        self.join(process.default_dirs.iter().cloned(), names)
    }

    // What the loader opens for one of `names`: at one of `tried`, or for a bare one also through the
    // cache and then in the default directories. `None` too if the cache does not tell. With `skips`,
    // the search for a bare name goes on past a file of `passes_over`, as the loader's does.
    fn open(
        &self,
        mut tried: impl Iterator<Item = PathBuf>,
        names: &[PathBuf],
        bare: bool,
        process: &Process,
        skips: bool,
    ) -> Option<Hit> {
        // A real cache lists a few paths for a name. A crafted one can list any number.
        const MAX: usize = 100;
        let open = |from_cache| {
            move |at: PathBuf| {
                let there = !self.misses(&at);
                let file = there.then(|| stager::opened_file(self.image.dest, &at));
                let file = file.flatten()?;
                if skips && bare && self.passes_over(&at) {
                    return None;
                }
                Some(Hit {
                    file,
                    at,
                    from_cache,
                })
            }
        };
        let hit = tried.find_map(open(false));
        if hit.is_some() || !bare {
            return hit;
        }
        let cache = self.cache()?;
        let paths = names
            .iter()
            .filter_map(|name| cache.get(name.as_os_str().as_bytes()));
        let hit = paths
            .flat_map(|paths| paths.iter().take(MAX))
            .map(|path| PathBuf::from(OsStr::from_bytes(path)))
            .find_map(open(true));
        hit.or_else(|| self.defaults(process, names).find_map(open(false)))
    }

    // The packed program opens an `--include` library by its name, after its start.
    fn include(
        &mut self,
        (real, at): &(PathBuf, PathBuf),
        (edge, staged): &(DepEdge, PathBuf),
        main: &Process,
        rpath: &[Rc<Dirs>],
    ) {
        let names = [PathBuf::from(&edge.soname)];
        let Some(info) = self.loads.objects.get(real) else {
            return;
        };
        let is_loader = self.loads.is_musl && resolver::musl_reserved(&edge.soname);
        if is_loader || !resolver::is_bare(&edge.soname) || main.names.contains(&names[0]) {
            return;
        }
        let program = Opened {
            real: real.clone(),
            at: self.image.program_at(at),
            rpath: Rc::default(),
        };
        let runpath = Dirs::new(&info.runpaths, &program.at, info);
        let lists = (rpath, &*main.library_path, &runpath);
        let tried = || self.paths(&program, lists, &names, true, Which::Present);
        let hit = self.open(tried(), &names, true, main, true);
        let warning = hit.and_then(|hit| self.other_library(edge, staged, &hit, tried(), main));
        self.warn_of_other(warning, main);
    }

    // Warn if the image has another file at a link to an `--include` library. A library of the root can
    // have that path, or `ldcache::link_sonames` led it to a newer version, as ldconfig does. Silent if the
    // user put a file there, or if another warning says that the library is not in the image.
    fn include_link(&mut self, IncludeLink { lib, staged, at }: &IncludeLink) {
        let dest = self.image.dest;
        let Some(at) = self.image.plain(at) else {
            return;
        };
        let (Some(file), Some(own)) = (
            stager::opened_file(dest, &at),
            stager::opened_file(dest, staged),
        ) else {
            return;
        };
        let got = self.staged.get(&file);
        let is_same = || got.is_some_and(|got| file_id(got) == file_id(lib));
        if file == own || is_same() || self.staged.get(&own) != Some(lib) || self.is_added(&at) {
            return;
        }
        let got = got.map_or_else(
            || printable(&Path::new("/").join(file.strip_prefix(dest).unwrap_or(&file))),
            |got| printable(got),
        );
        let name = at.file_name().unwrap_or_default().to_string_lossy();
        let here = resolver::path_in_image(lib).map_or(" on this machine", |_| "");
        self.warn(Some(format!(
            "in the image, {} is {got}, not {}, to which the link of that name leads{here}. A program \
             that opens `{}` there with dlopen gets {got}. To load {1}, open {}",
            printable(&at),
            printable(lib),
            escape_for_display(&name),
            printable(staged)
        )));
    }

    // What `other_library` returns, for `process`.
    fn warn_of_other(&mut self, warning: Option<(String, String)>, process: &Process) {
        let Some((of, tail)) = warning else { return };
        match &process.opener {
            None => self.warn(Some(format!("in the image, {of} loads {tail}"))),
            // Never of a quiet walk: `other_library` gives none with `only_twins`, and the other quiet
            // walks have no `opener`.
            Some((program, _)) => self.join_warning(
                format!("in the image, {of}, opened by "),
                printable(program),
                format!(", loads {tail}"),
            ),
        }
    }

    // The parts of a warning if `hit` is another library than the one of `edge`, which the image has at
    // `staged`: what loads it, and the text after `loads`. Only for a bare name, which glibc's loader looks
    // for beside the library (`DepEdge::beside_file`). None with `Loads::only_twins`.
    // Silent if the user chose the file, with an added file or LD_LIBRARY_PATH. Also if this cannot tell
    // what the loader does:
    // - `Loads::staged` does not know the file.
    // - Something that is no file is at a name that the loader tries first.
    // - The need is one of `whole_dirs`, and the loader did not get the file from the cache, or the name
    //   beside the library leads to another file than its place.
    fn other_library(
        &self,
        edge: &DepEdge,
        staged: &Path,
        hit: &Hit,
        tried: impl Iterator<Item = PathBuf>,
        process: &Process,
    ) -> Option<(String, String)> {
        let (dest, Hit { file, at, .. }) = (self.image.dest, hit);
        let got = self.staged.get(file);
        let is_musl = self.loads.is_musl;
        if self.loads.only_twins
            || !is_musl && !edge.beside_file
            || edge.as_written
            || !resolver::is_bare(&edge.soname)
            || got.is_none()
            || got == edge.to.as_ref()
        {
            return None;
        }
        let need = (edge.program.clone(), edge.soname.clone());
        let dir = staged.parent().unwrap_or(Path::new("/"));
        let beside = dir.join(&edge.soname);
        let leads = stager::opened_file(dest, &beside);
        let there = stager::opened_file(dest, staged);
        let by_cache = hit.from_cache && leads == there;
        if !by_cache && self.loads.whole_dirs.contains(&need) {
            return None;
        }
        let mut before = tried.take_while(|path| path != at);
        let is_there = |path: PathBuf| {
            !self.misses(&path)
                && stager::end_of_links(dest, &path).is_some_and(|end| end.exists())
                && !self.passes_over(&path)
        };
        let by_env = process
            .library_path
            .iter()
            .any(|dir| at.parent() == Some(dir));
        if by_env || self.is_added(at) || before.any(is_there) {
            return None;
        }
        let of = printable(&edge.from);
        // If its own place opens `file` too, the image can have the library only at a `DST`.
        let moved = there.as_ref() == Some(file);
        let to = edge.to.as_ref()?;
        let lost = self.image.lost.contains(to);
        let (found, why) = if by_cache && !moved && !lost {
            let why = format!(
                "because the programs there share one loader cache. To change that, list {} in the \
                 RPATH of {of}, or in its RUNPATH if it has one.",
                printable(dir)
            );
            (printable(&beside), why)
        } else if is_musl && !moved && !lost && leads.is_some() && leads == there {
            let why = format!(
                "because the directories that musl's loader searches in the image, or the links in them, \
                 are not the same as on this machine. To change that, list {} first in the RPATH of \
                 {of}, or in its RUNPATH if it has one.",
                printable(dir)
            );
            (printable(&beside), why)
        } else {
            let mut cause = "the links to libraries there are not all those of the host";
            let found = if moved || lost {
                let mut added = self.loads.added_at(to, dest);
                let added = added.find(|(_, opened)| opened != file);
                // The image does not have it if another file took its path. `to` can be a path of the host or
                // one in the root.
                added.map_or_else(
                    || {
                        cause = if moved {
                            "the image has the other library at the path of that one"
                        } else {
                            "another file replaced that one in the image"
                        };
                        let here = resolver::path_in_image(to).map_or(" on this machine", |_| "");
                        format!("{}{here}", printable(to))
                    },
                    |(at, _)| printable(at),
                )
            } else {
                printable(staged)
            };
            let why = format!(
                "because {cause}. To change that, put a copy of that file, named `{}`, in another \
                 directory, and list that directory first in the RPATH of {of}, or in its RUNPATH if it \
                 has one.",
                escape_for_display(&edge.soname)
            );
            (found, why)
        };
        let why = resolver::advice_on(&edge.from, why);
        let tail = format!(
            "{} for `{}`, not {}, which `pack` found for it, {why}",
            printable(at),
            escape_for_display(&edge.soname),
            found,
        );
        Some((printable(&edge.program), tail))
    }

    // Whether the user put something at `at`, or at a folder above it.
    fn is_added(&self, at: &Path) -> bool {
        let real = self.image.plain(at);
        self.loads.added.iter().any(|dst| {
            let real_dst = self.image.plain(dst);
            let in_real = |real: &PathBuf| real_dst.is_some_and(|dst| real.starts_with(dst));
            at.starts_with(dst) || real.as_ref().is_some_and(in_real)
        })
    }

    // Where the loader searches for a bare name of `object` before the cache: its RPATHs, the
    // LD_LIBRARY_PATH and its RUNPATH, all in `lists`. For musl, LD_LIBRARY_PATH and then its lists.
    fn search_dirs<'b>(
        &'b self,
        object: &Opened,
        (rpath, library_path, runpath): Lists<'b>,
        which: Which,
    ) -> impl Iterator<Item = PathBuf> + use<'a, 'b> {
        let info = self.loads.objects.get(&object.real);
        let is_musl = self.loads.is_musl;
        let has_runpath = !is_musl && info.is_some_and(|info| !info.runpaths.is_empty());
        let env = move |at_first| library_path.iter().filter(move |_| at_first == is_musl);
        let dirs = move |list| self.dirs(list, which);
        let rpath = rpath.iter().filter(move |_| !has_runpath);
        let rpath = rpath.flat_map(move |list| dirs(list));
        let runpath = (!is_musl).then(|| dirs(runpath)).into_iter().flatten();
        let first = env(true).cloned().chain(rpath);
        first.chain(env(false).cloned()).chain(runpath)
    }

    fn dirs<'b>(&'b self, list: &'b Dirs, which: Which) -> impl Iterator<Item = PathBuf> + 'b {
        let lib = &self.loads.lib;
        let every = (which == Which::Every).then_some(0..list.entries.len());
        let present = every.is_none().then(|| {
            list.present.get_or_init(|| {
                let workdir = self.workdir();
                let is_there = |i: &usize| {
                    let dirs = list.read(list.entries[*i], lib).into_iter();
                    let mut dirs = dirs.map(|dir| workdir.join(dir));
                    dirs.any(|dir| !self.misses(&dir))
                };
                (0..list.entries.len()).filter(is_there).collect()
            })
        });
        let present = present.into_iter().flatten().copied();
        let entries = every.into_iter().flatten().chain(present);
        entries.flat_map(move |i| list.read(list.entries[i], lib))
    }

    // `None` if a file is there that this cannot read. A warning could then be wrong.
    fn cache(&self) -> Option<&Paths<'a>> {
        let index = self.cache.get_or_init(|| {
            // musl reads none.
            if self.loads.is_musl {
                return Some(HashMap::new());
            }
            let index = read_cache(self.image.dest).and_then(|bytes| match bytes {
                Some(bytes) => ldcache::index(self.cache_file.get_or_init(|| bytes)),
                None => Ok(HashMap::new()),
            });
            index.ok()
        });
        index.as_ref()
    }
}

/// Why the image's ld.so.cache cannot be read, or `None` if it can or there is none. The
/// warnings are silent if it cannot.
pub(super) fn cache_error(dest: &Path) -> Option<anyhow::Error> {
    match read_cache(dest) {
        Ok(bytes) => ldcache::index(&bytes?).err(),
        Err(why) => Some(why),
    }
}

// The image's ld.so.cache, if it has one. An added file can stand in its place.
fn read_cache(dest: &Path) -> Result<Option<Vec<u8>>> {
    // Far above the cache of any image: an entry takes about 100 bytes.
    const MAX: u64 = 4 << 20;
    let Some(at) = stager::opened_file(dest, Path::new("/etc/ld.so.cache")) else {
        return Ok(None);
    };
    // A file swapped for a FIFO since does not block the open.
    let file = resolver::open_in(Path::new("/"), &at, true).context("reading it")?;
    if !file.metadata().context("reading it")?.is_file() {
        bail!("it is not a regular file");
    }
    let mut bytes = Vec::new();
    file.take(MAX + 1)
        .read_to_end(&mut bytes)
        .context("reading it")?;
    if bytes.len() as u64 > MAX {
        bail!("it is larger than {MAX} bytes");
    }
    Ok(Some(bytes))
}

#[cfg(test)]
// The fixtures need no owner-only dir.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    // An added file can stand in for the cache. A link to a FIFO of the host is not followed there.
    #[test]
    fn the_cache_is_read_inside_the_image_and_up_to_a_size() {
        let tmp = tempfile::tempdir().unwrap();
        let (dest, fifo) = (tmp.path().join("image"), tmp.path().join("fifo"));
        std::fs::create_dir_all(dest.join("etc")).unwrap();
        assert!(read_cache(&dest).unwrap().is_none());
        let mode = rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR;
        rustix::fs::mkfifoat(rustix::fs::CWD, &fifo, mode).unwrap();
        let cache = dest.join("etc/ld.so.cache");
        std::os::unix::fs::symlink(&fifo, &cache).unwrap();
        assert!(read_cache(&dest).unwrap().is_none());
        std::fs::remove_file(&cache).unwrap();
        std::os::unix::fs::symlink("/cache", &cache).unwrap();
        std::fs::write(dest.join("cache"), "in the image").unwrap();
        assert_eq!(read_cache(&dest).unwrap().unwrap(), b"in the image");
        let large = std::fs::File::create(dest.join("cache")).unwrap();
        large.set_len(4 << 20).unwrap();
        assert!(read_cache(&dest).unwrap().is_some());
        large.set_len((4 << 20) + 1).unwrap();
        let err = read_cache(&dest).unwrap_err().to_string();
        assert!(err.contains("larger than"), "{err}");
        assert_eq!(cache_error(&dest).unwrap().to_string(), err);
    }
}
