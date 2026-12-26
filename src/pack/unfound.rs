//! Whether the image's own loader finds each library that the resolver found, and the same one. The
//! resolver searches the host or a `--sysroot` root, and the image does not have every link of it.
//! Under a root, a search entry can also lead elsewhere: the root's prefix in it is no directory in the
//! image, and `$ORIGIN` follows the place of an added file.

use super::{prose, shell_pair, PackOptions};
use crate::display::{escape_for_display, printable};
use crate::ldcache;
use crate::resolver::{self, last_list, search_entries, DepEdge, ElfInfo, StartFile};
use crate::stager;
use anyhow::{bail, Context, Result};
use std::cell::OnceCell;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ffi::OsStr;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;

/// What the check needs of the resolution, without its open files.
pub(super) struct Loads {
    // The real path and the image path of the packed binary, then of each `--add-binary` file.
    files: Vec<(PathBuf, PathBuf)>,
    // By real path.
    objects: BTreeMap<PathBuf, ElfInfo>,
    // The edges of each object, by its real path, each with the image path of the library.
    edges: HashMap<PathBuf, Vec<(DepEdge, PathBuf)>>,
    // The names that the loader itself answers to.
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
}

// See `Loads::whole_dirs`. `lib` is the value of `$LIB`.
fn whole_dirs(
    resolution: &resolver::Resolution,
    root: &Path,
    lib: &str,
) -> HashSet<(PathBuf, String)> {
    let mut found = Vec::new();
    for (real, object) in &resolution.objects {
        let (info, at) = (&object.info, resolution.image_path(real));
        let lists = [&info.rpaths, &info.runpaths].into_iter();
        let lists = lists.flat_map(|raw| last_list(raw));
        for list in lists.filter(|list| list.contains(':')) {
            for dir in resolver::loader_paths(list, &at, info, lib) {
                if stager::end_of_links(root, &dir).is_some_and(|end| end.is_dir()) {
                    found.push((real, at.clone(), dir));
                }
            }
        }
    }
    let edges = resolution.edges.iter().filter(|e| e.searched.is_none());
    let unsure = edges.filter(|e| {
        // A library inherits the RPATH of its program.
        let mut dirs = found
            .iter()
            .filter(|(real, at, _)| **real == e.from || *at == e.program);
        dirs.any(|(.., dir)| stager::opens_file(root, &dir.join(&e.soname)))
    });
    unsure
        .map(|e| (e.program.clone(), e.soname.clone()))
        .collect()
}

// An object that the loader has opened, at its path in the image.
struct Opened {
    real: PathBuf,
    at: PathBuf,
    // The RPATH directories of the objects that led to it.
    rpath: Rc<[PathBuf]>,
}

// One process: what it has loaded, and its LD_LIBRARY_PATH.
#[derive(Clone)]
struct Process {
    // The `program` of its edges.
    program: PathBuf,
    // The names that need no search, each with its tokens expanded.
    names: HashSet<PathBuf>,
    // The files, so that a library that names itself by ever longer paths is loaded once: the staged
    // file, or for a library that the loader misses its file in the root.
    files: HashSet<PathBuf>,
    // The loader expands it once, with the `$ORIGIN` of the program.
    library_path: Rc<[PathBuf]>,
}

/// The staged image, and what of its config the loader reads.
pub(super) struct Image<'a> {
    pub(super) dest: &'a Path,
    pub(super) workdir: Option<&'a str>,
    pub(super) env: &'a [String],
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
    /// `None` for a musl program of the host, which this does not check.
    pub(super) fn new(
        program: &StartFile,
        added: &[StartFile],
        resolution: &resolver::Resolution,
        opts: &PackOptions,
    ) -> Option<Self> {
        let sysroot = opts.sysroot();
        let (is_host, is_musl) = (sysroot.root().is_host(), resolution.musl.is_some());
        if is_host && is_musl {
            return None;
        }
        let packed = (program.path.clone(), resolution.image_path(&program.path));
        let added = opts.add_binaries.iter().zip(added);
        let added = added.map(|(add, read)| (read.path.clone(), add.dst.clone()));
        let objects = resolution.objects.iter();
        let mut edges: HashMap<_, Vec<_>> = HashMap::new();
        for edge in &resolution.edges {
            if let Some(to) = &edge.to {
                let of = edges.entry(edge.from.clone()).or_default();
                of.push((edge.clone(), resolution.image_path(to)));
            }
        }
        let loader = resolution.interpreter.iter().flat_map(|interp| {
            let own = resolution.objects.get(&interp.source);
            let own = own.and_then(|object| object.info.soname.as_ref());
            own.map(PathBuf::from)
                .into_iter()
                .chain([interp.image_path.clone()])
                .chain(program.object.info.loader_name.as_ref().map(PathBuf::from))
        });
        let lib = resolver::lib_value(&sysroot, &program.object.info);
        let whole_dirs = whole_dirs(resolution, sysroot.root().path(), &lib);
        Some(Self {
            files: std::iter::once(packed).chain(added).collect(),
            objects: objects
                .map(|(real, object)| (real.clone(), object.info.clone()))
                .collect(),
            edges,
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
        })
    }

    /// A warning for each library that the loader does not find in the staged image, with the
    /// `--add-file` that puts it where the loader looks, and for each one in whose place it opens
    /// another library of the image.
    pub(super) fn warnings(&self, image: &Image) -> Vec<String> {
        let Some((packed, added)) = self.files.split_first() else {
            return Vec::new();
        };
        let mut search = Search {
            loads: self,
            image,
            cache_file: &OnceCell::new(),
            cache: OnceCell::new(),
            default_dirs: self.default_dirs_of(image.dest).into(),
            staged: self.staged(image.dest),
            warnings: Vec::new(),
        };
        let (main, rpath) = search.program(packed);
        // The packed program opens an `--include` library, or an added one, after its start.
        let edges = self.edges.get(&packed.0).into_iter().flatten();
        let includes = edges.filter(|(edge, _)| !edge.declared);
        for include in includes.clone() {
            search.include(packed, include, &main, &rpath);
        }
        let includes = includes.filter_map(|(e, at)| Some((e.to.clone()?, at.clone())));
        let (programs, libraries): (Vec<_>, Vec<_>) = added.iter().partition(|(real, _)| {
            let info = self.objects.get(real);
            info.is_some_and(|info| info.interpreter.is_some())
        });
        for (real, at) in includes.chain(libraries.into_iter().cloned()) {
            let effect = format!("a program cannot open {}", prose(&at));
            let rpath = rpath.clone();
            search.walk(Opened { real, at, rpath }, &mut main.clone(), &effect);
        }
        for program in programs {
            search.program(program);
        }
        search.warnings
    }

    // The real path of the library that the resolver found, by its file in the staged image.
    fn staged(&self, dest: &Path) -> HashMap<PathBuf, PathBuf> {
        let edges = self.edges.values().flatten();
        let places: HashMap<_, _> = edges.map(|(edge, at)| (at, &edge.to)).collect();
        let places = places.into_iter();
        places
            .filter_map(|(at, to)| Some((stager::opened_file(dest, at)?, to.clone()?)))
            .collect()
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
    warnings: Vec<String>,
}

// The file that the loader opens for a name.
struct Hit {
    file: PathBuf,
    at: PathBuf,
    from_cache: bool,
}

impl<'a> Search<'a> {
    // Walk a program from its start. Returns the process then, and its RPATH directories.
    fn program(&mut self, (real, at): &(PathBuf, PathBuf)) -> (Process, Rc<[PathBuf]>) {
        let info = self.loads.objects.get(real);
        let library_path = info.map_or(Vec::new(), |info| {
            self.image.library_path(at, info, &self.loads.lib)
        });
        let mut process = Process {
            program: at.clone(),
            names: self.loads.loader.clone(),
            files: HashSet::new(),
            library_path: library_path.into(),
        };
        let at = self.image.program_at(at);
        let effect = format!("{} cannot start", prose(&at));
        let rpath = info.map_or(Vec::new(), |info| self.rpath(info, &at)).into();
        let program = Opened {
            real: real.clone(),
            at,
            rpath: Rc::default(),
        };
        self.walk(program, &mut process, &effect);
        (process, rpath)
    }

    // The loader ignores the RPATH of an object that has a RUNPATH.
    fn rpath(&self, info: &ElfInfo, at: &Path) -> Vec<PathBuf> {
        if info.runpaths.is_empty() {
            self.entries(&info.rpaths, at, info)
        } else {
            Vec::new()
        }
    }

    // The loader uses only the last list of a file, and ignores a wholly empty string.
    fn entries(&self, raw: &[String], at: &Path, info: &ElfInfo) -> Vec<PathBuf> {
        let entries = search_entries(last_list(raw)).filter(|entry| !entry.is_empty());
        entries
            .flat_map(|entry| self.expand(entry, at, info))
            .collect()
    }

    fn expand(&self, text: &str, at: &Path, info: &ElfInfo) -> Vec<PathBuf> {
        resolver::loader_paths(text, at, info, &self.loads.lib)
    }

    // Load `first` and all that it needs, breadth first as the loader does.
    fn walk(&mut self, first: Opened, process: &mut Process, effect: &str) {
        let file = stager::opened_file(self.image.dest, &first.at);
        if !process.files.insert(file.unwrap_or(first.at.clone())) {
            return;
        }
        let mut queue = VecDeque::from([first]);
        while let Some(object) = queue.pop_front() {
            let Some(info) = self.loads.objects.get(&object.real) else {
                continue;
            };
            process.names.extend(info.soname.iter().map(PathBuf::from));
            let own = self.rpath(info, &object.at);
            let rpath = if own.is_empty() {
                object.rpath.clone()
            } else {
                unique(own.into_iter().chain(object.rpath.iter().cloned())).into()
            };
            let dirs = OnceCell::new();
            for name in &info.needed {
                let names = self.expand(name, &object.at, info);
                // The usual one, if `$PLATFORM` gives it more.
                if !names
                    .first()
                    .is_some_and(|name| process.names.insert(name.clone()))
                {
                    continue;
                }
                let dirs = dirs.get_or_init(|| {
                    self.search_dirs(&object.at, info, &rpath, &process.library_path)
                });
                let found = self.needed(&object, name, &names, dirs, process, effect);
                let Some((real, at, file)) = found else {
                    continue;
                };
                // Known before the next name, as the loader opens the libraries in this order.
                let child = self.loads.objects.get(&real);
                let soname = child.and_then(|child| child.soname.as_ref());
                process.names.extend(soname.map(PathBuf::from));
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
        dirs: &[PathBuf],
        process: &Process,
        effect: &str,
    ) -> Option<(PathBuf, PathBuf, PathBuf)> {
        let edges = self.loads.edges.get(&object.real)?;
        let edges = edges.iter().filter(|(e, _)| e.soname == name && e.declared);
        let edges: Vec<_> = edges.collect();
        let (edge, staged) = edges.first()?;
        let to = edge.to.clone()?;
        let bare = names
            .iter()
            .all(|name| resolver::is_bare(&name.to_string_lossy()));
        let defaults = self.default_dirs.clone();
        let (dirs, defaults) = if bare {
            (dirs, &defaults[..])
        } else {
            (&[PathBuf::new()][..], &[][..])
        };
        let mut tried = self.paths(dirs, names).chain(self.paths(defaults, names));
        if let Some(hit) = self.open(names, dirs, bare) {
            let own = edges.iter().find(|(e, _)| e.program == process.program);
            if let Some((edge, staged)) = own {
                self.other_library(edge, staged, &hit, dirs, process);
            }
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
        // --add-file takes no `..` in DST.
        let first = tried.next()?;
        let found = std::iter::once(first.clone())
            .chain(tried)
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
        let fix = match shell_pair(&to, &dst) {
            Some(pair) => format!("`--add-file {pair}`{folders}"),
            None => format!(
                "add {} with --add-file SRC:DST, where DST is {}{folders}. A path holds characters \
                 that cannot be pasted safely, so no command is given",
                prose(&to),
                prose(&dst),
            ),
        };
        let warning = format!(
            "{} needs `{}`. The image has it at {}, where the loader does not look for it, so \
             {effect}. Put it where the loader looks: {fix}",
            prose(&object.at),
            prose(Path::new(name)),
            prose(staged),
        );
        if !self.warnings.contains(&warning) {
            self.warnings.push(warning);
        }
        Some((to.clone(), at, to))
    }

    // The paths of `names` in `dirs`. The loader reads a relative path from the working directory.
    fn paths<'b>(
        &self,
        dirs: &'b [PathBuf],
        names: &'b [PathBuf],
    ) -> impl Iterator<Item = PathBuf> + Clone + use<'b> {
        let workdir = Path::new("/").join(self.image.workdir.unwrap_or("/"));
        dirs.iter().flat_map(move |dir| {
            let dir = workdir.join(dir);
            names.iter().map(move |name| dir.join(name))
        })
    }

    // What the loader opens for one of `names`: in `dirs`, or for a bare one also through the cache and
    // then in the default directories. `None` too if the cache does not tell.
    fn open(&self, names: &[PathBuf], dirs: &[PathBuf], bare: bool) -> Option<Hit> {
        // A real cache lists a few paths for a name. A crafted one can list any number.
        const MAX: usize = 100;
        let open = |from_cache| {
            move |at: PathBuf| {
                let file = stager::opened_file(self.image.dest, &at)?;
                Some(Hit {
                    file,
                    at,
                    from_cache,
                })
            }
        };
        let hit = self.paths(dirs, names).find_map(open(false));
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
        hit.or_else(|| self.paths(&self.default_dirs, names).find_map(open(false)))
    }

    // The packed program opens an `--include` library by its name, after its start.
    fn include(
        &mut self,
        (real, at): &(PathBuf, PathBuf),
        (edge, staged): &(DepEdge, PathBuf),
        main: &Process,
        rpath: &[PathBuf],
    ) {
        let names = [PathBuf::from(&edge.soname)];
        let Some(info) = self.loads.objects.get(real) else {
            return;
        };
        if !resolver::is_bare(&edge.soname) || main.names.contains(&names[0]) {
            return;
        }
        let at = self.image.program_at(at);
        let dirs = self.search_dirs(&at, info, rpath, &main.library_path);
        if let Some(hit) = self.open(&names, &dirs, true) {
            self.other_library(edge, staged, &hit, &dirs, main);
        }
    }

    // A warning if `hit` is another library than the one of `edge`, which the image has at `staged`.
    // Silent if the user chose the file, with an added file or LD_LIBRARY_PATH, or if this cannot tell
    // what the loader does: the file is none that the resolver read, something that is no file is at a
    // name that the loader tries first, or the need is one of `whole_dirs` and the cache does not lead to
    // another copy. Only for a bare name of a glibc program.
    fn other_library(
        &mut self,
        edge: &DepEdge,
        staged: &Path,
        hit: &Hit,
        dirs: &[PathBuf],
        process: &Process,
    ) {
        let (dest, Hit { file, at, .. }) = (self.image.dest, hit);
        let name = [PathBuf::from(&edge.soname)];
        let got = self.staged.get(file);
        if self.loads.is_musl
            || !edge.beside_file
            || edge.as_written
            || !resolver::is_bare(&edge.soname)
            || got.is_none()
            || got == edge.to.as_ref()
        {
            return;
        }
        let need = (edge.program.clone(), edge.soname.clone());
        let dir = staged.parent().unwrap_or(Path::new("/"));
        let beside = dir.join(&edge.soname);
        let leads = stager::opened_file(dest, &beside);
        let by_cache = hit.from_cache && leads == stager::opened_file(dest, staged);
        if !by_cache && self.loads.whole_dirs.contains(&need) {
            return;
        }
        let mut before = self.paths(dirs, &name).take_while(|path| path != at);
        let is_there =
            |path: PathBuf| stager::end_of_links(dest, &path).is_some_and(|end| end.exists());
        let by_env = process
            .library_path
            .iter()
            .any(|dir| at.parent() == Some(dir));
        if by_env || self.is_added(at) || before.any(is_there) {
            return;
        }
        let of = printable(&edge.from);
        let (found, why) = if by_cache {
            let why = format!(
                "because the programs there share one loader cache. To change that, list {} in the \
                 RPATH of {of}, or in its RUNPATH if it has one.",
                printable(dir)
            );
            (&*beside, why)
        } else {
            let why = format!(
                "because the links to libraries there are not all those of the host. To change that, \
                 put a copy of that file, named `{}`, in another directory, and list that directory \
                 first in the RPATH of {of}, or in its RUNPATH if it has one.",
                escape_for_display(&edge.soname)
            );
            (staged, why)
        };
        let warning = format!(
            "in the image, {} loads {} for `{}`, not {}, which `pack` found for it, {why}",
            printable(&edge.program),
            printable(at),
            escape_for_display(&edge.soname),
            printable(found),
        );
        if !self.warnings.contains(&warning) {
            self.warnings.push(warning);
        }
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

    // Where the loader searches for a bare name of an object at `at` before the cache.
    fn search_dirs(
        &self,
        at: &Path,
        info: &ElfInfo,
        rpath: &[PathBuf],
        library_path: &[PathBuf],
    ) -> Vec<PathBuf> {
        let rpath = rpath.iter().filter(|_| info.runpaths.is_empty());
        let first = rpath.chain(library_path).cloned();
        let runpath = self.entries(&info.runpaths, at, info);
        unique(first.chain(runpath))
    }

    // `None` if a file is there that this cannot read. A warning could then be wrong.
    fn cache(&self) -> Option<&Paths<'a>> {
        let index = self.cache.get_or_init(|| {
            let index = read_cache(self.image.dest).and_then(|bytes| match bytes {
                Some(bytes) => ldcache::index(self.cache_file.get_or_init(|| bytes)),
                None => Ok(HashMap::new()),
            });
            index.ok()
        });
        index.as_ref()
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

// `dirs` with only the first of equal ones, so an RPATH that each library repeats does not add up.
fn unique(dirs: impl Iterator<Item = PathBuf>) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    dirs.filter(|dir| seen.insert(dir.clone())).collect()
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
    }
}
