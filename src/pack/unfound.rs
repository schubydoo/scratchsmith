//! Whether the image's own loader finds each library that the resolver found under a `--sysroot`
//! root. The resolver searches the root, and a search entry can lead elsewhere in the image: the
//! root's prefix in it is no directory there, and `$ORIGIN` follows the place of an added file.

use super::PackOptions;
use crate::display::{escape_for_display, printable};
use crate::ldcache;
use crate::resolver::{self, search_entries, DepEdge, ElfInfo, StartFile};
use crate::stager;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// What the check needs of the resolution, without its open files.
pub(super) struct Loads {
    // The real path and the image path of the packed binary, then of each `--add-binary` file.
    files: Vec<(PathBuf, PathBuf)>,
    // By real path.
    objects: BTreeMap<PathBuf, ElfInfo>,
    // The edges of each object, by its real path, each with the image path of the library.
    edges: HashMap<PathBuf, Vec<(DepEdge, PathBuf)>>,
    // The names that the loader itself answers to.
    loader: HashSet<String>,
    // The value of `$LIB`.
    lib: String,
    default_dirs: Vec<PathBuf>,
}

// An object that the loader has opened, at its path in the image.
struct Opened {
    real: PathBuf,
    at: PathBuf,
    // The RPATH directories of the objects that led to it.
    rpath: Vec<PathBuf>,
}

// What one process has loaded: the names that need no search, and the files.
#[derive(Clone, Default)]
struct Loaded {
    names: HashSet<String>,
    files: HashSet<PathBuf>,
}

/// The staged image, and what of its config the loader reads.
pub(super) struct Image<'a> {
    pub(super) dest: &'a Path,
    pub(super) workdir: Option<&'a str>,
    pub(super) env: &'a [String],
}

impl Loads {
    /// `None` for a pack from the host, which has no prefix to lose.
    pub(super) fn new(
        program: &StartFile,
        added: &[StartFile],
        resolution: &resolver::Resolution,
        opts: &PackOptions,
    ) -> Option<Self> {
        let sysroot = opts.sysroot();
        if sysroot.root().is_host() {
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
            let own = own.and_then(|object| object.info.soname.clone());
            own.into_iter()
                .chain([interp.image_path.to_string_lossy().into_owned()])
        });
        Some(Self {
            files: std::iter::once(packed).chain(added).collect(),
            objects: objects
                .map(|(real, object)| (real.clone(), object.info.clone()))
                .collect(),
            edges,
            loader: loader.collect(),
            lib: resolver::lib_value(&sysroot, &program.object.info),
            default_dirs: sysroot.image_default_dirs(),
        })
    }

    /// A warning for each library that the loader does not find in the staged image, with the
    /// `--add-file` that puts it where the loader looks.
    pub(super) fn warnings(&self, image: &Image) -> Vec<String> {
        let cache = stager::staged_path(image.dest, Path::new("/etc/ld.so.cache"), false);
        let cache = cache.ok().and_then(|at| std::fs::read(at).ok());
        let cache = cache.map_or(Some(Vec::new()), |bytes| ldcache::parse(&bytes).ok());
        // Without the cache, a warning could be wrong.
        let Some(cache) = cache else {
            return Vec::new();
        };
        let mut search = Search {
            loads: self,
            image,
            cache: cache.into_iter().map(|e| (e.soname, e.path)).collect(),
            default_dirs: self.default_dirs_of(image.dest),
            warnings: Vec::new(),
        };
        let Some((packed, added)) = self.files.split_first() else {
            return Vec::new();
        };
        let (main, rpath) = search.program(packed);
        // The packed program opens an `--include` library, or an added one, after its start.
        let edges = self.edges.get(&packed.0).into_iter().flatten();
        let includes = edges.filter(|(edge, _)| !edge.declared);
        let includes = includes.filter_map(|(e, at)| Some((e.to.clone()?, at.clone())));
        let (programs, libraries): (Vec<_>, Vec<_>) = added.iter().partition(|(real, _)| {
            let info = self.objects.get(real);
            info.is_some_and(|info| info.interpreter.is_some())
        });
        for (real, at) in includes.chain(libraries.into_iter().cloned()) {
            let effect = format!("a program cannot open {}", printable(&at));
            let rpath = rpath.clone();
            search.walk(Opened { real, at, rpath }, &mut main.clone(), &effect);
        }
        for program in programs {
            search.program(program);
        }
        search.warnings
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

struct Search<'a> {
    loads: &'a Loads,
    image: &'a Image<'a>,
    cache: Vec<(Vec<u8>, Vec<u8>)>,
    default_dirs: Vec<PathBuf>,
    warnings: Vec<String>,
}

impl Search<'_> {
    // Walk a program from its start. Returns what it has loaded then, and its RPATH directories.
    fn program(&mut self, (real, at): &(PathBuf, PathBuf)) -> (Loaded, Vec<PathBuf>) {
        // The kernel names the program by its path with no link.
        let staged = stager::staged_path(self.image.dest, at, false).ok();
        let staged = staged
            .as_deref()
            .and_then(|p| p.strip_prefix(self.image.dest).ok());
        let at = staged.map_or(at.clone(), |rel| Path::new("/").join(rel));
        let mut loaded = Loaded {
            names: self.loads.loader.clone(),
            files: HashSet::new(),
        };
        let effect = format!("{} cannot start", printable(&at));
        let info = self.loads.objects.get(real);
        let rpath = info.map_or(Vec::new(), |info| self.rpath(info, &at));
        let program = Opened {
            real: real.clone(),
            at,
            rpath: Vec::new(),
        };
        self.walk(program, &mut loaded, &effect);
        (loaded, rpath)
    }

    // The loader ignores the RPATH of an object that has a RUNPATH.
    fn rpath(&self, info: &ElfInfo, at: &Path) -> Vec<PathBuf> {
        if info.runpaths.is_empty() {
            self.entries(&info.rpaths, at, info)
        } else {
            Vec::new()
        }
    }

    // The loader ignores a wholly empty string.
    fn entries(&self, raw: &[String], at: &Path, info: &ElfInfo) -> Vec<PathBuf> {
        let entries = search_entries(raw).filter(|entry| !entry.is_empty());
        entries
            .flat_map(|entry| self.expand(entry, at, info))
            .collect()
    }

    fn expand(&self, text: &str, at: &Path, info: &ElfInfo) -> Vec<PathBuf> {
        resolver::loader_paths(text, at, info, &self.loads.lib)
    }

    fn workdir(&self) -> PathBuf {
        Path::new("/").join(self.image.workdir.unwrap_or("/"))
    }

    // Load `first` and all that it needs, breadth first as the loader does.
    fn walk(&mut self, first: Opened, loaded: &mut Loaded, effect: &str) {
        let mut queue = VecDeque::from([first]);
        while let Some(object) = queue.pop_front() {
            let Some(info) = self.loads.objects.get(&object.real) else {
                continue;
            };
            if !loaded.files.insert(object.at.clone()) {
                continue;
            }
            loaded.names.extend(info.soname.clone());
            let mut rpath = self.rpath(info, &object.at);
            rpath.extend(object.rpath.iter().cloned());
            for name in &info.needed {
                if !loaded.names.insert(name.clone()) {
                    continue;
                }
                if let Some((real, at)) = self.needed(&object, info, name, &rpath, effect) {
                    // Known before the next name, as the loader opens the libraries in this order.
                    let child = self.loads.objects.get(&real);
                    loaded
                        .names
                        .extend(child.and_then(|child| child.soname.clone()));
                    let rpath = rpath.clone();
                    queue.push_back(Opened { real, at, rpath });
                }
            }
        }
    }

    // The library that `object` gets for `name`: its real path, and where the loader opens it. With
    // a warning if it opens none, and then the path that the warning names.
    fn needed(
        &mut self,
        object: &Opened,
        info: &ElfInfo,
        name: &str,
        rpath: &[PathBuf],
        effect: &str,
    ) -> Option<(PathBuf, PathBuf)> {
        let edges = self.loads.edges.get(&object.real)?;
        let edges = edges.iter().filter(|(e, _)| e.soname == name && e.declared);
        let edges: Vec<_> = edges.collect();
        let (edge, staged) = edges.first()?;
        let to = edge.to.clone()?;
        let names = self.expand(name, &object.at, info);
        let bare = names
            .iter()
            .all(|name| resolver::is_bare(&name.to_string_lossy()));
        let mut tried = if bare {
            let dirs = self.search_dirs(object, info, rpath);
            let there = |dir: &PathBuf| names.iter().map(|name| dir.join(name)).collect::<Vec<_>>();
            dirs.iter().flat_map(there).collect()
        } else {
            names
        };
        // The loader reads a relative path from the working directory.
        let workdir = self.workdir();
        for path in &mut tried {
            *path = workdir.join(&*path);
        }
        let opens = |at: &&PathBuf| stager::opens_file(self.image.dest, at);
        let cached = || {
            let paths = self
                .cache
                .iter()
                .filter(|(soname, _)| soname == name.as_bytes());
            let mut paths = paths.map(|(_, path)| PathBuf::from(OsStr::from_bytes(path)));
            paths.find(|at| opens(&at)).filter(|_| bare)
        };
        if let Some(at) = tried.iter().find(opens).cloned().or_else(cached) {
            // Two programs can find a library of one name in two places.
            let same = edges.iter().find(|(_, staged)| *staged == at);
            return Some((same.and_then(|(edge, _)| edge.to.clone()).unwrap_or(to), at));
        }
        // `token_warnings` and `workdir_warnings` cover these.
        if edge.as_written || Path::new(name).is_relative() && !bare && edge.opened.is_none() {
            return None;
        }
        // A path that --add-file takes, so with no `..`.
        let dst = tried.iter().find_map(|at| {
            let at = stager::staged_path(self.image.dest, at, false).ok()?;
            Some(Path::new("/").join(at.strip_prefix(self.image.dest).ok()?))
        })?;
        let warning = format!(
            "{} needs `{}`. The image has it at {}, where the loader does not look for it, so \
             {effect}. Put it where the loader looks: --add-file {}:{}",
            printable(&object.at),
            escape_for_display(name),
            printable(staged),
            printable(&to),
            printable(&dst),
        );
        if !self.warnings.contains(&warning) {
            self.warnings.push(warning);
        }
        Some((to, dst))
    }

    // Where the loader searches for a bare name of `object`, but for the cache. That comes before the
    // default directories, which matters only for which copy it opens.
    fn search_dirs(&self, object: &Opened, info: &ElfInfo, rpath: &[PathBuf]) -> Vec<PathBuf> {
        let mut dirs = Vec::new();
        if info.runpaths.is_empty() {
            dirs.extend(rpath.iter().cloned());
        }
        dirs.extend(self.entries(&info.runpaths, &object.at, info));
        let env = self.image.env.iter();
        let env = env.filter_map(|var| var.strip_prefix("LD_LIBRARY_PATH="));
        let env = env.flat_map(|list| list.split([':', ';']));
        dirs.extend(env.flat_map(|entry| self.expand(entry, &object.at, info)));
        dirs.extend(self.default_dirs.iter().cloned());
        dirs
    }
}
