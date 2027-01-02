//! The `--add-binary` policy: what may join the packed binary in one image (libc, machine,
//! loader, `$ORIGIN`), and how its libraries join the resolution.

use super::glibc::symbol_version_warnings;
use super::{library_names, object_of, prose, shell_pair, PackOptions};
use crate::display;
use crate::resolver::{
    self, is_bare, last_list, search_entries, MuslOpener, Opener, StartFile, Sysroot,
    MUSL_DEFAULT_DIRS,
};
use crate::stager::{self, lexical_image_path, AddFile, SymlinkMode};
use anyhow::{anyhow, bail, Context, Result};
use goblin::elf::header::ET_DYN;
use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

/// What `add_binary_libs` adds.
#[derive(Debug)]
pub(super) struct AddedLibs {
    /// Each name of an added shared library.
    pub(super) names: Vec<String>,
    /// The one read of each added file.
    pub(super) files: Vec<StartFile>,
    /// For each added file, the programs that find all that it needs, and whose copies the image has, with
    /// what they find: 0 is the packed binary, and `n + 1` the added file `n`.
    pub(super) openers: Vec<OpenedBy>,
}

/// Each need of a walk, with the file that meets it.
pub(super) type Finds = HashSet<(PathBuf, String, Option<PathBuf>)>;

/// The programs that open one added file.
pub(super) type OpenedBy = Vec<Opening>;

/// How a program opens an added file.
#[derive(Debug)]
pub(super) struct Opening {
    /// As in `AddedLibs::openers`.
    pub(super) program: usize,
    /// The indexes of the added files that it must open before, in this order.
    pub(super) after: Vec<usize>,
    pub(super) finds: Finds,
}

// `--add-binary`: each added ELF has its own walk, a program by its own loader's rules and a library
// by the `dlopen` rules of the packed binary's libc, with `$ORIGIN` naming the added file's own
// directory. Its libraries join the resolution. So a library both need stages once, and everything
// that reads the resolution covers the added ones too: ld.so.cache, `--deny`/`--require`, `--strip` and the package
// records. One image has one loader, so an ELF for another loader or machine is refused.
// Returns the names of each added shared library for `--deny`/`--require`: the resolver keeps
// the added file itself out of `libs`, so the policy would not see it (TASK-385). And the one
// read of each added file, in order, for its version check and its copy (TASK-614).
pub(super) fn add_binary_libs(
    binary: &Path,
    program: &StartFile,
    resolution: &mut resolver::Resolution,
    opts: &PackOptions,
    sysroot: &Sysroot,
) -> Result<AddedLibs> {
    let main = &program.object.info;
    let added = &opts.add_binaries;
    let root = sysroot.root().path();
    // All are read before the first walk, because a library loads as a program among them opens it.
    let files = read_added(binary, main, added, sysroot)?;
    let openers = Openers::new(program, added, &files, sysroot);
    let placed = placed_files(opts, &files, root);
    let mut walks = Vec::new();
    for (i, (add, (start, kind))) in added.iter().zip(&files).enumerate() {
        let shown = display::printable(&add.src);
        let real = &start.path;
        let info = &start.object.info;
        let image_place = resolution.image_path(real);
        let there = OnceCell::new();
        // Whether the file needs its host directory, or why the image cannot take the walk.
        let fits = |theirs: &resolver::Resolution| -> Result<bool> {
            let needs_host_dir = needs_host_dir(start, theirs, sysroot, &there);
            let hint = if needs_host_dir && image_place != *real {
                ", but the program can still fail to start there"
            } else {
                ""
            };
            let place = if needs_host_dir { real } else { &image_place };
            origin_fits(info, add, real, place, hint)?;
            added_libs_fit(binary, main, start, theirs, &shown)?;
            Ok(needs_host_dir)
        };
        let accept = |walk: resolver::Resolution| {
            refuse_climbing_soname(&walk)?;
            refuse_denied(&walk, &opts.deny)?;
            fits(&walk)?;
            without_placed(walk, &placed)
        };
        // A library names no loader, so it loads through the packed binary's: in a musl image
        // its dependencies follow musl's rules, as the program that dlopen's it sees them
        // (decision-045, Option A).
        let (theirs, alone) = if main.is_musl() {
            let walk = openers.resolve_musl(i, start, *kind, accept);
            walk.map(|walk| (walk, None))
        } else {
            openers.resolve(i, start, *kind, &shown, accept)
        }
        // Without the resolver's own error, whose hint is to rebuild the library.
        .map_err(|e| match needs_musl(binary, main, &info.needed, &shown) {
            Some(refusal) => anyhow!(refusal),
            None => e.context(format!("--add-binary {shown}")),
        })?;
        let theirs = (fits(&theirs)?, theirs);
        let alone = alone.and_then(|alone| Some((fits(&alone).ok()?, alone)));
        walks.push((theirs, alone));
    }
    let own_names = added.iter().zip(&files);
    let own_names: Vec<_> = own_names
        .flat_map(|(a, (f, _))| own_names_of(a, f))
        .collect();
    let shipped = library_names(resolution).into_iter();
    let shipped = shipped.chain(own_names.iter().cloned()).collect();
    keep_required(&mut walks, &shipped, added, &opts.require);
    let shipped: Vec<_> = walks.iter().map(|((_, walk), _)| finds(walk)).collect();
    let openers = openers.of_each(&shipped);
    let mut starts = Vec::new();
    for ((add, (start, _)), ((needs_host_dir, mut theirs), _)) in added.iter().zip(files).zip(walks)
    {
        let info = &start.object.info;
        let shown = display::printable(&add.src);
        if !info.fits(main) {
            // Its libraries fit the program, and not this file, so their warnings would blame them.
            theirs.keep_warnings_of_295();
            let misfit = resolver::added_misfit(&shown, info, binary, main);
            theirs.arch_warnings.extend(misfit);
        }
        theirs.drop_loader_faults();
        let fault = resolver::added_loader_fault(&shown, info, sysroot.root());
        theirs.arch_warnings.extend(fault);
        let real = &start.path;
        let keeps_place = add.dst.parent() == resolution.image_path(real).parent();
        for edge in &mut theirs.edges {
            edge.program.clone_from(&add.dst);
            if edge.as_written && edge.from == *real {
                edge.placed = Some(add.dst.clone());
            }
            if let Some(at) = edge.searched.as_mut().filter(|_| keeps_place) {
                *at = without_climb(at, real, root);
            }
        }
        resolution.merge(theirs);
        starts.push(StartFile {
            needs_host_dir,
            ..start
        });
    }
    Ok(AddedLibs {
        names: own_names,
        files: starts,
        openers,
    })
}

// The one read of each added file, and how the image can use it.
fn read_added(
    binary: &Path,
    main: &resolver::ElfInfo,
    added: &[AddFile],
    sysroot: &Sysroot,
) -> Result<Vec<(StartFile, Kind)>> {
    let root = sysroot.root().path();
    let mut files = Vec::new();
    for add in added {
        let shown = display::printable(&add.src);
        // Found as the root sees it, like the packed binary (TASK-331). Its real path.
        let real =
            resolver::locate(root, &add.src).with_context(|| format!("--add-binary {shown}"))?;
        #[cfg(test)]
        super::tests::run_hook(&super::tests::AFTER_LOCATE, &real);
        // What a message calls it, as for the packed binary.
        let called = if sysroot.root().is_host() {
            &add.src
        } else {
            &real
        };
        let (mut start, _) = resolver::read_start(root, &real, called).map_err(|e| {
            // The hint only fits a file that was read and is not an ELF at all: a missing
            // path or a damaged ELF has its own fix.
            if is_readable_non_elf(root, &real) {
                e.context(format!(
                    "--add-binary {shown} is not an ELF file: add it with --add-file"
                ))
            } else {
                e.context(format!("--add-binary {shown}"))
            }
        })?;
        #[cfg(test)]
        super::tests::run_hook(&super::tests::AFTER_READ, &real);
        start.keeps_host_dir = add.dst.parent() == real.parent();
        let info = &start.object.info;
        added_binary_fits(binary, main, info, &shown)?;
        let kind = Kind::of(info);
        files.push((start, kind));
    }
    Ok(files)
}

// A walk, and whether its file needs its host directory.
type Judged = (bool, resolver::Resolution);

// `--require` judges what ships, once each walk is known. A name that only the walk of a library alone
// has, and not the one that a program leads it to, brings the first one back.
fn keep_required(
    walks: &mut [(Judged, Option<Judged>)],
    shipped: &HashSet<String>,
    added: &[AddFile],
    require: &[String],
) {
    let has = |walk: &Judged, name: &String| library_names(&walk.1).contains(name);
    // One that comes back can take a name away, so ask again. Each comes back once.
    while let Some((i, name)) = require
        .iter()
        .filter(|name| !shipped.contains(*name) && !walks.iter().any(|(walk, _)| has(walk, name)))
        .find_map(|name| {
            let brings = |alone: &Judged| has(alone, name);
            let at = |(_, alone): &(_, Option<Judged>)| alone.as_ref().is_some_and(brings);
            Some((walks.iter().position(at)?, name))
        })
    {
        let (walk, alone) = &mut walks[i];
        let Some((needs_host_dir, alone)) = alone.take() else {
            return;
        };
        let name = display::escape_if_line_breaking(name);
        let why = format!("it does not lead to the required {name}");
        let shown = display::printable(&added[i].src);
        *walk = (needs_host_dir, not_opened(alone, &shown, &why));
    }
}

// A file that `--add-file` or `--add-binary` puts in the image.
struct Placed {
    // The file that it copies. `None` for an `--add-file` link that can stay a link.
    real: Option<PathBuf>,
    is_binary: bool,
    dst: PathBuf,
    // `dst` with the links of the host's directories followed.
    dst_real: PathBuf,
}

fn placed_files(opts: &PackOptions, binaries: &[(StartFile, Kind)], root: &Path) -> Vec<Placed> {
    let copies = |add: &AddFile| opts.symlinks == SymlinkMode::CopyAll || !add.src.is_symlink();
    let files = opts.add_files.iter().map(|add| {
        let real = copies(add).then(|| resolver::locate(root, &add.src).ok());
        (add, real.flatten(), false)
    });
    let binaries = opts.add_binaries.iter().zip(binaries);
    let binaries = binaries.map(|(add, (start, _))| (add, Some(start.path.clone()), true));
    files
        .chain(binaries)
        .map(|(add, real, is_binary)| {
            let dst = lexical_image_path(Path::new("/"), &add.dst);
            let dir = dst.parent().unwrap_or(Path::new("/"));
            let dir = root.join(dir.strip_prefix("/").unwrap_or(dir));
            let dir = resolver::canonical_in(root, &dir).unwrap_or(dir);
            let dir = Path::new("/").join(dir.strip_prefix(root).unwrap_or(&dir));
            let dst_real = dst.file_name().map_or(dst.clone(), |name| dir.join(name));
            Placed {
                real,
                is_binary,
                dst,
                dst_real,
            }
        })
        .collect()
}

// The walk of an added library without the libraries that the user puts in the image, each at the path
// where the loader looks for it. Another file at the place of a library, or of a link to it, refuses
// the walk.
fn without_placed(
    mut walk: resolver::Resolution,
    placed: &[Placed],
) -> Result<resolver::Resolution> {
    let at = |path: &Path| lexical_image_path(Path::new("/"), &walk.image_path(path));
    // The loader must find the library on a search path, because ld.so.cache does not list it.
    let is_placed = |lib: &Path| {
        let holds = |path: &Path| {
            let path = at(path);
            let mut files = placed.iter();
            files.any(|file| file.dst == path && file.real.as_deref() == Some(lib))
        };
        let mut edges = walk.edges.iter().filter(|e| e.to.as_deref() == Some(lib));
        let mut found = false;
        edges.all(|edge| {
            if let Some(searched) = &edge.searched {
                found = true;
                return holds(searched);
            }
            if is_bare(&edge.soname) {
                return !edge.beside_file;
            }
            // The loader opens a name with a slash as a path, unless it expands a token to another one.
            found = true;
            let mut opened = walk.opened_paths().filter(|(e, ..)| *e == edge);
            !edge.as_written && opened.all(|(_, path, _)| holds(&path))
        }) && found
    };
    let (theirs, libs): (Vec<_>, Vec<_>) = walk
        .libs
        .iter()
        .cloned()
        .partition(|lib| is_placed(&lib.path));
    // Each path that the walk takes, with the file that is there.
    let mut taken = Vec::new();
    for lib in &libs {
        let own = object_of(&walk, &lib.path).and_then(|object| object.info.soname.as_deref());
        let names = [Some(lib.soname.as_str()), own].into_iter().flatten();
        let names = names.map(|name| name.strip_prefix("./").unwrap_or(name));
        let links = names.filter(|name| is_bare(name));
        let real = Some(lib.path.as_path());
        taken.extend(links.map(|name| (at(&lib.path.with_file_name(name)), real)));
        taken.push((at(&lib.path), real));
    }
    // In a cycle, an edge leads back to the added library itself, which `libs` does not hold.
    let is_itself = |path: &Path, to: &Path| {
        let same = |file: &Placed| file.real.as_deref() == Some(to);
        let there = |file: &Placed| file.dst == path || file.dst_real == path;
        !libs.iter().any(|lib| lib.path == to)
            && placed.iter().any(|file| same(file) && there(file))
    };
    let opened = walk.opened_paths().map(|(_, path, to)| (path, to));
    // The files that the stager makes for musl's search.
    let musl = walk.musl.iter();
    let links = musl.flat_map(|search| search.links.iter().map(|(path, to)| (path.clone(), &**to)));
    let opened = opened.chain(links);
    let opened = opened.filter(|(_, to)| !theirs.iter().any(|lib| lib.path == *to));
    let opened = opened.map(|(path, to)| (at(&path), to));
    let opened = opened.filter(|(path, to)| !is_itself(path, to));
    taken.extend(opened.map(|(path, to)| (path, Some(to))));
    let is_default = |dir: &PathBuf| MUSL_DEFAULT_DIRS.iter().any(|d| Path::new(d) == dir);
    let lists = walk.musl.iter().flat_map(resolver::MuslSearch::path_files);
    let lists = lists.filter(|(_, dirs)| !dirs.iter().all(is_default));
    taken.extend(lists.map(|(path_file, _)| (path_file.to_path_buf(), None)));
    let clash = |file: &&Placed| {
        // `Added::copies` leaves out an `--add-binary` file that the image holds at its `DST` as a
        // library. One that it holds at `dst_real` is the same file, copied once more to its `DST`.
        let is_file = |(at, real): &&(PathBuf, Option<&Path>)| {
            let there = *at == file.dst || *at == file.dst_real;
            file.is_binary && there && *real == file.real.as_deref()
        };
        let meets = |dst: &Path| {
            let mut taken = taken.iter().filter(|taken| !is_file(taken));
            taken.any(|(at, _)| at.starts_with(dst) || dst.starts_with(at))
        };
        meets(&file.dst) || meets(&file.dst_real)
    };
    if let Some(file) = placed.iter().find(clash) {
        bail!(
            "--add-file or --add-binary puts a file at {}",
            display::printable(&file.dst)
        );
    }
    walk.libs = libs;
    Ok(walk)
}

/// A path in the image at which the loader looks for an added file when a library that it loads needs it
/// back.
pub(super) struct WayBack {
    at: PathBuf,
    // Whether `Loads` warns if the loader does not find it there.
    checked: bool,
}

// The ways back to each added file. The stager links no such path, because it has no copy of the file
// yet. Empty for a file that the image also holds as a library: `Loads` warns of a second copy at a `DST`
// that leads to the library through a link of the host. A hard link to the library has a real path of its
// own, so this does not see it as that library.
pub(super) fn ways_back(
    files: &[StartFile],
    resolution: &resolver::Resolution,
) -> Vec<Vec<WayBack>> {
    let (is_host, is_musl) = (resolution.sysroot.is_host(), resolution.musl.is_some());
    let checked = |bare: bool| !is_host || bare && !is_musl;
    let ways = |file: &StartFile| {
        let real = file.path.as_path();
        if resolution.libs.iter().any(|lib| lib.path == real) {
            return Vec::new();
        }
        let soname = file.object.info.soname.as_deref();
        // glibc has loaded the file under that name.
        let is_named = |edge: &resolver::DepEdge| {
            resolution.musl.is_none() && soname == Some(edge.soname.as_str())
        };
        let opened = resolution.opened_paths().filter(|(.., to)| *to == real);
        let opened = opened.filter(|(edge, ..)| !is_named(edge));
        let opened = opened.map(|(edge, at, _)| {
            let at = edge.searched.clone().unwrap_or(at);
            (at, checked(is_bare(&edge.soname)))
        });
        let links = resolution.musl.iter().flat_map(|search| &search.links);
        let links = links.filter(|(_, to)| to == real);
        let links = links.map(|(at, _)| (at.clone(), checked(true)));
        let ways = opened.chain(links);
        let mut ways: Vec<_> = ways
            .map(|(at, checked)| (resolution.image_path(&at), checked))
            .collect();
        ways.sort();
        ways.dedup_by(|a, b| a.0 == b.0);
        let ways = ways.into_iter();
        ways.map(|(at, checked)| WayBack { at, checked }).collect()
    };
    files.iter().map(ways).collect()
}

// Link each of `ways` to the added file at `dst`, so the loader finds the file that it has loaded.
// Returns a warning for each one where the image holds another file, and for each one where the loader
// opens no file, unless `Loads` warns of that.
pub(super) fn link_ways_back(root: &Path, dst: &Path, ways: &[WayBack]) -> Result<Vec<String>> {
    let mut warnings = Vec::new();
    let Some(file) = stager::opened_file(root, dst) else {
        return Ok(warnings);
    };
    for WayBack { at: way, checked } in ways {
        let in_the_way = || {
            format!(
                "a library that {} loads needs it back from {}. Another file or link is in the way of \
                 that path, so the loader cannot open it there. Leave that one out, or give it another \
                 DST",
                display::printable(dst),
                display::printable(way)
            )
        };
        // Another added file can be where a directory must be.
        let Ok(link) = stager::staged_path(root, way, true) else {
            if !checked {
                warnings.push(in_the_way());
            }
            continue;
        };
        if link.symlink_metadata().is_err() {
            // Neither path goes through a link, so the value leads there on the host too.
            let value = stager::relative_link_value(link.parent().unwrap_or(root), &file);
            std::os::unix::fs::symlink(&value, &link)
                .with_context(|| format!("linking {}", display::printable(way)))?;
            crate::verbose::line(|| format!("linked {} to {}", way.display(), dst.display()));
            continue;
        }
        let there = stager::opened_file(root, way);
        // Such as an added link that leads to nothing.
        if there.is_none() && !checked {
            warnings.push(in_the_way());
        }
        // The loader maps a copy of the same content too.
        if there.is_some_and(|other| other != file) {
            warnings.push(format!(
                "a library that {} loads needs it back from {}, where the image holds another file, so \
                 the loader can load both. Leave the other file out, or give it another DST",
                display::printable(dst),
                display::printable(way)
            ));
        }
    }
    Ok(warnings)
}

// The names of an added shared library, by its DT_SONAME or by a `.so` name, as the NSS modules count.
fn own_names_of(add: &AddFile, start: &StartFile) -> Vec<String> {
    let soname = &start.object.info.soname;
    let files = [add.dst.file_name(), start.path.file_name()];
    let files = files.into_iter().flatten();
    let mut names: Vec<_> = files.map(|f| f.to_string_lossy().into_owned()).collect();
    let is_library = |name: &String| stager::is_shared_object_name(Path::new(name));
    if soname.is_none() && !names.iter().any(is_library) {
        return Vec::new();
    }
    names.extend(soname.clone());
    names
}

// How the image can use an added file.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    // It starts. glibc's `dlopen` refuses it.
    Program,
    // It has no PT_INTERP, so a program opens it. Or it is static and needs no library.
    Library,
    // A library with a PT_INTERP, such as libcap.so.2, which starts and which a program can open.
    Both,
}

impl Kind {
    fn of(info: &resolver::ElfInfo) -> Self {
        match &info.interpreter {
            None => Self::Library,
            Some(_) if info.e_type == ET_DYN && !info.pie => Self::Both,
            Some(_) => Self::Program,
        }
    }
}

// The programs of an image, each of which can open an added library. The library then takes a name
// that the program has loaded, and searches the program's RPATH (for musl, or its RUNPATH) after its own.
struct Openers<'a> {
    // The packed binary first.
    programs: Vec<Program<'a>>,
    sysroot: &'a Sysroot,
    // The index of an added library, and how a program that finds all that the library needs opens
    // it. Not a program that is a library too.
    complete: RefCell<Vec<(usize, Opening)>>,
    added: &'a [AddFile],
    files: &'a [(StartFile, Kind)],
}

// An added library that a glibc program can open only after other added ones.
struct After {
    // The library and the others, by their indexes. The others in the order in which it opens them.
    library: usize,
    others: Vec<usize>,
    // The names that the others bring.
    names: Vec<String>,
    walk: resolver::Resolution,
}

// An added library that a glibc program can open.
struct Brought {
    library: usize,
    // As in `After`.
    others: Vec<usize>,
    // The names that need no search once it is open.
    names: HashMap<String, Name>,
    // See `version_needs`.
    needs: Vec<(String, String)>,
}

// The file that has a name, and the versions that it defines.
struct Name {
    file: PathBuf,
    defined: Rc<[String]>,
}

struct Program<'a> {
    // The index of an added file.
    added: Option<usize>,
    start: &'a StartFile,
    kind: Kind,
    // Whether the image has it in its directory of the host, less the root.
    keeps_place: bool,
    // Walked for the first library that needs it: `opener` for a glibc program, else `musl`.
    opener: OnceCell<Result<Opener>>,
    musl: OnceCell<Result<MuslOpener>>,
    // See `Openers::after_others`.
    after: OnceCell<Vec<After>>,
}

impl Program<'_> {
    fn open(&self, library: &StartFile, sysroot: &Sysroot) -> Result<resolver::Resolution> {
        self.open_after(library, sysroot, &HashMap::new(), &HashSet::new())
    }

    // `loaded` and `staged` as in `Opener::resolve`. A musl program does not use them.
    fn open_after(
        &self,
        library: &StartFile,
        sysroot: &Sysroot,
        loaded: &HashMap<String, PathBuf>,
        staged: &HashSet<PathBuf>,
    ) -> Result<resolver::Resolution> {
        if self.start.object.info.is_musl() {
            let opener = self
                .musl
                .get_or_init(|| MuslOpener::new(self.start, sysroot));
            let opener = opener.as_ref().map_err(|e| anyhow!("{e:#}"))?;
            return opener.resolve(library, sysroot);
        }
        let opener = self.opener.get_or_init(|| Opener::new(self.start, sysroot));
        let opener = opener.as_ref().map_err(|e| anyhow!("{e:#}"))?;
        let mut walk = opener.resolve(library, sysroot, loaded, staged)?;
        if self.keeps_place {
            for at in walk.edges.iter_mut().filter_map(|e| e.searched.as_mut()) {
                *at = without_climb(at, &self.start.path, sysroot.root().path());
            }
        }
        Ok(walk)
    }
}

impl<'a> Openers<'a> {
    fn new(
        packed: &'a StartFile,
        added: &'a [AddFile],
        files: &'a [(StartFile, Kind)],
        sysroot: &'a Sysroot,
    ) -> Self {
        let root = sysroot.root().path();
        let packed = Program {
            added: None,
            start: packed,
            kind: Kind::Program,
            // It is in the image before the search of the cache's names.
            keeps_place: false,
            opener: OnceCell::new(),
            musl: OnceCell::new(),
            after: OnceCell::new(),
        };
        let programs = added.iter().zip(files).enumerate();
        let programs = programs.filter(|(_, (_, (_, kind)))| *kind != Kind::Library);
        let programs = programs.map(|(i, (add, (start, kind)))| {
            let place = start.path.strip_prefix(root).unwrap_or(&start.path);
            Program {
                added: Some(i),
                start,
                kind: *kind,
                keeps_place: add.dst.parent() == Path::new("/").join(place).parent(),
                opener: OnceCell::new(),
                musl: OnceCell::new(),
                after: OnceCell::new(),
            }
        });
        Self {
            programs: std::iter::once(packed).chain(programs).collect(),
            sysroot,
            complete: RefCell::default(),
            added,
            files,
        }
    }

    // See `AddedLibs::openers`. `shipped` has what the image's walk of each added file finds.
    fn of_each(&self, shipped: &[HashSet<(&Path, &str, Option<&Path>)>]) -> Vec<OpenedBy> {
        let mut openers = shipped.iter().map(|_| Vec::new()).collect::<Vec<_>>();
        for (i, opening) in self.complete.take() {
            let mut finds = opening.finds.iter();
            if finds.all(|(from, name, to)| shipped[i].contains(&(from, name, to.as_deref()))) {
                openers[i].push(opening);
            }
        }
        openers
    }

    // Keep that the program `p` leads the added file `i` to all that it needs.
    fn note_complete(&self, i: usize, p: &Program, after: Vec<usize>, walk: &resolver::Resolution) {
        let finds = finds(walk).into_iter();
        let finds =
            finds.map(|(from, name, to)| (from.into(), name.into(), to.map(Path::to_path_buf)));
        let opening = Opening {
            program: p.added.map_or(0, |added| added + 1),
            after,
            finds: finds.collect(),
        };
        self.complete.borrow_mut().push((i, opening));
    }

    // The added libraries that `program` can open only after other added ones. glibc does not search for
    // a name that something loaded has, such as its DT_SONAME.
    fn after_others(&self, program: &Program) -> Vec<After> {
        let (mut brought, mut waiting, mut found) = (Vec::new(), Vec::new(), Vec::new());
        for (i, (file, kind)) in self.files.iter().enumerate() {
            if *kind == Kind::Program || !is_openable(&file.object.info) {
                continue;
            }
            match program.open(file, self.sysroot) {
                Ok(walk) if !found_all(&walk) => waiting.push((i, file, walk)),
                Ok(walk) if loads(&walk) => {
                    brought.push(Brought::new((i, file), &[], &walk, &HashMap::new()));
                }
                _ => {}
            }
        }
        // Until a round opens none. Two that need each other stay out.
        loop {
            let known = found.len();
            waiting.retain(|(i, file, walk)| {
                let after = self.after_brought(program, (*i, file), walk, &brought);
                let Some((after, opened)) = after else {
                    return true;
                };
                brought.push(opened);
                found.push(after);
                false
            });
            if found.len() == known {
                return found;
            }
        }
    }

    // `walk` lacks libraries. `None` if no order of those in `brought` is known to give them all, each in
    // the versions that are needed.
    fn after_brought(
        &self,
        program: &Program,
        (library, file): (usize, &StartFile),
        walk: &resolver::Resolution,
        brought: &[Brought],
    ) -> Option<(After, Brought)> {
        let (mut others, mut names) = (Vec::new(), Vec::new());
        let (mut loaded, mut staged) = (HashMap::new(), HashSet::new());
        let mut defined = HashMap::new();
        let mut opened = None;
        while let Some(now) = Some(opened.as_ref().unwrap_or(walk)).filter(|now| !found_all(now)) {
            let needs = version_needs(file, now);
            for name in &now.missing {
                // Each name helps once.
                if loaded.contains_key(name) {
                    return None;
                }
                let fits = |has: &Name| {
                    let mut needs = needs.iter().filter(|(file, _)| file == name);
                    needs.all(|(_, version)| defines(&has.defined, version))
                };
                let mut candidates = brought.iter();
                let (by, has) = candidates.find_map(|by| {
                    let has = by.names.get(name).filter(|has| fits(has))?;
                    Some((by, has))
                })?;
                names.push(name.clone());
                loaded.insert(name.clone(), has.file.clone());
                defined.insert(has.file.clone(), Rc::clone(&has.defined));
                let is_added = self.files.iter().any(|(added, _)| added.path == has.file);
                staged.extend(is_added.then(|| has.file.clone()));
                for i in by.others.iter().chain([&by.library]) {
                    if !others.contains(i) {
                        others.push(*i);
                    }
                }
            }
            let walk = program.open_after(file, self.sysroot, &loaded, &staged);
            opened = Some(walk.ok()?);
        }
        let walk = opened.filter(loads)?;
        let own = Brought::new((library, file), &others, &walk, &defined);
        if !opens_in_order(brought, &own) {
            return None;
        }
        let after = After {
            library,
            others,
            names,
            walk,
        };
        Some((after, own))
    }

    // The libraries of the added file `i`, which no program can open first, if one can open it after
    // other added ones.
    fn resolve_after(
        &self,
        i: usize,
        shown: &str,
        accept: impl Fn(resolver::Resolution) -> Result<resolver::Resolution>,
    ) -> Option<resolver::Resolution> {
        let programs = self.programs.iter().filter(|p| p.kind == Kind::Program);
        let mut walks = programs.filter_map(|p| {
            let after = p.after.get_or_init(|| self.after_others(p));
            let after = after.iter().find(|after| after.library == i)?;
            let mut walk = accept(after.walk.clone()).ok()?;
            self.note_complete(i, p, after.others.clone(), &after.walk);
            let names = after.names.iter();
            let names = names.map(|name| format!("`{}`", display::escape_for_display(name)));
            let others = after.others.iter();
            let others = others.map(|other| display::printable(&self.added[*other].src));
            let warning = format!(
                "{shown} needs {}, which no search finds. A program can open it only after {}, which \
                 brings that",
                names.collect::<Vec<_>>().join(", "),
                others.collect::<Vec<_>>().join(" and "),
            );
            let about = "an added file that needs another one first";
            walk.arch_warnings.push(resolver::Line::new(about, warning));
            Some(walk)
        });
        let first = walks.next()?;
        Some(join(first, walks))
    }

    // The libraries of the added file `i`. If each program leads it to what a search for the file alone
    // finds, that walk is the answer, so the image stays as it was before 2.7.5. `accept` refuses a walk
    // whose libraries cannot join the image. If the answer lacks libraries of the walk for the file alone,
    // that one comes too, for `keep_required`.
    fn resolve(
        &self,
        i: usize,
        file: &StartFile,
        kind: Kind,
        shown: &str,
        accept: impl Fn(resolver::Resolution) -> Result<resolver::Resolution>,
    ) -> Result<(resolver::Resolution, Option<resolver::Resolution>)> {
        if kind == Kind::Program || file.object.info.needed.is_empty() {
            return Ok((resolver::resolve_start(file, self.sysroot, &[])?, None));
        }
        let programs = self.programs.iter().filter(|p| p.added != Some(i));
        let walks = programs.map(|p| {
            let walk = p.open(file, self.sysroot)?;
            if found_all(&walk) {
                if p.kind == Kind::Program {
                    self.note_complete(i, p, Vec::new(), &walk);
                }
                accept(walk)
            } else {
                Ok(walk)
            }
        });
        let opens = |walk: &resolver::Resolution| {
            found_all(walk) && symbol_version_warnings(&[(&file.path, file)], walk).is_empty()
        };
        let opened = opened_libs(walks.collect(), opens);
        let alone = if kind == Kind::Both {
            // It must start, as before.
            resolver::resolve_start(file, self.sysroot, &[])
        } else {
            resolver::resolve_library_alone(file, self.sysroot)
        };
        let alone = match alone {
            Ok(alone) if found_all(&alone) => alone,
            alone if kind == Kind::Both => return Ok((alone?, None)),
            alone => {
                let found = opened.as_ref().is_ok_and(found_all);
                let after = || self.resolve_after(i, shown, accept);
                let after = (!found).then(after).flatten();
                return Ok((after.map_or_else(|| opened.or(alone), Ok)?, None));
            }
        };
        // If no program can load it: a file that packed before must pack until 3.0
        // (COMPATIBILITY.md).
        let opened = match opened {
            Ok(opened) if found_all(&opened) => opened,
            Ok(opened) => {
                let why = format!("it does not find {}", opened.missing_for_display());
                return Ok((not_opened(alone, shown, &why), None));
            }
            Err(e) => {
                let e = format!("{e:#}");
                let why = format!("pack refuses what it finds ({})", e.trim_end_matches('.'));
                return Ok((not_opened(alone, shown, &why), None));
            }
        };
        let both = kind == Kind::Both;
        if finds(&opened) == finds(&alone) || both && finds(&opened).is_subset(&finds(&alone)) {
            return Ok((alone, None));
        }
        if !opens(&opened) {
            // The version warning says it if this walk has the same fault.
            if !opens(&alone) {
                return Ok((alone, None));
            }
            let why = "it finds a library without a symbol version that is needed";
            return Ok((not_opened(alone, shown, why), None));
        }
        Ok(if both {
            (join(alone, std::iter::once(opened)), None)
        } else {
            (opened, Some(alone))
        })
    }

    // As `resolve`, for a musl image. The walk of the packed binary is the first answer, as before 2.7.6,
    // or for a file that starts, its own. The libraries that another program leads the file to join it.
    fn resolve_musl(
        &self,
        i: usize,
        file: &StartFile,
        kind: Kind,
        accept: impl Fn(resolver::Resolution) -> Result<resolver::Resolution>,
    ) -> Result<resolver::Resolution> {
        let (start, added) = self.programs.split_at(1);
        let (first, packed) = if kind == Kind::Library {
            (start[0].open(file, self.sysroot), &[][..])
        } else {
            (resolver::resolve_start(file, self.sysroot, &[]), start)
        };
        let is_complete = first.as_ref().is_ok_and(found_all);
        // A file that starts must start, as before.
        let must_start = kind == Kind::Both && !is_complete;
        if kind == Kind::Program || must_start || file.object.info.needed.is_empty() {
            return first;
        }
        // A `Library` has the packed program's walk.
        if let (Kind::Library, true, Ok(walk)) = (kind, is_complete, &first) {
            self.note_complete(i, &start[0], Vec::new(), walk);
        }
        let others = packed.iter().chain(added).filter(|p| p.added != Some(i));
        let others = others.filter_map(|p| {
            let walk = p.open(file, self.sysroot).ok().filter(found_all)?;
            if p.kind == Kind::Program {
                self.note_complete(i, p, Vec::new(), &walk);
            }
            Some(walk)
        });
        let others: Vec<_> = others.collect();
        // A walk with a warning is one that the program can fail to load.
        let usable = others.iter();
        let usable = usable.filter(|walk| walk.warnings_of_295().next().is_none());
        let mut usable = usable.filter_map(|walk| accept(walk.clone()).ok());
        match first {
            Ok(first) if is_complete => Ok(join(first, usable)),
            // The pack fails without another walk.
            first => match usable.next() {
                Some(walk) => Ok(join(walk, usable)),
                None => others.into_iter().next().map_or(first, Ok),
            },
        }
    }
}

// Whether glibc's `dlopen` takes the file, and takes it as a library of another one.
fn is_openable(info: &resolver::ElfInfo) -> bool {
    info.e_type == ET_DYN && !info.pie && !info.no_open
}

// ld.so takes any version from a library that defines none.
fn defines(defined: &[String], version: &String) -> bool {
    defined.is_empty() || defined.contains(version)
}

// The versions that `file` and the libraries of its walk need, each with the name of the library.
fn version_needs(file: &StartFile, walk: &resolver::Resolution) -> Vec<(String, String)> {
    let libs = walk
        .libs
        .iter()
        .filter_map(|lib| object_of(walk, &lib.path));
    let libs = libs.flat_map(|object| &object.versions.needed);
    let needs = file.object.versions.needed.iter().chain(libs);
    needs.cloned().collect()
}

// Whether glibc's `dlopen` takes each library of a complete walk, with the versions that are needed.
fn loads(walk: &resolver::Resolution) -> bool {
    let object = |at: &Path| object_of(walk, at);
    let mut libs = walk.libs.iter().filter_map(|lib| object(&lib.path));
    let mut edges = walk.edges.iter();
    libs.all(|object| is_openable(&object.info))
        && edges.all(|edge| {
            let ends = (object(&edge.from), edge.to.as_deref().and_then(object));
            let (Some(from), Some(to)) = ends else {
                return true;
            };
            let mut needs = from.versions.needed.iter();
            needs.all(|(name, version)| {
                *name != edge.soname || defines(&to.versions.defined, version)
            })
        })
}

// Whether each one of `last.others`, and then `last`, gets the versions that it needs from what those
// before it loaded: the first library with a name answers to it.
fn opens_in_order(brought: &[Brought], last: &Brought) -> bool {
    let mut names: HashMap<&String, &Name> = HashMap::new();
    let known: HashMap<_, _> = brought.iter().map(|one| (one.library, one)).collect();
    let others = last.others.iter().filter_map(|i| known.get(i).copied());
    others.chain([last]).all(|one| {
        let mut needs = one.needs.iter();
        let fits = needs.all(|(file, version)| {
            let has = names.get(file);
            has.is_none_or(|has| defines(&has.defined, version))
        });
        for (name, has) in &one.names {
            names.entry(name).or_insert(has);
        }
        fits
    })
}

impl Brought {
    // `file` has the walk `walk` after `others`. `known` has the versions of the files that they loaded.
    fn new(
        (library, file): (usize, &StartFile),
        others: &[usize],
        walk: &resolver::Resolution,
        known: &HashMap<PathBuf, Rc<[String]>>,
    ) -> Self {
        let defined = |at: &Path| {
            let own = || object_of(walk, at).map(|object| object.versions.defined.as_slice());
            let known = known.get(at).cloned();
            known.unwrap_or_else(|| own().unwrap_or_default().into())
        };
        let edges = walk.edges.iter();
        let needed = edges.filter_map(|e| Some((e.soname.clone(), e.to.as_ref()?)));
        let files = walk.libs.iter().map(|lib| &lib.path).chain([&file.path]);
        let own = files.filter_map(|at| Some((object_of(walk, at)?.info.soname.clone()?, at)));
        let mut names = HashMap::new();
        for (name, at) in own.chain(needed).filter(|(name, _)| is_bare(name)) {
            names.entry(name).or_insert_with(|| Name {
                file: at.clone(),
                defined: defined(at),
            });
        }
        Self {
            library,
            others: others.to_vec(),
            names,
            needs: version_needs(file, walk),
        }
    }
}

// The stager refuses each ELF of the image with such a name.
fn refuse_climbing_soname(walk: &resolver::Resolution) -> Result<()> {
    let climbs = |name: &str| name.split('/').any(|part| part == "..");
    for lib in &walk.libs {
        let own = object_of(walk, &lib.path).and_then(|object| object.info.soname.as_deref());
        if let Some(name) = own.filter(|name| climbs(name)) {
            bail!(
                "{} has the DT_SONAME `{}`, which has a `..` part",
                display::printable(&lib.path),
                display::escape_for_display(name)
            );
        }
    }
    Ok(())
}

// `--deny` judges what ships. A walk that brings a denied library must not fail a pack that the walk
// for the file alone passes.
fn refuse_denied(walk: &resolver::Resolution, deny: &[String]) -> Result<()> {
    let names = library_names(walk);
    if let Some(name) = deny.iter().find(|name| names.contains(*name)) {
        bail!(
            "denied library present: {}",
            display::escape_if_line_breaking(name)
        );
    }
    Ok(())
}

fn found_all(walk: &resolver::Resolution) -> bool {
    walk.missing.is_empty()
}

fn finds(walk: &resolver::Resolution) -> HashSet<(&Path, &str, Option<&Path>)> {
    let edges = walk.edges.iter();
    edges
        .map(|e| (e.from.as_path(), e.soname.as_str(), e.to.as_deref()))
        .collect()
}

// The libraries of a file that each program of `walks` opens, the packed one first. Two programs can
// lead it to two copies of one, and the image then holds both. A program with which it cannot load
// does not count, if there is another.
fn opened_libs(
    walks: Vec<Result<resolver::Resolution>>,
    opens: impl Fn(&resolver::Resolution) -> bool,
) -> Result<resolver::Resolution> {
    let is = |walk: &Result<_>, test: &dyn Fn(&resolver::Resolution) -> bool| {
        walk.as_ref().is_ok_and(test)
    };
    if !walks.iter().any(|walk| is(walk, &opens)) {
        let best = walks.iter().position(|walk| is(walk, &found_all));
        let mut walks = walks;
        return walks.swap_remove(best.unwrap_or(0));
    }
    let mut usable = walks.into_iter().filter_map(Result::ok).filter(opens);
    let first = usable.next().unwrap_or_default();
    Ok(join(first, usable))
}

fn not_opened(mut alone: resolver::Resolution, shown: &str, why: &str) -> resolver::Resolution {
    let warning = format!(
        "when a program in the image opens {shown}, the loader can fail to load a library that it \
         needs: {why}. The image holds the libraries that a search for this file alone finds. Put a \
         usable copy in a directory that the loader searches first"
    );
    let about = "an added file whose libraries can fail to load";
    let warning = resolver::Line::new(about, warning);
    alone.arch_warnings.push(warning);
    alone
}

// The walks of one added file as one, with what they share only once.
fn join(
    mut first: resolver::Resolution,
    more: impl Iterator<Item = resolver::Resolution>,
) -> resolver::Resolution {
    for mut walk in more {
        let known: HashSet<_> = first.edges.iter().collect();
        walk.edges.retain(|edge| !known.contains(edge));
        walk.notes.retain(|note| !first.notes.contains(note));
        let warned = &first.arch_warnings;
        walk.arch_warnings
            .retain(|warning| !warned.contains(warning));
        first.needs_host_dir |= walk.needs_host_dir;
        first.merge(walk);
    }
    first
}

// `at` with no `..` right after the directory of `real`, such as from an RPATH `$ORIGIN/../lib`. The
// stager looks for `at` in the image before that directory is there. `real` holds no link, so the
// text gives the same place.
fn without_climb(at: &Path, real: &Path, root: &Path) -> PathBuf {
    let mut dir = real.parent().unwrap_or(root).to_path_buf();
    let Ok(rest) = at.strip_prefix(&dir) else {
        return at.to_path_buf();
    };
    let mut rest = rest.components().peekable();
    while rest.next_if_eq(&Component::ParentDir).is_some() {
        if dir != root {
            dir.pop();
        }
    }
    dir.join(rest.collect::<PathBuf>())
}

// Whether the `$ORIGIN` check takes an added file only in its host directory, a `--sysroot` prefix
// included: a library loads only from there, or the walk leaves a needed name as written. The walk
// `theirs` of a file that keeps this directory reads its entries only that way, so another one tells
// whether the place without the prefix works too. That one is the same for each walk, so `there` keeps
// its result.
fn needs_host_dir(
    start: &StartFile,
    theirs: &resolver::Resolution,
    sysroot: &Sysroot,
    there: &OnceCell<bool>,
) -> bool {
    let info = &start.object.info;
    if !resolver::origin_leads(info) {
        return true;
    }
    if sysroot.root().is_host() || !start.keeps_host_dir || !resolver::origin_in_an_entry(info) {
        return theirs.needs_host_dir;
    }
    *there.get_or_init(|| resolver::needs_host_dir_there(start, sysroot))
}

// The paths of `dsts` at which the loader can open a library, by a search entry or by a needed name,
// for one of `programs` (real path and image path) or for a library that it loads. A library in
// `dsts` reads its own `$ORIGIN` from there. `lib` is the value of `$LIB`. It compares the text of a
// DST, so a link that a `--symlinks` mode keeps counts, and its target does not.
pub(super) fn loadable_dsts(
    programs: Vec<(PathBuf, PathBuf)>,
    dsts: &HashSet<&Path>,
    resolution: &resolver::Resolution,
    lib: &str,
) -> HashSet<PathBuf> {
    let mut loadable = HashSet::new();
    // In each directory that it searches, the loader first tries the copies for the CPU.
    let mut by_cpu: HashMap<PathBuf, Vec<&Path>> = HashMap::new();
    for dst in dsts {
        if let Some(name) = resolver::hwcaps_baseline(dst) {
            by_cpu.entry(name).or_default().push(dst);
        }
    }
    // The other directories of a search path lead to none of `dsts`, and a long one can expand to
    // gigabytes.
    let places = by_cpu
        .keys()
        .map(PathBuf::as_path)
        .chain(dsts.iter().copied());
    let wanted: HashSet<PathBuf> = places.filter_map(|p| Some(p.parent()?.into())).collect();
    // Each object at a place, with the RPATH directories of all the objects that load it there. A set
    // only grows, so a cycle of libraries ends.
    let mut seen: HashMap<(PathBuf, PathBuf), BTreeSet<PathBuf>> = HashMap::new();
    let mut todo: Vec<_> = programs.into_iter().map(|p| (p, BTreeSet::new())).collect();
    while let Some((object, rpath)) = todo.pop() {
        let known = seen.get(&object);
        if known.is_some_and(|known| rpath.is_subset(known)) {
            continue;
        }
        let mut rpath = &rpath | known.unwrap_or(&BTreeSet::new());
        seen.insert(object.clone(), rpath.clone());
        let (real, at) = object;
        let Some(info) = resolution.objects.get(&real).map(|object| &object.info) else {
            continue;
        };
        let expand = |text| resolver::loader_paths(text, &at, info, lib);
        let dirs = |raw| {
            let dirs = search_entries(last_list(raw)).flat_map(expand);
            let dirs = dirs.map(|dir| lexical_image_path(Path::new("/"), &dir));
            dirs.filter(|dir| wanted.contains(dir))
        };
        // The loader ignores each RPATH for an object with a RUNPATH, and that object's own too.
        let runpath: BTreeSet<_> = dirs(&info.runpaths).collect();
        if info.runpaths.is_empty() {
            rpath.extend(dirs(&info.rpaths));
        }
        let search = if info.runpaths.is_empty() {
            &rpath
        } else {
            &runpath
        };
        let edges = resolution.edges.iter();
        // An `--include` too, which the program opens with `dlopen`. A path there is how the user named
        // the file on the host, so it tells no path that the program opens.
        for edge in edges.filter(|e| e.from == real) {
            let Some(to) = &edge.to else { continue };
            let mut opened = expand(&edge.soname);
            let bare = opened.iter().all(|name| name.components().count() == 1);
            if bare {
                let there = |dir: &PathBuf| opened.iter().map(|name| dir.join(name)).collect();
                opened = search.iter().flat_map::<Vec<_>, _>(there).collect();
            } else if !edge.declared {
                opened.clear();
            }
            let mut hits = Vec::new();
            for path in opened {
                let path = lexical_image_path(Path::new("/"), &path);
                let copies = by_cpu.get(&path).filter(|_| bare).into_iter().flatten();
                hits.extend(copies.chain(dsts.get(path.as_path())).map(PathBuf::from));
            }
            let places = hits.iter().cloned().chain([resolution.image_path(to)]);
            todo.extend(places.map(|at| ((to.clone(), at), rpath.clone())));
            loadable.extend(hits);
        }
    }
    loadable
}

// The refusal when one of `names`, which an added file needs, is musl's libc in a glibc image. A
// glibc host has no such library: `libc.so` there is a linker script, or nothing (TASK-705).
fn needs_musl(
    binary: &Path,
    main: &resolver::ElfInfo,
    names: &[String],
    shown: &str,
) -> Option<String> {
    if main.uses_libc() != Some(resolver::Libc::Glibc) {
        return None;
    }
    let name = names
        .iter()
        .find(|n| *n == "libc.so" || n.starts_with("libc.musl-"))?;
    Some(format!(
        "--add-binary {shown} needs `{}`, the name of musl's C library, and {} uses glibc. Pack \
         programs and libraries of one libc in one image",
        display::escape_for_display(name),
        display::printable(binary)
    ))
}

// A library or static ELF names no loader, so `added_binary_fits` cannot see its libc. It
// shows in what the added file loads: a glibc `libc.so.6` beside a musl loader, or musl's libc
// in a glibc image, sits in the image and never loads (D9).
// musl's walk takes `libc.so.6` for its own libc, so a glibc build shows only in the
// `GLIBC_*` symbol versions that the added file or a library it loads needs.
fn added_libs_fit(
    binary: &Path,
    main: &resolver::ElfInfo,
    added: &StartFile,
    theirs: &resolver::Resolution,
    shown: &str,
) -> Result<()> {
    let Some(ours) = main.uses_libc() else {
        return Ok(());
    };
    if let Some(refusal) = needs_musl(binary, main, &theirs.missing, shown) {
        bail!(refusal);
    }
    if ours == resolver::Libc::Musl {
        let none = resolver::SymbolVersions::default();
        let libs = theirs.libs.iter().map(|lib| {
            let versions = object_of(theirs, &lib.path).map_or(&none, |o| &o.versions);
            (lib.path.as_path(), versions)
        });
        let own = (added.path.as_path(), &added.object.versions);
        for (object, versions) in std::iter::once(own).chain(libs) {
            let Some((file, version)) = versions
                .needed
                .iter()
                .find(|(_, v)| v.starts_with("GLIBC_"))
            else {
                continue;
            };
            let through = if object == added.path {
                String::new()
            } else {
                format!(" through {}", display::printable(object))
            };
            bail!(
                "--add-binary {shown} loads glibc{through}: it needs `{}` from `{}`, and {} \
                 uses musl. Pack programs and libraries of one libc in one image.",
                display::escape_for_display(version),
                display::escape_for_display(file),
                display::printable(binary)
            );
        }
    }
    for lib in &theirs.libs {
        let Some(object) = object_of(theirs, &lib.path) else {
            continue;
        };
        if let Some(theirs) = object.info.libc.filter(|libc| *libc != ours) {
            bail!(
                "--add-binary {shown} loads {theirs} through {}, and {} uses {ours}. Pack \
                 programs and libraries of one libc in one image.",
                display::printable(&lib.path),
                display::printable(binary)
            );
        }
    }
    Ok(())
}

pub(super) fn added_binary_fits(
    binary: &Path,
    main: &resolver::ElfInfo,
    added: &resolver::ElfInfo,
    shown: &str,
) -> Result<()> {
    // One libc for every program in one image (D9). A static ELF or a library has none.
    if let (Some(ours), Some(theirs)) = (main.uses_libc(), added.uses_libc()) {
        if ours != theirs {
            bail!(
                "--add-binary {shown} uses {theirs}, and {} uses {ours}. Pack programs of one \
                 libc in one image.",
                display::printable(binary)
            );
        }
    }
    if (added.machine, added.is_64) != (main.machine, main.is_64) {
        let arch = |i: &resolver::ElfInfo| {
            format!(
                "{} {}-bit",
                goblin::elf::header::machine_to_str(i.machine),
                if i.is_64 { 64 } else { 32 }
            )
        };
        bail!(
            "--add-binary {shown} is built for {}, and the packed binary for {}. One image \
             runs one architecture, so add a build of {shown} for {}",
            arch(added),
            arch(main),
            arch(main)
        );
    }
    // A static ELF, or a shared library, has no PT_INTERP and runs under any loader.
    if let Some(theirs) = &added.interpreter {
        if added.interpreter != main.interpreter {
            let ours = main.interpreter.as_deref().map_or_else(
                || "no interpreter (it is static)".to_string(),
                |i| format!("`{}`", display::escape_for_display(i)),
            );
            bail!(
                "--add-binary {shown} loads through `{}`, and the packed binary through {ours}. \
                 The image stages one loader, so add a build of {shown} that uses the packed \
                 binary's loader",
                display::escape_for_display(theirs)
            );
        }
    }
    Ok(())
}

// `path` opens inside `root`, without waiting on a FIFO.
fn is_readable_non_elf(root: &Path, path: &Path) -> bool {
    use std::io::Read;
    let mut magic = [0u8; 4];
    let Ok(mut file) = resolver::open_in(root, path, true) else {
        return false;
    };
    if !file.metadata().is_ok_and(|meta| meta.is_file()) {
        return false;
    }
    let read = file.read(&mut magic).unwrap_or(0);
    magic[..read] != *b"\x7fELF"
}

// ld.so expands `$ORIGIN` against the directory the program sits in inside the image. So an ELF
// that searches through `$ORIGIN` must land in the directory whose libraries the resolver staged,
// or they are not the ones ld.so looks for at run time. That is the directory of `place`, the file's
// place in the image without a `--sysroot` prefix, or `real` if the file `needs_host_dir`. Its real
// host directory passes too, as in 2.6.5.
fn origin_fits(
    info: &resolver::ElfInfo,
    add: &AddFile,
    real: &Path,
    place: &Path,
    hint: &str,
) -> Result<()> {
    let uses_origin = info
        .rpaths
        .iter()
        .chain(&info.runpaths)
        .chain(&info.needed)
        .any(|p| resolver::names_origin(p));
    if !uses_origin {
        return Ok(());
    }
    let dir = add.dst.parent();
    if dir != place.parent() && dir != real.parent() {
        // Both paths can hold text from a crafted file, and the option is there to be pasted.
        let takes = match shell_pair(&add.src, place) {
            Some(pair) => format!("`--add-binary {pair}`{hint}"),
            None => format!(
                "{} with --add-binary SRC:DST, where DST is {}{hint}. A path holds characters that \
                 cannot be pasted safely, so no command is given",
                prose(&add.src),
                prose(place),
            ),
        };
        bail!(
            "--add-binary {} finds libraries through `$ORIGIN`, which ld.so reads from \
             the directory of that file in the image. This check takes {takes}",
            prose(&add.src)
        );
    }
    Ok(())
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
pub(super) mod tests {
    use super::*;
    use crate::pack::tests::{
        glibc_id, glibc_program, program, read_object, swapped_after_locate, with_read_libs,
        NO_GLIBC_ID,
    };
    use crate::resolver::tests::assert_not_found;
    use crate::test_support::required;
    use std::path::PathBuf;

    // A static program loads no library, so another ARM float type does it no harm.
    #[test]
    fn an_added_program_of_another_arm_float_type_warns_unless_it_is_static() {
        let arm = |arm_float: u32, interpreter: Option<String>| resolver::ElfInfo {
            machine: goblin::elf::header::EM_ARM,
            is_64: false,
            big_endian: false,
            arm_float,
            e_type: goblin::elf::header::ET_EXEC,
            interpreter,
            ..program("")
        };
        let loader = Some("/lib/ld-linux-armhf.so.3".to_string());
        let main = arm(0x400, loader.clone());
        let warning = |added| resolver::added_misfit("/x", &added, Path::new("/app"), &main);
        assert_eq!(warning(arm(0x200, None)), None);
        assert_eq!(warning(main.clone()), None);
        // A static packed program shares no library with a tini.
        let alone = resolver::init_misfit(
            &arm(0x200, loader.clone()),
            Path::new("/app"),
            &arm(0x400, None),
        );
        assert_eq!(alone, None);
        assert_eq!(
            &*warning(arm(0x200, loader)).unwrap(),
            "--add-binary /x is a soft-float 32-bit ARM file. /app is hard-float. With the loader of \
             Debian and Ubuntu, the file cannot start in the image. With another loader, it can get wrong \
             floating-point values. This is deprecated, and 3.0 will refuse the file. Add a hard-float \
             32-bit ARM build of /x"
        );
    }

    #[test]
    fn an_added_binary_must_match_the_packed_binarys_loader_and_machine() {
        let main = glibc_program();
        let fits =
            |added: &resolver::ElfInfo| added_binary_fits(Path::new("/app"), &main, added, "/x");
        assert!(fits(&main).is_ok());
        // A static ELF, or a shared library, names no loader and fits any image.
        let static_elf = resolver::ElfInfo {
            interpreter: None,
            ..main.clone()
        };
        assert!(fits(&static_elf).is_ok());
        let other_loader = resolver::ElfInfo {
            interpreter: Some("/opt/glibc/ld.so".to_string()),
            ..main.clone()
        };
        let err = fits(&other_loader).unwrap_err().to_string();
        assert!(
            err.contains("loads through `/opt/glibc/ld.so`, and the packed binary through `"),
            "{err}"
        );
        let other_machine = resolver::ElfInfo {
            machine: if main.machine == goblin::elf::header::EM_AARCH64 {
                goblin::elf::header::EM_X86_64
            } else {
                goblin::elf::header::EM_AARCH64
            },
            ..main.clone()
        };
        let err = fits(&other_machine).unwrap_err().to_string();
        assert!(err.contains("One image runs one architecture"), "{err}");
        let other_class = resolver::ElfInfo {
            is_64: !main.is_64,
            ..main.clone()
        };
        assert!(fits(&other_class).is_err());
        // One libc for every program in one image (D9), in both directions.
        let musl = resolver::ElfInfo {
            interpreter: Some("/lib/ld-musl-x86_64.so.1".to_string()),
            ..main.clone()
        };
        assert_eq!(
            format!("{:#}", fits(&musl).unwrap_err()),
            "--add-binary /x uses musl, and /app uses glibc. Pack programs of one libc in one \
             image."
        );
        let err = added_binary_fits(Path::new("/app"), &musl, &main, "/x").unwrap_err();
        assert_eq!(
            format!("{err:#}"),
            "--add-binary /x uses glibc, and /app uses musl. Pack programs of one libc in one \
             image."
        );
        assert!(added_binary_fits(Path::new("/app"), &musl, &musl, "/x").is_ok());
    }

    // TASK-959: the paths can come from a root of another person.
    #[test]
    fn the_origin_error_gives_no_command_for_a_path_that_a_shell_would_run() {
        let info = resolver::ElfInfo {
            runpaths: vec!["$ORIGIN".to_string()],
            ..glibc_program()
        };
        let error = |src: &str, place: &str| {
            let add = AddFile {
                src: src.into(),
                dst: "/usr/local/bin/tool".into(),
                bare: false,
            };
            let place = Path::new(place);
            let err = origin_fits(&info, &add, place, place, ", hint").unwrap_err();
            let err = err.to_string();
            err.split_once("This check takes ").unwrap().1.to_string()
        };
        assert_eq!(
            error("/r/tool", "/opt/a b/tool"),
            "`--add-binary '/r/tool:/opt/a b/tool'`, hint"
        );
        for (src, place) in [
            ("/r/tool", "/opt/a;id;/tool"),
            ("/r/tool", "/opt/$(id)/tool"),
            ("/r/tool", "/opt/`id`/tool"),
            ("/r/$(id)", "/opt/tool"),
        ] {
            assert_eq!(
                error(src, place),
                format!(
                    "{src} with --add-binary SRC:DST, where DST is {}, hint. A path holds \
                     characters that cannot be pasted safely, so no command is given",
                    place.replace('`', r"\u{60}")
                )
            );
        }
    }

    #[test]
    fn an_added_binary_that_uses_origin_must_stay_in_its_real_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(tmp.path())
            .unwrap()
            .join("opt/tool/bin");
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("tool");
        std::fs::write(&src, b"elf").unwrap();
        let add = |dst: &Path| AddFile {
            src: src.clone(),
            dst: dst.to_path_buf(),
            bare: false,
        };
        let plain = glibc_program();
        let moved = add(Path::new("/usr/local/bin/tool"));
        // No `$ORIGIN`: any destination works.
        assert!(origin_fits(&plain, &moved, &src, &src, "").is_ok());
        for origin in ["$ORIGIN/../lib", "${ORIGIN}/../lib"] {
            let info = resolver::ElfInfo {
                runpaths: vec![origin.to_string()],
                ..plain.clone()
            };
            let err = origin_fits(&info, &moved, &src, &src, "")
                .unwrap_err()
                .to_string();
            assert!(
                err.contains(&format!("`--add-binary {0}:{0}`", src.display())),
                "{err}"
            );
            // Its real directory, under another name, is fine.
            assert!(origin_fits(&info, &add(&dir.join("tool2")), &src, &src, "").is_ok());
        }
        let rpath = resolver::ElfInfo {
            rpaths: vec!["$ORIGIN".to_string()],
            ..plain.clone()
        };
        assert!(origin_fits(&rpath, &moved, &src, &src, "").is_err());
    }

    // The packed program finds its copy over a link in RUNPATH that the image lacks, so through the
    // cache. An added program with a RUNPATH that works in the image has no other copy to be warned of.
    #[test]
    fn only_an_added_program_that_takes_its_library_from_the_cache_is_warned_of() {
        let id = required!(glibc_id(), NO_GLIBC_ID);
        let cc = |args: &[&str], out: &Path, src: &Path| {
            let mut cc = std::process::Command::new("cc");
            cc.args(args).arg("-o").arg(out).arg(src).status()
        };
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let src = base.join("x.c");
        std::fs::write(&src, "int two(void) { return 2; }\n").unwrap();
        for dir in ["app/bin", "app/lib", "zz"] {
            std::fs::create_dir_all(base.join(dir)).unwrap();
        }
        for (link, to) in [("cur", "zz"), ("over", "app/lib"), ("given", "app/lib")] {
            std::os::unix::fs::symlink(to, base.join(link)).unwrap();
        }
        for dir in ["app/lib", "zz"] {
            let out = base.join(dir).join("libtwo.so");
            let made = cc(&["-shared", "-fPIC", "-Wl,-soname,libtwo.so"], &out, &src);
            assert!(required!(made.ok(), "no cc").success());
        }
        std::fs::write(&src, "int two(void); int main(void) { return two(); }\n").unwrap();
        let program = |name: &str, runpath: &str| {
            let out = base.join(name);
            let lib = format!("-L{}", base.join("zz").display());
            let runpath = format!("-Wl,--enable-new-dtags,-rpath,{runpath}");
            // `-l` before the source needs `--no-as-needed`.
            let args = [&lib[..], &runpath, "-Wl,--no-as-needed", "-ltwo"];
            assert!(cc(&args, &out, &src).unwrap().success());
            out
        };
        let at = |dir: &str| base.join(dir).display().to_string();
        let main = program("main", &at("cur"));
        let own = program("app/bin/own", "$ORIGIN/../lib");
        let other = program("app/bin/other", &at("over"));
        // `--add-file` puts the library at the path of the link.
        let given = program("app/bin/given", &at("given"));
        let file = format!("{0}/app/lib/libtwo.so:{0}/given/libtwo.so", base.display());
        let moved = PathBuf::from(format!("{}:/moved", other.display()));
        let warnings = |packed: &Path, added: &[&PathBuf], env: &[&str], workdir: Option<&str>| {
            let added = added.iter().map(|path| path.to_str().unwrap());
            let opts = crate::pack::PackOptions {
                add_files: vec![AddFile::parse(&file).unwrap()],
                add_binaries: added.map(|path| AddFile::parse(path).unwrap()).collect(),
                image: crate::image::ImageConfig {
                    env: env.iter().map(ToString::to_string).collect(),
                    workdir: workdir.map(ToOwned::to_owned),
                    ..Default::default()
                },
                ..Default::default()
            };
            // Only an image has a working directory.
            let mut warnings = if workdir.is_some() {
                crate::pack::stage_for_image(packed, &opts)
                    .unwrap()
                    .warnings
            } else {
                let out = tempfile::tempdir_in(&base).unwrap();
                let report = crate::pack::stage_only(packed, &out.path().join("out"), &opts);
                report.unwrap().warnings
            };
            warnings.retain(|w| w.contains("one loader cache"));
            warnings
        };
        // `own` comes first, but asks nothing of the cache.
        assert_eq!(warnings(id, &[&own, &main], &[], None), [] as [String; 0]);
        // The loader reads the image's LD_LIBRARY_PATH before the cache.
        let good = format!("LD_LIBRARY_PATH=/no:{}", at("app/lib"));
        assert_eq!(
            warnings(&main, &[&moved], &[&good], None),
            [] as [String; 0]
        );
        let no = "LD_LIBRARY_PATH=/no";
        let (top, lib) = (base.to_str(), at("app/lib"));
        for (env, workdir, warned) in [
            (&["LD_LIBRARY_PATH=$ORIGIN/../lib"][..], None, 0),
            (&["LD_LIBRARY_PATH=app/lib"], top, 0),
            (&["LD_LIBRARY_PATH=app/lib"], None, 1),
            (&["LD_LIBRARY_PATH=/no:"], Some(&lib), 0),
            (&["LD_LIBRARY_PATH="], Some(&lib), 1),
            (&[no, &good], None, 0),
            (&[&good, no], None, 1),
        ] {
            let warnings = warnings(&main, &[&other], env, workdir);
            assert_eq!(warnings.len(), warned, "{env:?} {workdir:?}: {warnings:?}");
        }
        let warnings = warnings(&main, &[&own, &given, &moved], &[], None);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        let start = format!(
            "in the image, /moved loads {}/libtwo.so for `libtwo.so`, not {}/libtwo.so, ",
            at("zz"),
            at("app/lib")
        );
        assert!(warnings[0].starts_with(&start), "{warnings:?}");
    }

    #[test]
    fn the_add_file_hint_is_only_for_a_file_that_is_not_an_elf() {
        let tmp = tempfile::tempdir().unwrap();
        let script = tmp.path().join("run.sh");
        std::fs::write(&script, b"#!/bin/sh\n").unwrap();
        assert!(is_readable_non_elf(Path::new("/"), &script));
        let empty = tmp.path().join("empty");
        std::fs::write(&empty, b"").unwrap();
        assert!(is_readable_non_elf(Path::new("/"), &empty));
        let elf = tmp.path().join("elf");
        let bytes = crate::test_support::dso_bytes(resolver::host_machine(), [], vec![0]);
        std::fs::write(&elf, bytes).unwrap();
        assert!(!is_readable_non_elf(Path::new("/"), &elf));
        assert!(!is_readable_non_elf(
            Path::new("/"),
            &tmp.path().join("missing")
        ));
        assert!(!is_readable_non_elf(Path::new("/"), tmp.path()));
    }

    #[test]
    fn an_added_programs_glibc_library_in_a_musl_image_is_judged_by_what_was_read() {
        let dir = tempfile::tempdir().unwrap();
        let lib = read_object(None, &[("libc.so.6", "GLIBC_2.17")], &[]);
        let theirs = with_read_libs(dir.path(), vec![("libx.so.1", lib)]);
        let main = program("/lib/ld-musl-x86_64.so.1");
        let added = start(read_object(None, &[], &[]));
        let err = added_libs_fit(Path::new("/app"), &main, &added, &theirs, "added")
            .expect_err("the library read needs glibc");
        assert!(
            format!("{err:#}").contains("loads glibc through"),
            "{err:#}"
        );
    }

    #[test]
    fn an_added_programs_musl_library_in_a_glibc_image_is_judged_by_what_was_read() {
        let dir = tempfile::tempdir().unwrap();
        let lib = read_object(Some(resolver::Libc::Musl), &[], &[]);
        let theirs = with_read_libs(dir.path(), vec![("libx.so.1", lib)]);
        let main = program("/lib64/ld-linux-x86-64.so.2");
        let added = start(read_object(None, &[], &[]));
        let err = added_libs_fit(Path::new("/app"), &main, &added, &theirs, "added")
            .expect_err("the library read is musl's");
        assert!(format!("{err:#}").contains("loads musl through"), "{err:#}");
    }

    // TASK-705. A musl library whose libc is not on a glibc host. A missing library of another
    // name, or one in a musl image, stays with the check for unresolved dependencies.
    #[test]
    fn a_missing_musl_libc_in_a_glibc_image_names_both_libcs() {
        let glibc = program("/lib64/ld-linux-x86-64.so.2");
        let musl = program("/lib/ld-musl-x86_64.so.1");
        let added = start(read_object(None, &[], &[]));
        let fits = |main, missing: &str| {
            let theirs = resolver::Resolution {
                missing: vec!["libx.so.1".into(), missing.into()],
                ..Default::default()
            };
            added_libs_fit(Path::new("/app"), main, &added, &theirs, "/x.so")
        };
        for name in ["libc.so", "libc.musl-x86_64.so.1"] {
            assert_eq!(
                fits(&glibc, name).unwrap_err().to_string(),
                format!(
                    "--add-binary /x.so needs `{name}`, the name of musl's C library, and /app \
                     uses glibc. Pack programs and libraries of one libc in one image"
                )
            );
            fits(&musl, name).unwrap();
        }
        fits(&glibc, "libc.so.6").unwrap();
    }

    // TASK-563. `--add-binary`'s data-file check opens the file inside the root.
    #[test]
    fn a_readable_non_elf_check_reads_no_host_file() {
        let (_tmp, root, host) = crate::resolver::tests::climbing_root();
        std::fs::write(host.join("data"), b"HOST SECRET").unwrap();
        std::fs::create_dir_all(root.join("in")).unwrap();
        std::fs::write(root.join("in/data"), b"root").unwrap();
        assert!(is_readable_non_elf(&root, &root.join("in/data")));
        assert!(!is_readable_non_elf(&root, &root.join("d/data")));
    }

    // TASK-614. The musl check judges the added file by the one read of it: nothing is at the path.
    #[test]
    fn the_added_file_libc_check_judges_what_was_read() {
        let main = program("/lib/ld-musl-x86_64.so.1");
        let theirs = resolver::Resolution::default();
        let fits = |object| added_libs_fit(Path::new("/app"), &main, &start(object), &theirs, "x");
        let err = fits(read_object(None, &[("libc.so.6", "GLIBC_2.17")], &[])).unwrap_err();
        assert!(err.to_string().contains("x loads glibc: it"), "{err:#}");
        fits(read_object(None, &[], &[])).unwrap();
    }

    // What was read of a file that is not at its path.
    pub(in crate::pack) fn start(object: resolver::Object) -> StartFile {
        StartFile {
            path: PathBuf::from("/nonexistent/added"),
            object,
            pin: resolver::Pin::Digest([0; 32]),
            keeps_host_dir: false,
            needs_host_dir: false,
            placed: false,
            built_at: None,
        }
    }

    // TASK-563. An `--add-binary` file is read inside the root, also when its directory is
    // swapped for a host link after `locate` found it. The hint for a non-ELF file reads it
    // there too.
    #[test]
    fn an_add_binary_dir_swapped_after_locate_reads_no_host_byte() {
        let id = required!(glibc_id(), NO_GLIBC_ID);
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let root = base.join("root");
        std::fs::create_dir_all(root.join("app")).unwrap();
        std::fs::copy(id, root.join("app/tool")).unwrap();
        std::fs::create_dir_all(base.join("host")).unwrap();
        std::fs::write(base.join("host/tool"), b"HOST SECRET").unwrap();
        let (main, _) = resolver::read_start(Path::new("/"), id, id).unwrap();
        let opts = PackOptions {
            sysroot: resolver::Root::new(root.clone()),
            add_binaries: vec![AddFile {
                src: root.join("app/tool"),
                dst: PathBuf::from("/tool"),
                bare: false,
            }],
            ..Default::default()
        };
        let mut resolution = resolver::Resolution::default();
        let result = swapped_after_locate(root.join("app"), base.join("host"), || {
            add_binary_libs(
                Path::new("/app"),
                &main,
                &mut resolution,
                &opts,
                &opts.sysroot(),
            )
        });
        let err = result.unwrap_err();
        assert_not_found(&err);
        assert!(
            !format!("{err:#}").contains("add it with --add-file"),
            "{err:#}"
        );
    }
}
