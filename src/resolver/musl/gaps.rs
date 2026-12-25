//! What musl's loader (1.2.5) loads for each name of a walk, by its own reading of `$ORIGIN`. The
//! walk takes what 2.7.3 took (`MuslWalk::find`), so this compares the two, on the host for `graph`
//! and in the staged image for `pack`.

use super::{
    expand, file_id, in_root, musl_origin, musl_reserved, opened_in, parse_musl_path_file,
    path_file_entries, MUSL_DEFAULT_DIRS,
};
use crate::display::{escape_for_display, printable};
use crate::resolver::{
    canonical_in, exists_in, is_bare, leads_with_origin, push_unique, ElfInfo, Resolution,
    RpathView,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::Metadata;
use std::path::{Path, PathBuf};

// A directory of a search path with its text as musl builds it, such as `/d/`. It can be relative:
// `$ORIGIN` is empty in `/app`, so `$ORIGIN-x` is `-x` there.
#[derive(Clone)]
pub(super) struct Text {
    dir: PathBuf,
    // Whether the entry starts with `$ORIGIN`.
    led: bool,
}

pub(super) type TextView = RpathView<Vec<Text>>;

impl Text {
    // The directory, with a relative `$ORIGIN` read from `/`, a container's default working
    // directory. `None` for an entry that is relative as written.
    pub(super) fn below_top(&self) -> Option<PathBuf> {
        (self.led || self.dir.is_absolute()).then(|| self.seen_from(Path::new("/")))
    }

    fn seen_from(&self, cwd: &Path) -> PathBuf {
        if self.dir.is_absolute() {
            // Not `join`, which can change the text.
            return self.dir.clone();
        }
        cwd.join(&self.dir)
    }
}

// The search path of an object that musl opened at `origin`, before the ones `above` it. As
// `fixup_rpath`: RUNPATH or else RPATH, and none if it holds another `$` token.
pub(super) fn below(above: TextView, info: &ElfInfo, origin: &Path) -> TextView {
    let raw = info.runpaths.last().or(info.rpaths.last());
    let mut own = Vec::new();
    for entry in raw.into_iter().flat_map(|raw| raw.split([':', '\n'])) {
        let Ok(text) = expand(entry, origin) else {
            return above;
        };
        let led = leads_with_origin(entry);
        let dirs = parse_musl_path_file(text.as_bytes());
        own.extend(dirs.into_iter().map(|dir| Text { dir, led }));
    }
    if own.is_empty() {
        above
    } else {
        above.below(own)
    }
}

/// A program, or a library that it opens, that starts a walk of `Resolution`.
pub(crate) struct Start {
    /// The path that its edges have.
    pub(crate) from: PathBuf,
    /// Where it is opened: the same path, or its place in the image.
    pub(crate) at: PathBuf,
    pub(crate) info: ElfInfo,
}

/// Where the loader runs.
#[derive(Clone, Copy)]
pub(crate) enum Place<'a> {
    /// On the host, or in a chroot of the `--sysroot` root, from a directory that is not known.
    Host(&'a Path),
    /// In the image staged at the first path, from the second.
    Image(&'a Path, &'a Path),
}

impl<'a> Place<'a> {
    fn root(self) -> &'a Path {
        match self {
            Self::Host(root) | Self::Image(root, _) => root,
        }
    }
}

// What is loaded: the names it answers to, and the name that each file was opened by.
#[derive(Clone, Default)]
struct Loaded<'a> {
    // The real paths, so that a cycle ends.
    seen: HashSet<&'a Path>,
    names: HashSet<String>,
    files: HashMap<(u64, u64), String>,
}

struct Object<'a> {
    from: &'a Path,
    info: &'a ElfInfo,
    search: TextView,
    // As `WalkItem::loaded`.
    loaded: bool,
}

struct Check<'a> {
    place: Place<'a>,
    interp: &'a str,
    loader: &'a Path,
    // The files that the walk took for each name of each object. Two `--include` libraries can
    // lead to two.
    took: HashMap<(&'a Path, &'a str), Vec<&'a Path>>,
    infos: HashMap<&'a Path, &'a ElfInfo>,
    system: Vec<Text>,
    loaded: Loaded<'a>,
    // As `MuslSearch::merged`.
    merged: bool,
    queue: VecDeque<Object<'a>>,
    warnings: Vec<String>,
}

/// A warning for each library of `walk` that musl's loader does not load at `place` when it starts
/// the first of `starts`, the program, or opens each of the others.
pub(crate) fn warnings(walk: &Resolution, starts: &[Start], place: Place) -> Vec<String> {
    let (Some(search), Some(interp), [program, added @ ..]) =
        (&walk.musl, &walk.interpreter, starts)
    else {
        return Vec::new();
    };
    let mut took: HashMap<_, Vec<_>> = HashMap::new();
    for edge in &walk.edges {
        if let Some(to) = &edge.to {
            let all = took.entry((&*edge.from, &*edge.soname)).or_default();
            if !all.contains(&&**to) {
                all.push(&**to);
            }
        }
    }
    let system = path_file_entries(place.root(), &search.path_file)
        .unwrap_or_else(|| MUSL_DEFAULT_DIRS.iter().map(PathBuf::from).collect());
    let infos = walk
        .objects
        .iter()
        .map(|(at, object)| (&**at, &object.info));
    let mut check = Check {
        place,
        interp: interp.image_path.to_str().unwrap_or_default(),
        loader: &interp.source,
        took,
        infos: infos
            .chain(added.iter().map(|start| (&*start.from, &start.info)))
            .collect(),
        system: system
            .into_iter()
            .map(|dir| Text { dir, led: false })
            .collect(),
        loaded: Loaded::default(),
        merged: search.merged,
        queue: VecDeque::new(),
        warnings: Vec::new(),
    };
    let object = check.start(program, RpathView::default());
    check.names(&object);
    if !check.merged {
        check.drain();
    }
    let at_start = check.loaded.clone();
    let of_program = walk.edges.iter().filter(|e| e.from == program.from);
    for include in of_program.filter(|e| !e.declared) {
        if !check.merged {
            check.loaded = at_start.clone();
        }
        check.need(&object, &include.soname, false);
        if !check.merged {
            check.drain();
        }
    }
    check.drain();
    let at_start = if check.merged {
        check.loaded.clone()
    } else {
        at_start
    };
    for start in added {
        // An added program starts by itself.
        let (above, loaded) = if start.info.interpreter.is_some() {
            Default::default()
        } else {
            (object.search.clone(), at_start.clone())
        };
        check.loaded = loaded;
        let object = check.start(start, above);
        check.names(&object);
        check.drain();
    }
    check.warnings
}

impl<'a> Check<'a> {
    fn start(&self, start: &'a Start, above: TextView) -> Object<'a> {
        let root = match self.place {
            Place::Host(root) => root,
            Place::Image(..) => Path::new("/"),
        };
        Object {
            from: &start.from,
            info: &start.info,
            search: below(above, &start.info, &musl_origin(root, &start.at)),
            loaded: true,
        }
    }

    fn names(&mut self, object: &Object<'a>) {
        for name in &object.info.needed {
            self.need(object, name, true);
        }
    }

    fn drain(&mut self) {
        while let Some(object) = self.queue.pop_front() {
            self.names(&object);
        }
    }

    fn need(&mut self, object: &Object<'a>, name: &str, declared: bool) {
        if musl_reserved(name) || name == self.interp || self.loaded.names.contains(name) {
            return;
        }
        // Copied out, so that `self` is free.
        let Some(took) = self.took.get(&(object.from, name)).cloned() else {
            return;
        };
        if took.contains(&self.loader) {
            return;
        }
        // Whether the name answers later ones.
        let counts = !self.merged || (object.loaded && declared);
        if !is_bare(name) {
            // No search. A relative one is taken as found: `pack` checks it by itself.
            let absolute = name.starts_with('/');
            let opened = if absolute { Path::new(name) } else { took[0] };
            self.load(object, name, took[0], opened, counts);
            return;
        }
        let root = self.place.root();
        let (mut known, mut from_top) = (None, None);
        for text in object.search.lists().flatten().chain(&self.system) {
            let relative = !text.dir.is_absolute();
            let dir = match self.place {
                Place::Image(_, cwd) => text.seen_from(cwd),
                Place::Host(_) => text.seen_from(Path::new("/")),
            };
            let at = in_root(root, &dir).join(name);
            if !exists_in(root, &at) {
                continue;
            }
            let hit = (at, opened_in(&text.dir, name));
            if relative && matches!(self.place, Place::Host(_)) {
                from_top.get_or_insert(hit);
                continue;
            }
            known = Some(hit);
            break;
        }
        let same = |hit: &Option<(PathBuf, PathBuf)>| {
            let (at, opened) = hit.as_ref()?;
            let to = took.iter().find(|to| self.is_copy(at, to))?;
            Some((*to, opened.clone()))
        };
        if let Some((to, opened)) = same(&known) {
            self.load(object, name, to, &opened, counts);
            return;
        }
        let but = if let Some((to, opened)) = same(&from_top) {
            self.load(object, name, to, &opened, counts);
            "but musl's loader finds it only if the working directory is /".to_owned()
        } else if let Some((at, _)) = &known {
            if counts {
                self.loaded.names.insert(name.to_owned());
            }
            let inside = at.strip_prefix(root).unwrap_or(at);
            let shown = match self.place {
                Place::Host(_) => at.clone(),
                Place::Image(..) => Path::new("/").join(inside),
            };
            format!("but musl's loader takes {}", printable(&shown))
        } else {
            "but musl's loader does not find it".to_owned()
        };
        let warning = format!(
            "{} needs `{}`, taken from {}, {but}. So the program can fail to start, or to open the \
             library. Write an absolute directory in place of `$ORIGIN` in the search path",
            printable(object.from),
            escape_for_display(name),
            printable(took[0]),
        );
        push_unique(&mut self.warnings, warning);
    }

    // Whether the file that the loader opens at `at` is the one the walk took from `to`, or has the
    // same content.
    fn is_copy(&self, at: &Path, to: &Path) -> bool {
        let root = self.place.root();
        let to = match self.place {
            Place::Host(_) => to.to_path_buf(),
            Place::Image(..) => in_root(root, to),
        };
        let real = |path: &Path| canonical_in(root, path);
        let (Some(at), Some(to)) = (real(at), real(&to)) else {
            return false;
        };
        // The length of a regular file, as a read of a FIFO waits.
        let size = |path: &Path| Some(path.metadata().ok().filter(Metadata::is_file)?.len());
        let bytes = |path: &Path| std::fs::read(path).ok();
        file_id(&at) == file_id(&to)
            || size(&at).is_some_and(|ours| Some(ours) == size(&to)) && bytes(&at) == bytes(&to)
    }

    // The loader has `to`, opened at `opened`. A file that it already has is that object: it then
    // answers to the name it was opened by first.
    fn load(&mut self, object: &Object<'a>, name: &str, to: &'a Path, opened: &Path, counts: bool) {
        let id = file_id(to);
        if let Some(first) = id.and_then(|id| self.loaded.files.get(&id)) {
            if is_bare(name) && counts {
                self.loaded.names.insert(first.clone());
            }
            return;
        }
        let file = name.rsplit('/').next().unwrap_or(name).to_owned();
        if is_bare(name) && counts {
            self.loaded.names.insert(file.clone());
        }
        if let Some(id) = id.filter(|_| counts) {
            self.loaded.files.insert(id, file);
        }
        let new = self.loaded.seen.insert(to);
        if let Some(info) = self.infos.get(to).copied().filter(|_| new) {
            let origin = musl_origin(Path::new("/"), opened);
            let search = below(object.search.clone(), info, &origin);
            self.queue.push_back(Object {
                from: to,
                info,
                search,
                loaded: counts,
            });
        }
    }
}
