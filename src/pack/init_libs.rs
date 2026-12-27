//! What a dynamic tini of `--init` loads: `pack` adds the loader and the libraries that the image
//! lacks (TASK-706, decision-250). It adds all of them or none, and only where the image has nothing.
//! A pack fails here only by `--deny`, or if it cannot remove what it added. If tini would still not
//! start, its warning says why.

use super::add_binary::added_binary_fits;
use super::glibc::symbol_version_warnings;
use super::output::shown_temp_dir;
use super::unfound::cache_error;
use super::{
    check_lib_policy, library_names, library_warnings, loader_warning, object_of, relative_needs,
    token_needs, token_warnings, workdir_warnings, LibPolicy, Loads, PackOptions,
};
use crate::display::{escape_if_line_breaking, printable};
use crate::resolver::{self, ElfInfo, Resolution, ResolvedLib, StartFile};
use crate::stager::{self, SizeEntry};
use anyhow::{bail, Context, Result};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

const TINI: &str = "/tini";

/// The packed program, as far as tini must fit it.
pub(super) struct Packed {
    pub(super) info: ElfInfo,
    /// The strip program of `--strip`.
    pub(super) strip: Option<String>,
}

/// Add what the tini of `extras` in `dest` loads, if it is a dynamic one.
/// `bundled` has each file of the image with its source, and gets the new ones. `warnings` gets that
/// warning if tini cannot start or `pack` cannot tell. Returns the sizes of the new files.
pub(super) fn add_init_libs(
    dest: &Path,
    opts: &PackOptions,
    packed: &Packed,
    extras: &stager::RuntimeResult,
    bundled: &mut Vec<(PathBuf, PathBuf)>,
    warnings: &mut Vec<String>,
) -> Result<Vec<SizeEntry>> {
    let Some(warning) = &extras.dynamic_tini else {
        return Ok(Vec::new());
    };
    let mut before = None;
    match add(dest, opts, packed, bundled, &mut before) {
        Ok((absent, loader_names, sizes)) => {
            // `--deny` judges what ships. The files that were there passed it or are the user's.
            let deny = LibPolicy {
                require: &[],
                deny: &opts.deny,
            };
            check_lib_policy(&absent, &[], &loader_names, deny)?;
            bundled.extend(sources(&absent));
            Ok(sizes)
        }
        Err(why) => {
            if let Some(before) = before {
                stager::remove_added(dest, &before)?;
            }
            let why = format!("{why:#}");
            let why = escape_if_line_breaking(&why);
            warnings.push(format!("{warning}. `pack` did not add them: {why}"));
            Ok(Vec::new())
        }
    }
}

// `before` gets the paths in `dest` before the first change. Returns what it added, with the names of an added loader. An error is the reason why tini does not start.
fn add(
    dest: &Path,
    opts: &PackOptions,
    packed: &Packed,
    bundled: &[(PathBuf, PathBuf)],
    before: &mut Option<HashSet<PathBuf>>,
) -> Result<(Resolution, Vec<String>, Vec<SizeEntry>)> {
    let (tini, walk) = resolve_tini(dest, opts, packed)?;
    let absent = absent_from(dest, &walk, bundled)?;
    let mut sizes = Vec::new();
    if absent.interpreter.is_some() || !absent.libs.is_empty() {
        // In a tree of its own, so ldconfig and strip see no file of the image.
        let work = crate::tempdir::private_tempdir(".tmp").with_context(|| {
            let temp = shown_temp_dir();
            format!("no private folder in TMPDIR ({temp}), set it to a writable directory")
        })?;
        let (strip, machine) = (packed.strip.as_deref(), tini.object.info.machine);
        sizes = stager::stage_without_program(&absent, machine, work.path(), dest, strip)?;
        let before = before.insert(stager::entries_of(dest)?);
        stager::stage_absent(work.path(), dest, before)?;
    }
    check_starts(dest, opts, &tini, &walk)?;
    crate::verbose::line(|| {
        let added = sources(&absent).map(|(_, at)| at.display().to_string());
        format!(
            "added for {TINI}: [{}]",
            added.collect::<Vec<_>>().join(", ")
        )
    });
    let loader = absent.interpreter.as_ref();
    let names = loader.map_or_else(Vec::new, |loader| loader_names(&walk, &loader.source));
    Ok((absent, names, sizes))
}

// The staged tini and what it loads. Read from the image, so it is the file that ships.
fn resolve_tini(
    dest: &Path,
    opts: &PackOptions,
    packed: &Packed,
) -> Result<(StartFile, Resolution)> {
    let sysroot = opts.sysroot();
    let staged = stager::staged_path(dest, Path::new(TINI), false)?;
    let (mut tini, _) = resolver::read_start(Path::new("/"), &staged, Path::new(TINI))?;
    tini.place_at(sysroot.root().path(), Path::new(TINI));
    let info = &tini.object.info;
    // A static program goes with any loader.
    let main = ElfInfo {
        interpreter: packed.info.interpreter.clone().or(info.interpreter.clone()),
        ..packed.info.clone()
    };
    let names_loader = info.interpreter.is_some();
    if !names_loader || added_binary_fits(Path::new(TINI), &main, info, TINI).is_err() {
        bail!("it is not built for the loader, libc and machine of the packed program");
    }
    let walk = resolver::resolve_start(&tini, &sysroot, &[])?;
    if !walk.missing.is_empty() {
        bail!("{} not found", walk.missing_for_display());
    }
    let gaps = symbol_version_warnings(&[(Path::new(TINI), &tini)], &walk);
    if let Some(why) = walk.arch_warnings.iter().chain(&gaps).next() {
        bail!("{why}");
    }
    Ok((tini, walk))
}

// The part of `walk` that the image lacks. An error if the image has another file with the path of the
// loader or the name of a library: that one stays, and a second one could change what a program loads.
fn absent_from(
    dest: &Path,
    walk: &Resolution,
    bundled: &[(PathBuf, PathBuf)],
) -> Result<Resolution> {
    let mut absent = walk.clone();
    let taken = |at: &Path| {
        stager::staged_path(dest, at, false).is_ok_and(|p| p.exists() || p.is_symlink())
    };
    let loader = walk.interpreter.as_ref();
    let has_loader = loader.is_some_and(|loader| {
        let mut files = bundled.iter();
        files.any(|(real, at)| *real == loader.source && *at == loader.image_path)
    });
    if has_loader {
        absent.interpreter = None;
    } else if let Some(loader) = loader.filter(|loader| taken(&loader.image_path)) {
        let at = printable(&loader.image_path);
        bail!("the image has another file or link at {at}, the path of its loader");
    }
    let mut names = HashSet::new();
    for entry in crate::walk(dest) {
        let entry = entry.map_err(crate::walk_error)?;
        if !entry.file_type().is_dir() {
            names.insert(entry.file_name().to_os_string());
        }
    }
    let mut libs = Vec::new();
    for lib in std::mem::take(&mut absent.libs) {
        let is_there = bundled.iter().any(|(real, _)| *real == lib.path);
        if is_there || is_loader(walk, &lib) {
            continue;
        }
        let own = object_of(walk, &lib.path).and_then(|object| object.info.soname.as_deref());
        let file = lib.path.file_name();
        let known = [Some(lib.soname.as_ref()), own.map(str::as_ref), file];
        let edges = walk.edges.iter();
        let edges = edges.filter(|edge| edge.to.as_ref() == Some(&lib.path));
        let asked = edges.filter_map(|edge| Path::new(&edge.soname).file_name());
        if let Some(name) = known
            .into_iter()
            .flatten()
            .chain(asked)
            .find(|name| names.contains(*name))
        {
            bail!(
                "the image has another file named {}",
                printable(Path::new(name))
            );
        }
        libs.push(lib);
    }
    let is_absent = |to: &Path| libs.iter().any(|lib| lib.path == to);
    absent
        .edges
        .retain(|edge| edge.to.as_deref().is_some_and(is_absent));
    absent.libs = libs;
    Ok(absent)
}

// Whether the kernel and the loader find in the image all that tini needs.
fn check_starts(
    dest: &Path,
    opts: &PackOptions,
    tini: &StartFile,
    walk: &Resolution,
) -> Result<()> {
    let workdir = opts.image.workdir.as_deref();
    let info = &tini.object.info;
    let mut unfound = Vec::new();
    if walk.musl.is_some() {
        // `Loads` is not for this: `pack` takes no musl program from a root.
        let dirs = resolver::musl_image_dirs(dest, info);
        let is_found = |at: &Path| at.parent().is_some_and(|dir| dirs.iter().any(|d| d == dir));
        let mut libs = walk.libs.iter().filter(|lib| !is_loader(walk, lib));
        if let Some(lib) = libs.find(|lib| !is_found(&walk.image_path(&lib.path))) {
            let at = printable(&lib.path);
            bail!("musl's loader does not search the directory of {at}");
        }
    } else {
        if let Some(why) = cache_error(dest) {
            bail!(
                "the loader may miss them, as the image's /etc/ld.so.cache is unreadable: {why:#}"
            );
        }
        let loads = Loads::new(tini, (&[], Vec::new()), walk, opts);
        unfound = library_warnings(loads.as_ref(), dest, workdir, opts).0;
    }
    let tokens = token_warnings(&token_needs(walk), dest, workdir);
    unfound.extend(tokens.into_iter().map(|(why, _)| why));
    unfound.extend(workdir_warnings(&relative_needs(walk), dest, workdir));
    unfound.extend(loader_warning(info.interpreter.as_deref(), dest, workdir));
    match unfound.first() {
        Some(why) => bail!("{why}"),
        None => Ok(()),
    }
}

// Whether `lib` is the loader, found again by a name that libc needs. The loader answers to that name.
fn is_loader(walk: &Resolution, lib: &ResolvedLib) -> bool {
    let mut loader = walk.interpreter.iter();
    loader.any(|loader| loader.source == lib.path)
}

// Every name of the loader at `source`, also those by which a library of `walk` needs it.
fn loader_names(walk: &Resolution, source: &Path) -> Vec<String> {
    let mut loader = walk.clone();
    loader
        .edges
        .retain(|edge| edge.to.as_deref() == Some(source));
    loader.libs = vec![ResolvedLib {
        soname: source.to_string_lossy().into_owned(),
        path: source.to_path_buf(),
    }];
    library_names(&loader).into_iter().collect()
}

// The files of `resolution`, as `(host path, image path)`.
fn sources(resolution: &Resolution) -> impl Iterator<Item = (PathBuf, PathBuf)> + '_ {
    let loader = resolution.interpreter.iter();
    let loader = loader.map(|i| (i.source.clone(), i.image_path.clone()));
    let libs = resolution.libs.iter();
    loader.chain(libs.map(|lib| (lib.path.clone(), resolution.image_path(&lib.path))))
}
