//! What a dynamic tini of `--init` loads: `pack` adds the loader and the libraries that the image
//! lacks (TASK-706, decision-250). It adds all of them or none, and only where the image has nothing.
//! A pack fails here only by `--deny`, or if it cannot remove what it added. If tini would still not
//! start, its warning says why.

use super::add_binary::added_binary_fits;
use super::glibc::symbol_version_warnings;
use super::output::shown_temp_dir;
use super::unfound::cache_error;
use super::{
    check_lib_policy, library_names, library_warnings, object_of, relative_needs, token_needs,
    token_warnings, workdir_warnings, LibPolicy, Loads, PackOptions,
};
use crate::display::{escape_if_line_breaking, printable};
use crate::resolver::{self, ElfInfo, Resolution, ResolvedLib, StartFile, Sysroot};
use crate::stager::{self, SizeEntry};
use anyhow::{bail, Context, Result};
use std::cell::OnceCell;
use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

const TINI: &str = "/tini";

/// The packed program, as far as tini must fit it.
pub(super) struct Packed {
    pub(super) path: PathBuf,
    pub(super) info: ElfInfo,
    /// The strip program of `--strip`.
    pub(super) strip: Option<String>,
    /// What `add_init_libs` stages of it, after the files of tini.
    pub(super) musl: stager::MuslLate,
    /// That of its search. What this read of `ld.so.conf`, with the limits on that, counts for tini too.
    pub(super) sysroot: Sysroot,
}

/// Add what the tini of `extras` in `dest` loads, if it is a dynamic one. A line on standard error tells of
/// one, also a static one, that `resolver::init_misfit` or `resolver::init_loader_fault` finds.
/// `bundled` has each file of the image with its source, and gets the new ones. `warnings` gets the one
/// of `extras.dynamic_tini` if tini cannot start or `pack` cannot tell, or else those on the loader
/// configuration that came with tini. `packed.musl` is staged too, with any tini and without one. Returns the
/// sizes of the new files.
pub(super) fn add_init_libs(
    dest: &Path,
    opts: &PackOptions,
    packed: &Packed,
    extras: &stager::RuntimeResult,
    bundled: &mut Vec<(PathBuf, PathBuf)>,
    warnings: &mut Vec<String>,
) -> Result<Vec<SizeEntry>> {
    if extras.tini_image_path.is_some() {
        warn_of_misfit(dest, opts, packed)?;
    }
    let stage_late = || packed.musl.stage(dest, &mut stager::Made::default());
    let Some(warning) = &extras.dynamic_tini else {
        warnings.extend(stage_late());
        return Ok(Vec::new());
    };
    let mut tried = Tried::default();
    match add(dest, opts, packed, bundled, &extras.lost_libs, &mut tried) {
        Ok((absent, loader_names, sizes)) => {
            // `--deny` judges what ships. The files that were there passed it or are the user's.
            let deny = LibPolicy {
                require: &[],
                deny: &opts.deny,
            };
            check_lib_policy(&absent, &[], &loader_names, deny)?;
            bundled.extend(sources(&absent));
            // The path file of both can leave out a directory that the program's left out.
            tried.warnings.retain(|warning| !warnings.contains(warning));
            warnings.append(&mut tried.warnings);
            Ok(sizes)
        }
        Err(why) => {
            tried.made.undo()?;
            let why = format!("{why:#}");
            let why = escape_if_line_breaking(&why);
            let did = if tried.has_all {
                "had nothing to add, but"
            } else {
                "did not add them:"
            };
            warnings.push(format!("{warning}. `pack` {did} {why}"));
            warnings.extend(stage_late());
            Ok(Vec::new())
        }
    }
}

fn warn_of_misfit(dest: &Path, opts: &PackOptions, packed: &Packed) -> Result<()> {
    let staged = stager::staged_path(dest, Path::new(TINI), false)?;
    // For a dynamic one, `resolve_tini` gives the error.
    if let Ok((tini, _)) = resolver::read_start(Path::new("/"), &staged, Path::new(TINI)) {
        let info = &tini.object.info;
        let misfit = resolver::init_misfit(info, &packed.path, &packed.info);
        let fault = resolver::init_loader_fault(info, opts.sysroot().root());
        for warning in misfit.into_iter().chain(fault) {
            crate::stderr::once(format_args!("warning: {warning}"));
        }
    }
    Ok(())
}

// What `add` did and found up to an error.
#[derive(Default)]
struct Tried {
    made: stager::Made,
    // Whether the image has the loader and each library already.
    has_all: bool,
    // Those of the loader configuration, which count only if what `add` did stays.
    warnings: Vec<String>,
}

// Returns what it added, with the names of an added loader. An error is the reason why tini does not
// start.
fn add(
    dest: &Path,
    opts: &PackOptions,
    packed: &Packed,
    bundled: &[(PathBuf, PathBuf)],
    lost: &HashSet<PathBuf>,
    tried: &mut Tried,
) -> Result<(Resolution, Vec<String>, Vec<SizeEntry>)> {
    let (tini, walk, missed) = resolve_tini(dest, packed)?;
    let (absent, other) = absent_from(dest, &walk, bundled)?;
    tried.has_all = absent.interpreter.is_none() && absent.libs.is_empty();
    // 2.11.0 added nothing then, and the image stays the same.
    if let Some(missed) = missed.filter(|_| !tried.has_all) {
        bail!("{missed} not found");
    }
    if let Some((name, at)) = other {
        let (name, at) = (printable(Path::new(&name)), printable(&at));
        bail!("the image has another file or folder named {name}, at {at}");
    }
    let mut sizes = Vec::new();
    if !tried.has_all {
        // In a tree of its own, so ldconfig and strip see no file of the image.
        let work = crate::tempdir::private_tempdir(".tmp").with_context(|| {
            let temp = shown_temp_dir();
            format!("no private folder in TMPDIR ({temp}), set it to a writable directory")
        })?;
        let (strip, machine) = (packed.strip.as_deref(), tini.object.info.machine);
        (sizes, tried.warnings) =
            stager::stage_without_program(&absent, machine, work.path(), dest, strip)?;
        let config = [Path::new("/etc/ld.so.conf"), Path::new("/etc/ld.so.cache")];
        let interp = absent.interpreter.as_ref();
        let interp = interp.map(|loader| loader.image_path.as_path());
        stager::stage_absent(work.path(), dest, interp, &config, &mut tried.made)?;
    }
    // Of the whole walk, because the image can have the loader that a link leads to.
    let late = packed.musl.with_tini(&walk);
    tried.warnings.extend(late.stage(dest, &mut tried.made));
    check_starts(dest, opts, &tini, &walk, lost)?;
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

// The staged tini and what it loads. Read from the image, so it is the file that ships. Then the
// libraries that only the folders of ld.so.conf have.
fn resolve_tini(dest: &Path, packed: &Packed) -> Result<(StartFile, Resolution, Option<String>)> {
    let sysroot = &packed.sysroot;
    let staged = stager::staged_path(dest, Path::new(TINI), false)?;
    let (mut tini, _) = resolver::read_start(Path::new("/"), &staged, Path::new(TINI))?;
    tini.place_at(sysroot.root().path(), Path::new(TINI));
    let info = &tini.object.info;
    // A static program goes with any loader.
    let mut main = packed.info.clone();
    if main.interpreter.is_none() {
        main.take_loader(info);
    }
    let names_loader = info.interpreter.is_some();
    if !names_loader || added_binary_fits(Path::new(TINI), &main, info, TINI).is_err() {
        bail!("it is not built for the loader, libc and machine of the packed program");
    }
    let missed = OnceCell::new();
    let find = |sysroot: &Sysroot| {
        let walk = resolver::resolve_start(&tini, sysroot, &[])?;
        missed.get_or_init(|| (!walk.missing.is_empty()).then(|| walk.missing_for_display()));
        Ok(walk)
    };
    let mut walk = sysroot.complete(find, |walk| walk)?;
    let missed = missed.into_inner().flatten();
    if let Some(missed) = missed.as_ref().filter(|_| !walk.missing.is_empty()) {
        bail!("{missed} not found");
    }
    if walk.drop_loader_faults() {
        bail!("the kernel cannot open its loader path");
    }
    walk.name_init_loader();
    let gaps = symbol_version_warnings(&[(Path::new(TINI), &tini)], &walk);
    let warnings = walk.warnings_of_295().map(|warning| &**warning);
    if let Some(why) = warnings.chain(gaps.iter().map(|gap| &**gap)).next() {
        bail!("{why}");
    }
    // `warn_of_misfit` names a tini that does not fit, and these would blame the libraries that do.
    if resolver::init_misfit(info, &packed.path, &packed.info).is_none() {
        // Only the ARM float type differs, and the program is static.
        if !info.fits(&main) {
            walk.name_3_0_only_for_misfits_of(&main);
        }
        walk.print_arch_warnings();
    }
    Ok((tini, walk, missed))
}

// The part of `walk` that the image lacks. Then the name and the path of something else in the image with
// the name of a library: that stays, and tini or a program could load it in place of the right one. The
// links of `MuslLate` do not count, because they come after this. Those of `MuslSearch::links` do.
fn absent_from(
    dest: &Path,
    walk: &Resolution,
    bundled: &[(PathBuf, PathBuf)],
) -> Result<(Resolution, Option<(OsString, PathBuf)>)> {
    let mut absent = walk.clone();
    // Whether the image opens a copy of `real` at `at`.
    let is_copy = |at: &Path, real: &Path| {
        let opened = stager::opened_file(dest, at);
        let mut copies = bundled.iter().filter(|(source, _)| source == real);
        opened.is_some() && copies.any(|(_, copy)| stager::opened_file(dest, copy) == opened)
    };
    let loader = walk.interpreter.as_ref();
    if loader.is_some_and(|loader| is_copy(&loader.image_path, &loader.source)) {
        absent.interpreter = None;
    }
    let entries = stager::paths_by_name(dest)?;
    let (mut libs, mut other) = (Vec::new(), None);
    for lib in std::mem::take(&mut absent.libs) {
        if is_loader(walk, &lib) {
            continue;
        }
        let own = object_of(walk, &lib.path).and_then(|object| object.info.soname.as_deref());
        let file = lib.path.file_name();
        let known = [Some(lib.soname.as_ref()), own.map(str::as_ref), file];
        let edges = walk.edges.iter();
        let edges = edges.filter(|edge| edge.to.as_ref() == Some(&lib.path));
        let asked = edges.filter_map(|edge| Path::new(&edge.soname).file_name());
        let find_other = |name: &OsStr| {
            let mut found = entries.get(name).into_iter().flatten();
            let at = found.find(|at| !is_copy(at, &lib.path))?;
            Some((name.to_os_string(), at.clone()))
        };
        other = other.or_else(|| {
            known
                .into_iter()
                .flatten()
                .chain(asked)
                .find_map(find_other)
        });
        if !bundled.iter().any(|(real, _)| *real == lib.path) {
            libs.push(lib);
        }
    }
    let is_absent = |to: &Path| libs.iter().any(|lib| lib.path == to);
    absent
        .edges
        .retain(|edge| edge.to.as_deref().is_some_and(is_absent));
    absent.libs = libs;
    Ok((absent, other))
}

// Whether the kernel and the loader find in the image all that tini needs.
fn check_starts(
    dest: &Path,
    opts: &PackOptions,
    tini: &StartFile,
    walk: &Resolution,
    lost: &HashSet<PathBuf>,
) -> Result<()> {
    let workdir = opts.image.workdir.as_deref();
    let info = &tini.object.info;
    // musl never reads that cache.
    if let Some(why) = cache_error(dest).filter(|_| walk.musl.is_none()) {
        bail!("the loader may miss them, as the image's /etc/ld.so.cache is unreadable: {why:#}");
    }
    let loads = Loads::of_tini(tini, walk, opts);
    let mut unfound = library_warnings(loads.as_ref(), dest, workdir, opts, lost).0;
    let tokens = token_warnings(&token_needs(walk), dest, workdir);
    unfound.extend(tokens.into_iter().map(|(why, _)| why));
    unfound.extend(workdir_warnings(&relative_needs(walk), dest, workdir));
    unfound.extend(kernel_warning(info.interpreter.as_deref(), dest, workdir));
    match unfound.first() {
        Some(why) => bail!("{why}"),
        None => Ok(()),
    }
}

// A warning if the kernel, which opens a relative PT_INTERP from the working directory, does not get the
// loader that the image has at `interp`.
fn kernel_warning(interp: Option<&str>, dest: &Path, workdir: Option<&str>) -> Option<String> {
    let interp = interp?;
    let at = Path::new("/").join(workdir.unwrap_or("/")).join(interp);
    let opened = stager::opened_file(dest, &at);
    let is_loader = opened.is_some() && opened == stager::opened_file(dest, Path::new(interp));
    (!is_loader).then(|| format!("{} does not lead to its loader", printable(&at)))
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

#[cfg(test)]
// The fixtures need no owner-only dir.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use crate::test_support::required;

    #[test]
    fn a_relative_loader_path_must_lead_to_the_loader_from_the_working_directory() {
        let tmp = tempfile::tempdir().unwrap();
        for dir in ["lib", "app/lib"] {
            std::fs::create_dir_all(tmp.path().join(dir)).unwrap();
            std::fs::write(tmp.path().join(dir).join("ld.so"), dir).unwrap();
        }
        let warning = |interp, workdir| kernel_warning(Some(interp), tmp.path(), workdir);
        for (interp, workdir) in [("lib/ld.so", None), ("/lib/ld.so", Some("/app"))] {
            assert_eq!(warning(interp, workdir), None);
        }
        // Another file, and none.
        for (workdir, at) in [("/app", "/app/lib/ld.so"), ("/srv", "/srv/lib/ld.so")] {
            let want = format!("{at} does not lead to its loader");
            assert_eq!(warning("lib/ld.so", Some(workdir)), Some(want));
        }
    }

    // TASK-1226. In a pack from the host, as in one from a root.
    #[test]
    fn a_musl_tini_of_the_host_finds_its_libraries_by_its_own_search_path() {
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let (dest, source) = (base.join("dest"), base.join("tini.c"));
        let (own, lib) = (base.join("own"), base.join("own/libown.so.1"));
        for dir in [&dest, &own] {
            std::fs::create_dir(dir).unwrap();
        }
        std::fs::write(&source, "int main(void){return 0;}").unwrap();
        let compile = |args: &[&OsStr]| {
            let mut cc = std::process::Command::new("musl-gcc");
            cc.args(args).arg(&source).status()
        };
        let library = ["-shared", "-fPIC", "-Wl,-soname,libown.so.1", "-o"].map(OsStr::new);
        let built = compile(&[&library[..], &[lib.as_os_str()]].concat());
        assert!(required!(built.ok(), "musl-gcc is not installed").success());
        let tini = dest.join("tini");
        for origin in ["", "$ORIGIN"] {
            let search = format!("-Wl,--enable-new-dtags,-rpath,{origin}{}", own.display());
            let args = ["-Wl,--no-as-needed", &search, "-o"].map(OsStr::new);
            let args = [&args[..], &[tini.as_os_str(), lib.as_os_str()]].concat();
            assert!(compile(&args).unwrap().success());
            let opts = PackOptions::default();
            let packed = Packed {
                path: PathBuf::from("/app"),
                info: resolver::ElfInfo {
                    interpreter: None,
                    ..resolver::read_elf_info(&tini).unwrap()
                },
                strip: None,
                musl: stager::MuslLate::default(),
                sysroot: opts.sysroot(),
            };
            let lost = HashSet::new();
            let mut tried = Tried {
                made: stager::Made::default(),
                has_all: false,
                warnings: Vec::new(),
            };
            let (added, ..) = add(&dest, &opts, &packed, &[], &lost, &mut tried).unwrap();
            assert_eq!(added.libs[0].path, lib, "{origin}");
            assert!(stager::opens_file(&dest, &lib), "{origin}");
            // It still tells of a library that the loader does not find.
            tried.made.undo().unwrap();
            let (tini, walk, _) = resolve_tini(&dest, &packed).unwrap();
            let why = check_starts(&dest, &opts, &tini, &walk, &lost).unwrap_err();
            let why = why.to_string();
            assert!(why.contains("libown.so.1"), "{why}");
        }
    }
}
