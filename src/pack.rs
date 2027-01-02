//! Orchestrate a pack: resolve → stage → default-includes → assemble → load.
//! This is the glue behind `scratchsmith pack`. The larger policy groups are submodules.

mod add_binary;
mod glibc;
mod init_libs;
mod locales;
mod output;
mod package_lookup;
mod readable;
mod tag;
mod target;
mod unfound;
mod view;

use self::add_binary::{
    add_binary_libs, link_ways_back, loadable_dsts, ways_back, AddedLibs, WayBack,
};
use self::glibc::symbol_version_warnings;
use self::init_libs::{add_init_libs, Packed};
use self::locales::{charmap, locale_env_warning, CUtf8};
use self::output::{Output, Subject};
pub(crate) use self::package_lookup::check_packages_confine;
use self::package_lookup::{
    database_root, drop_unread_sbom, limits_tool_writes, lookup_owners, report_packages, Readers,
    Reported,
};
use self::readable::Readable;
use self::tag::image_tag;
use self::target::{refuse_for_sysroot, refuse_glibc_only_options, strip_program, tool_runs};
use self::unfound::{Image, Loads};
use self::view::View;
use crate::display;
use crate::image::{self, ImageConfig};
use crate::packages::{self, Owners, PackagesSelection};
use crate::report::{DockerSbom, PackReport, Timings};
use crate::resolver::{self, Libc, Root, StartFile, Sysroot};
use crate::smoke;
use crate::stager::{
    self, AddFile, NssSelection, RuntimeExtras, SizeEntry, SizeReport, StagedTree,
};
use crate::supplychain::{
    self, Loss, Nix, NixDatabase, NixDatabases, OwnLimit, SbomRequest, ScanRequest, ScanSummary,
    Tool, Unwritten,
};
use anyhow::{bail, Context, Result};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// How long to let a smoke-run's entrypoint run before it is stopped.
const SMOKE_TIMEOUT_SECS: u32 = 15;

// Generate the SBOM of the staged rootfs if requested, returning its path and what syft could not
// write or read. Its subject is the source of the program, or else the name that the user set for syft,
// or else the file name of the program in the image. The path of a private stage is new in each pack,
// and a signed SBOM makes it public. syft reads `view` if there is one. With `sign`, the SBOM stays in
// the private folder too. With `docker`, the last value is the SPDX document for `--push-docker-sbom`.
fn maybe_sbom(
    tree: &StagedTree,
    view: Option<&View>,
    sbom: Option<&SbomRequest>,
    source: Option<&crate::fetch::PackedSource>,
    goes: Goes,
    (sign, docker): (bool, bool),
) -> Result<(Option<PathBuf>, Option<Loss>, Option<String>)> {
    let Some(req) = sbom else {
        return Ok((None, None, None));
    };
    let rootfs = &*tree.root;
    let program = tree.entrypoint.file_name().unwrap_or_default();
    let program = program.to_string_lossy();
    let subject = source.map_or(Subject::Program(&program), |s| {
        Subject::Source(&s.report.name, Some(&s.report.version))
    });
    let docker = docker.then(|| output::docker_sbom_file(rootfs));
    let spdx = docker.as_deref();
    let loss = match goes {
        // No push stages in an output directory.
        Goes::To(output) => output.sbom(rootfs, view, req, subject)?,
        Goes::Stays { within, .. } if req.default_path => {
            output::default_sbom(rootfs, view, req, spdx, subject, within.is_some())?
        }
        Goes::Stays { .. } if sign => output::signed_sbom(rootfs, view, req, spdx, subject)?,
        Goes::Stays { within, .. } => {
            let in_place = within.is_some();
            view::generate_sbom(rootfs, view, req.format, &req.path, spdx, subject, in_place)?.0
        }
    };
    let (docker, again) = match docker {
        Some(_) => {
            output::docker_sbom(rootfs, view, subject).map(|(sbom, loss)| (Some(sbom), loss))?
        }
        None => (None, None),
    };
    Ok((Some(req.path.clone()), again.or(loss), docker))
}

// Vulnerability-scan the staged rootfs with grype when requested. It scans the files even when
// `--sbom` wrote an SBOM, so the Go findings count only code the program links (see
// `run_grype`). A `fail_on` gate turns a finding at or above that severity into a hard error,
// before anything is delivered. A gate must not pass what grype did not see, so a
// file that it left out is an error too, and else a warning (TASK-781, decision-155). An update
// of its database that it could not write is only a warning, if grype can go on without it.
// Only grype's report tells of a limit in grype's own configuration. So a pack whose package records
// have no place in the image (`Readers::blocked`) fails here for one, and `readers` says only here what
// it held back. For what grype did not see, such a limit gets a deprecation.
fn maybe_scan(
    rootfs: &Path,
    databases: &NixDatabases,
    scan: Option<&ScanRequest>,
    readers: Readers,
    warnings: &mut Vec<String>,
) -> Result<Option<ScanSummary>> {
    let Some(req) = scan else {
        return Ok(None);
    };
    // TASK-790: low room alone never fails, but here grype would miss each Nix package unseen.
    let without_copy = req.gate().and_then(|_| databases.without_copy());
    if let Some(database) = without_copy {
        bail!(
            "--scan-fail-on cannot pass this pack: {}",
            no_copy(&database)
        );
    }
    let unread = databases.unread().map(|(path, error)| {
        let (path, place) = (display::printable(&path), output::shown_place(rootfs));
        format!(
            "{path} in the image cannot be read ({error}), so the scan can miss the packages of a Nix \
             database. The files of the image are in {place}: check the disk or the network share \
             there, or use another directory"
        )
    });
    if let Some(why) = &unread {
        if req.gate().is_some() {
            bail!("--scan-fail-on cannot pass this pack: {why}");
        }
        warnings.push(why.clone());
    }
    let (summary, own_limit, loss) = supplychain::run_grype(rootfs)?;
    if let Some(why) = readers
        .blocked
        .as_ref()
        .filter(|_| own_limit != OwnLimit::Unset)
    {
        bail!(
            "the scan cannot pass this pack: grype's own configuration sets fail-on-severity, or this \
             grype does not report it, and the scan did not see the packages. {why}. Set --packages \
             report to scan without them"
        );
    }
    if let Some(threshold) = req.gate() {
        let n = summary.at_or_above(threshold);
        if n > 0 {
            bail!(
                "vulnerability scan failed: {n} finding(s) at or above {threshold:?} \
                 (critical={}, high={}, medium={}, low={}, negligible={}, unknown={})",
                summary.critical,
                summary.high,
                summary.medium,
                summary.low,
                summary.negligible,
                summary.unknown
            );
        }
    }
    let loss = databases.second_look(Tool::Grype, loss);
    let missed = loss.as_ref().is_some_and(Loss::fails_a_gate);
    let warning = loss.map(|loss| loss_warning("grype", "scan", loss));
    let missed = warning.clone().filter(|_| missed);
    if let Some(why) = missed.as_ref().filter(|_| req.gate().is_some()) {
        bail!("--scan-fail-on cannot pass this pack: {why}");
    }
    // Not for a grype that does not report its limit: most users of one have none.
    if own_limit == OwnLimit::Set {
        readers.warn_of_own_limit();
        // What fails `--scan-fail-on` above (decision-294).
        let missed = missed.or_else(|| databases.without_copy().map(|database| no_copy(&database)));
        for why in unread.into_iter().chain(missed) {
            crate::stderr::once(format_args!(
                "warning: grype's own configuration sets fail-on-severity, but the scan can miss a part \
                 of the image: {}. {WILL_FAIL}",
                // One line, also with the quote of a tool.
                why.replace("\n  | ", " | ").trim_end_matches('.')
            ));
        }
    }
    warnings.extend(warning);
    Ok(Some(summary))
}

// Why grype gets no copy of `database`, and misses its packages without a word.
fn no_copy(database: &NixDatabase) -> String {
    let (dir, path) = (output::shown_temp_dir(), display::printable(&database.path));
    let size = crate::report::human_size(database.size);
    match database.unwritable {
        None => format!(
            "{dir} has too little room for grype's copy of the Nix database {path} ({size}), so the \
             scan would miss its packages. Set TMPDIR to a writable directory with more room"
        ),
        Some((reason, hint)) => format!(
            "grype cannot write its copy of the Nix database {path} in {dir} ({reason}), so the scan \
             would miss its packages{hint}"
        ),
    }
}

fn loss_warning(tool: &str, output: &str, loss: Loss) -> String {
    let (dir, Loss { reason, hint, .. }) = (output::shown_temp_dir(), &loss);
    let unwritten =
        |failed: &str, so: &str| format!("{tool} could not {failed} in {dir} ({reason}){so}{hint}");
    let mut said = Vec::new();
    match loss.what {
        Unwritten::ImageFile => said.push(unwritten(
            "unpack an archive or copy a file of the image",
            &format!(", so the {output} does not cover all files"),
        )),
        Unwritten::Database => said.push(unwritten(
            "write the update of its vulnerability database",
            ", so it can have used an older one",
        )),
        Unwritten::Other => said.push(unwritten("write a temporary file", "")),
        Unwritten::Nothing => {}
    }
    let unread = supplychain::DAMAGED.iter().zip(loss.unread);
    let unread: Vec<_> = unread
        .filter(|(_, unread)| *unread)
        .map(|(f, _)| *f)
        .collect();
    if !unread.is_empty() {
        said.push(format!(
            "{tool} could not read all of {} of the image, which can be damaged, so the {output} does \
             not cover all files in it",
            unread.join(" and ")
        ));
    }
    if loss.late {
        said.push(format!(
            "while {tool} ran, an entry came into the directory of the pack that {tool} can read as its \
             configuration or in place of the image, so the {output} can be wrong. Remove the entry and \
             pack again"
        ));
    }
    let no_nix = format!("{tool} found no package in a Nix database of the image");
    let missed = format!("so the {output} can miss its packages");
    match loss.nix {
        Nix::Fine => {}
        Nix::NoPackage => said.push(format!(
            "{no_nix}, which can be empty, damaged or left out by your configuration of {tool}"
        )),
        Nix::NotCopied((reason, hint)) => said.push(format!(
            "{no_nix}, and its copy in {dir} failed ({reason}), {missed}{hint}"
        )),
        Nix::Incomplete((reason, hint)) => said.push(format!(
            "{no_nix}, and a second try could not unpack or copy a file of the image in {dir} \
             ({reason}), {missed}{hint}"
        )),
        Nix::FoundAgain => said.push(format!(
            "{no_nix}, but a second try did, {missed}{}",
            supplychain::MORE_ROOM
        )),
        // The error can have more than one line.
        Nix::Failed(e) => said.push(format!("{no_nix}, and a second try failed, {missed}: {e}")),
    }
    said.join(". ")
}

// The `--require` and `--deny` lists. Named fields, so a swap of the two gates shows at the call.
#[derive(Clone, Copy)]
struct LibPolicy<'a> {
    require: &'a [String],
    deny: &'a [String],
}

impl<'a> LibPolicy<'a> {
    fn of(opts: &'a PackOptions) -> Self {
        Self {
            require: &opts.require,
            deny: &opts.deny,
        }
    }
}

// Enforce the library allow/deny policy (`--require` / `--deny`) against everything that
// actually ships as a shared object: the resolved libraries, the loader, the staged NSS
// modules (which are copied in outside the dependency graph), and the shared libraries added
// with `--add-binary`. A second call, in `init_libs`, checks only `--deny`, on the files that come
// with a dynamic tini. A library counts by each of these names (TASK-336): each
// DT_NEEDED name that reached it, and the last part of one that holds a slash, its own
// DT_SONAME, and its real file name. The image can lack a link by one of them. A denied library
// present, or a required one absent, fails the pack.
fn check_lib_policy(
    resolution: &resolver::Resolution,
    staged_includes: &[PathBuf],
    added: &[String],
    policy: LibPolicy<'_>,
) -> Result<()> {
    let LibPolicy { require, deny } = policy;
    if require.is_empty() && deny.is_empty() {
        return Ok(());
    }
    let mut present = library_names(resolution);
    present.extend(added.iter().cloned());
    // The loader lives in `interpreter`, not `libs`, but it still ships.
    if let Some(interp) = &resolution.interpreter {
        if let Some(name) = interp.image_path.file_name() {
            present.insert(name.to_string_lossy().into_owned());
        }
    }
    // The default-includes report also carries nsswitch/passwd/group; keep shared objects.
    for path in staged_includes {
        if stager::is_shared_object_name(path) {
            if let Some(name) = path.file_name() {
                present.insert(name.to_string_lossy().into_owned());
            }
        }
    }
    let denied: Vec<_> = deny
        .iter()
        .filter(|d| present.contains(*d))
        .map(|d| display::escape_if_line_breaking(d))
        .collect();
    let missing: Vec<_> = require
        .iter()
        .filter(|r| !present.contains(*r))
        .map(|r| display::escape_if_line_breaking(r))
        .collect();
    let mut parts = Vec::new();
    if !denied.is_empty() {
        parts.push(format!("denied library present: {}", denied.join(", ")));
    }
    if !missing.is_empty() {
        parts.push(format!("required library missing: {}", missing.join(", ")));
    }
    if parts.is_empty() {
        Ok(())
    } else {
        bail!("library policy failed: {}", parts.join(" and "))
    }
}

// Every name of the resolved libraries, for `check_lib_policy`.
fn library_names(resolution: &resolver::Resolution) -> HashSet<String> {
    let mut present = HashSet::new();
    let mut name = |needed: &str| {
        present.insert(needed.to_string());
        if let Some((_, last)) = needed.rsplit_once('/') {
            present.insert(last.to_string());
        }
    };
    for lib in &resolution.libs {
        name(&lib.soname);
        if let Some(file) = lib.path.file_name() {
            name(&file.to_string_lossy());
        }
        // A library named by another link or path is still that library. The image can lack a link by the
        // DT_SONAME, if nothing needs the library by that name and ldconfig does not take the file name,
        // such as `e f.so`. The name counts then too:
        // `--deny` must see the library, and a stricter `--require` could fail a pack that passes.
        if let Some(own) = object_of(resolution, &lib.path).and_then(|o| o.info.soname.as_deref()) {
            name(own);
        }
    }
    // `libs` keeps one name per real file. An edge keeps the name each object asked for.
    for edge in resolution.edges.iter().filter(|e| e.to.is_some()) {
        name(&edge.soname);
    }
    present
}

/// What `build_rootfs` produced. A struct rather than a tuple because the pieces are
/// unrelated to each other and every sink threads all of them into its report. Named
/// `StagedRootfs`, not `Rootfs`: `Sink::Rootfs` in this module is the sink that stages a
/// rootfs and builds no image, and `stage_for_image` (an image sink) destructures this.
struct StagedRootfs {
    tree: StagedTree,
    size: SizeReport,
    warnings: Vec<String>,
    /// The warnings that say the loader will refuse to start an object in the image, which
    /// `--smoke` warns on until 3.0 fails the pack. They are in `warnings` too.
    will_not_start: Vec<String>,
    /// `IncludeReport::routine`.
    routine: usize,
    /// See `relative_needs`. The image sinks check them once everything is staged.
    relative_needs: Vec<(PathBuf, String)>,
    /// See `token_needs`. Every sink checks them once everything is staged.
    token_needs: Vec<TokenNeed>,
    /// See `Loads`.
    loads: Option<Loads>,
    /// The loader's image path (`PT_INTERP`), or `None` for a static binary.
    interpreter: Option<String>,
    /// The C library behind `interpreter`.
    libc: Option<Libc>,
    /// The files staged so far that a package can own, as `(host path, image path)`.
    bundled: Vec<(PathBuf, PathBuf)>,
    /// What `finish_staging` needs of the added files.
    added: Added,
    clock: Clock,
}

/// See `StagedRootfs::added`.
struct Added {
    /// The one read of each `--add-binary` file, which `finish_staging` copies.
    binaries: Vec<StartFile>,
    /// For each of `binaries`, its place in the image if that also holds it as a library.
    as_libs: Vec<Option<PathBuf>>,
    /// See `ways_back`.
    ways_back: Vec<Vec<WayBack>>,
    /// See `loadable_dsts`.
    loadable: HashSet<PathBuf>,
    /// The program that they join.
    packed: Packed,
    /// What a file of `--ca-certs`, `--tz` or `--init` can replace.
    starts: stager::Starts,
}

/// The pack's stopwatch: when it began, and the time per phase so far. Every sink starts
/// with `build_rootfs`, so that is where the clock starts. `to_rootfs` can call it twice, and sets
/// the start of the first.
struct Clock {
    started: Instant,
    timings: Timings,
}

impl Clock {
    // Stamp the total and hand the timings to the report.
    fn finish(mut self) -> Timings {
        self.timings.total_ms = millis(self.started);
        self.timings
    }
}

fn millis(since: Instant) -> u64 {
    u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX)
}

// Run one phase and return its result with how long it took. A failure returns early, so
// a failed phase has no timing -- there is no report to put it in.
fn timed<T>(phase: impl FnOnce() -> Result<T>) -> Result<(T, u64)> {
    let started = Instant::now();
    let out = phase()?;
    Ok((out, millis(started)))
}

// Resolve `binary` and build its complete rootfs (libs, loader, cache, NSS/passwd
// includes) under `dest`, optionally stripping. The shared core of every pack path.
// Returns the tree, the size report, the loader path and any include warnings (no printing).
fn build_rootfs(
    binary: &Path,
    dest: &Path,
    opts: &PackOptions,
    builds_image: bool,
) -> Result<StagedRootfs> {
    let mut clock = Clock {
        started: Instant::now(),
        timings: Timings::default(),
    };
    // What an earlier pack of this process left, as each image does.
    drop(stager::take_cleared(dest));
    let (real, named) = locate_binary(binary, opts)?;
    // What a message calls it.
    let binary = if opts.sysroot.is_host() {
        binary
    } else {
        real.as_path()
    };
    #[cfg(test)]
    tests::run_hook(&tests::AFTER_LOCATE, &real);
    let (start, bytes) = read_binary(&real, binary, opts)?;
    #[cfg(test)]
    tests::run_hook(&tests::AFTER_READ, &real);
    let info = &start.object.info;
    if info.is_musl() {
        refuse_glibc_only_options(binary, opts)?;
    }
    refuse_upx_scan_gate_on_go(&bytes, opts)?;
    drop(bytes);

    let mut warnings = opts.notes.clone();
    warnings.extend(binary_caveats(info, opts));
    // TASK-387 (F301, decision-079): the SBOM and the scan read the compressed program, and
    // syft and grype may not see a Go program's modules in it. Deprecated; 3.0 refuses it.
    if let Some(line) = upx_supplychain_deprecation(opts) {
        crate::stderr::once(format_args!("warning: {line}"));
    }

    if !opts.sysroot.is_host() {
        refuse_for_sysroot(binary, info, opts)?;
    }
    let strip = if opts.strip {
        Some(strip_program(
            binary,
            info,
            !opts.sysroot.is_host(),
            tool_runs,
        )?)
    } else {
        None
    };
    let (mut resolution, joined) = resolve_libraries(binary, &start, opts)?;
    // The stager copies the binary from its real path, which `place_at` can have replaced.
    let pin = Some(start.pin.clone());
    resolution.pins.insert(real.clone(), pin);
    let will_not_start = version_gaps(binary, &start, &joined.files, &resolution, opts);
    let mut added = added_files(&start, joined.files, &resolution, opts, strip.clone());
    warnings.extend(will_not_start.iter().cloned());
    clock.timings.resolve_ms = millis(clock.started);
    let staging = Instant::now();
    let (mut tree, default_includes) = stager::stage_with_includes(
        &real,
        &resolution,
        dest,
        stager::StageOptions {
            place: stager::Placement {
                symlinks: opts.symlinks,
                at: opts.source.as_ref().map(|s| s.image_path.as_path()),
                named: Some(&named),
            },
            nss: &opts.nss,
        },
    )?;
    tree.machine = Some(info.into());
    default_includes.print_nss_misfits(binary, info);
    added.starts = default_includes.starts;
    let routine = default_includes.routine;
    warnings.extend(default_includes.warnings);
    // Gate on the library policy over everything staged (resolved libs, the loader, the NSS
    // modules and the `--add-binary` libraries), so a denied library cannot slip in via the
    // default-includes or an added binary.
    check_lib_policy(
        &resolution,
        &default_includes.staged,
        &joined.names,
        LibPolicy::of(opts),
    )?;
    let sizes = stager::strip_and_measure_with(
        dest,
        &tree,
        &resolution,
        stager::SizeOptions {
            extra: &default_includes.staged,
            strip: strip.as_deref(),
            upx: opts.upx,
        },
    )?;
    warnings.extend(warn_of_linked_name(&tree, opts, builds_image));
    let bundled = bundled_files(&real, &tree, &resolution, &default_includes.staged);
    clock.timings.stage_ms = millis(staging);
    Ok(StagedRootfs {
        tree,
        size: sizes,
        warnings,
        will_not_start,
        routine,
        relative_needs: relative_needs(&resolution),
        token_needs: token_needs(&resolution),
        loads: Loads::new(&start, (&added.binaries, joined.openers), &resolution, opts),
        interpreter: resolution.interpreter_path(),
        libc: resolution.libc(),
        bundled,
        added,
        clock,
    })
}

// The DT_NEEDED names such as `lib/libx.so`, each with the image path of the object that needs
// it. The resolver reads one from that object's directory, and the loader opens it from the
// working directory. Not a name with a token that it expands.
fn relative_needs(resolution: &resolver::Resolution) -> Vec<(PathBuf, String)> {
    let needs = resolution.edges.iter().filter(|e| {
        e.declared
            && e.opened.is_none()
            && e.expanded.is_empty()
            && !resolver::is_bare(&e.soname)
            && Path::new(&e.soname).is_relative()
    });
    needs
        .map(|e| (resolution.image_path(&e.from), e.soname.clone()))
        .collect()
}

// A DT_NEEDED name with a token such as `$ORIGIN` or `$LIB`, whose file was found at the name as
// written, for example in a directory that is itself named `$ORIGIN`. The loader expands the token,
// so it does not open that file.
struct TokenNeed {
    // The image path of the object that needs it.
    from: PathBuf,
    name: String,
    // The paths that the loader can open it as, in the image. A warning names the first `shown`:
    // one, or each when the CPU decides which one the loader opens.
    paths: Vec<PathBuf>,
    shown: usize,
}

fn token_needs(resolution: &resolver::Resolution) -> Vec<TokenNeed> {
    let needs = resolution.opened_elsewhere();
    needs
        .map(|(e, paths, shown)| TokenNeed {
            from: (e.placed.clone()).unwrap_or_else(|| resolution.image_path(&e.from)),
            name: e.soname.clone(),
            paths,
            shown,
        })
        .collect()
}

// A warning for each of `needs` that the loader cannot open in the staged image. The loader reads a
// relative path from `workdir`, and looks a name with no `/` up on its search path. For such a name,
// a file anywhere in the image counts. With each warning, whether it holds on every CPU.
fn token_warnings(needs: &[TokenNeed], dest: &Path, workdir: Option<&str>) -> Vec<(String, bool)> {
    let workdir = Path::new("/").join(workdir.unwrap_or("/"));
    let is_bare = |at: &Path| resolver::is_bare(&at.to_string_lossy());
    let opens = |at: &PathBuf| {
        if is_bare(at) {
            let mut files = crate::walk(dest).into_iter().filter_map(Result::ok);
            files.any(|file| file.file_name() == at)
        } else {
            stager::opens_file(dest, &workdir.join(at))
        }
    };
    let mut warnings = Vec::new();
    for need in needs {
        let absent: Vec<_> = need.paths.iter().filter(|at| !opens(at)).collect();
        let by_cpu = need.shown > 1;
        let everywhere = absent.len() == need.paths.len();
        if absent.is_empty() || !(by_cpu || everywhere) {
            continue;
        }
        let bare = is_bare(&need.paths[0]);
        let mut climbs = false;
        let shown = absent[..need.shown.min(absent.len())].iter().map(|&at| {
            if bare {
                return at.clone();
            }
            // Shown with no `..`, which --add-file refuses in DST.
            let at = workdir.join(at);
            let staged = stager::staged_path(dest, &at, false).ok();
            let staged = staged.as_deref().and_then(|p| p.strip_prefix(dest).ok());
            climbs |= staged.is_none();
            staged.map_or(at, |rel| Path::new("/").join(rel))
        });
        let shown: Vec<_> = shown
            .map(|at| display::quoted(&at.to_string_lossy()))
            .collect();
        let (verb, place) = match (bare, climbs) {
            (true, _) => ("looks for", "that name in /usr/lib"),
            (false, false) => ("opens", "that path"),
            // The loader's `..` needs the folder that it climbs out of.
            (false, true) => (
                "opens",
                "the path that this leads to, and the image also needs each folder before a `..`",
            ),
        };
        let (when, start) = match (by_cpu, everywhere) {
            (false, _) => ("", "not start"),
            (true, true) => (" (by the CPU, so add each one)", "not start"),
            (true, false) => (" on some CPUs", "not start there"),
        };
        let warning = format!(
            "{} needs `{}`, which the loader {verb} as {}{when}, and the image has no such file, \
             so it will {start}. Add the library with --add-file SRC:DST, where DST is {place}",
            display::printable(&need.from),
            display::escape_for_display(&need.name),
            shown.join(" or "),
        );
        // An object can list a name twice.
        let warning = (warning, everywhere);
        if !warnings.contains(&warning) {
            warnings.push(warning);
        }
    }
    warnings
}

// A warning for each of `needs` that the loader cannot open in the staged image.
fn workdir_warnings<'a>(
    needs: &'a [(PathBuf, String)],
    dest: &'a Path,
    workdir: Option<&str>,
) -> impl Iterator<Item = String> + 'a {
    let workdir = Path::new("/").join(workdir.unwrap_or("/"));
    needs.iter().filter_map(move |(from, name)| {
        if stager::opens_file(dest, &workdir.join(name)) {
            return None;
        }
        Some(format!(
            "{} needs `{}`, a path that the loader opens from the working directory, and the \
             image has no such file under {}. Set --workdir {}",
            display::printable(from),
            display::escape_for_display(name),
            display::printable(&workdir),
            display::printable(from.parent().unwrap_or(Path::new("/"))),
        ))
    })
}

// As `Loads::warnings`. `lost` is `RuntimeResult::lost_libs`.
fn library_warnings(
    loads: Option<&Loads>,
    dest: &Path,
    workdir: Option<&str>,
    opts: &PackOptions,
    lost: &HashSet<PathBuf>,
) -> (Vec<String>, Vec<String>) {
    let image = Image {
        dest,
        workdir,
        env: &opts.image.env,
        lost,
    };
    loads.map_or_else(Default::default, |loads| loads.warnings(&image))
}

// A warning when the kernel cannot open a relative PT_INTERP, which is staged under `/`.
fn loader_warning(interp: Option<&str>, dest: &Path, workdir: Option<&str>) -> Option<String> {
    let interp = interp.filter(|interp| Path::new(interp).is_relative())?;
    let workdir = Path::new("/").join(workdir.unwrap_or("/"));
    (!stager::opens_file(dest, &workdir.join(interp))).then(|| {
        format!(
            "the program's loader path (PT_INTERP) `{}` is relative, so the kernel reads it from \
             the working directory, and the image has no such file under {}. Drop --workdir, or \
             link the program with an absolute loader path",
            display::escape_for_display(interp),
            display::printable(&workdir),
        )
    })
}

// The binary's real path, and the name the user typed.
fn locate_binary(binary: &Path, opts: &PackOptions) -> Result<(PathBuf, PathBuf)> {
    let root = opts.sysroot.path();
    // A binary under `--sysroot` is found as the root sees it: a link in the root must not
    // lead to a host file (TASK-339). The one read of it takes this real path, and everything
    // after it takes that read (TASK-614).
    let real = resolver::locate(root, binary)?;
    // The name the user typed, spelled in the root when it lies there, for the stager's
    // link back to the binary.
    let named = resolver::named_in(root, binary).unwrap_or_else(|| binary.to_path_buf());
    Ok((real, named))
}

// Pull the image of `--sysroot-image` for the architecture of `binary`, once `binary` passed the checks
// that read only it. So a wrong file fails before a large download.
fn pull_sysroot(
    binary: &Path,
    image: &str,
    opts: &PackOptions,
) -> Result<(Root, crate::proc::DirAtSignal)> {
    let (real, _) = locate_binary(binary, opts)?;
    let (start, bytes) = read_binary(&real, &real, opts)?;
    let info = &start.object.info;
    if info.is_musl() {
        refuse_glibc_only_options(&real, opts)?;
    }
    refuse_upx_scan_gate_on_go(&bytes, opts)?;
    refuse_for_sysroot(&real, info, opts)?;
    if opts.strip {
        strip_program(&real, info, true, tool_runs)?;
    }
    crate::registry::sysroot(image, info.machine)
}

// The one read of the binary at `real`, which a message calls `shown`. A program from a source is in a
// temporary directory, so its libraries are looked for from its place in the image.
fn read_binary(real: &Path, shown: &Path, opts: &PackOptions) -> Result<(StartFile, Vec<u8>)> {
    let root = opts.sysroot.path();
    let (mut start, bytes) = resolver::read_start(root, real, shown)?;
    if let Some(source) = &opts.source {
        start.place_at(root, &source.image_path);
        // 2.x reads a relative `--include` from there. `pack github` never did.
        if source.report.ecosystem == crate::fetch::Ecosystem::Go {
            start.built_at = Some(real.to_path_buf());
        }
    }
    Ok((start, bytes))
}

// What a pack of this binary cannot promise, whatever its libraries are.
fn binary_caveats(info: &resolver::ElfInfo, opts: &PackOptions) -> Vec<String> {
    let mut warnings = Vec::new();
    // dlopen'd plugins are invisible to the static graph; warn and point at the fix.
    if info.uses_dlopen {
        warnings.push(
            "binary references dlopen; runtime-loaded plugins are not in the dependency \
             graph — add them with --include <lib> if the image is missing libraries"
                .to_string(),
        );
    }
    // UPX self-decompresses at runtime, but it can break a binary that dlopen's by path or
    // self-modifies — surface the caveat whenever compression is on, and point at --smoke
    // unless the caller already asked for it.
    if opts.upx {
        let mut msg = "--upx compresses the binary; it self-decompresses at runtime but can \
                       break a binary that dlopen's by path or self-modifies"
            .to_string();
        if !opts.smoke {
            msg.push_str(" — verify the packed image with --smoke");
        }
        warnings.push(msg);
    }
    warnings
}

// The resolved libraries, `--add-binary`'s included, and what is known of each added file. A library
// that was not found fails the pack.
fn resolve_libraries(
    binary: &Path,
    start: &StartFile,
    opts: &PackOptions,
) -> Result<(resolver::Resolution, AddedLibs)> {
    let sysroot = opts.sysroot();
    let mut resolution = resolver::resolve_start(start, &sysroot, &opts.includes)?;
    let added = add_binary_libs(binary, start, &mut resolution, opts)?;
    resolution.print_deprecations();
    resolution.print_notes();
    resolution.print_arch_warnings();
    resolution.print_other_loads();
    if !resolution.missing.is_empty() {
        resolution.print_hints();
        if let Some(source) = &opts.source {
            crate::stderr::line(format_args!(
                "note: {}",
                only_the_program(source, &opts.sysroot)
            ));
        }
        bail!(
            "cannot pack: unresolved dependencies: {}",
            resolution.missing_for_display()
        );
    }
    Ok((resolution, added))
}

// Where the libraries of a program from a source come from, for a pack that misses one.
fn only_the_program(source: &crate::fetch::PackedSource, sysroot: &Root) -> String {
    use crate::fetch::Ecosystem;
    let origin = match source.report.ecosystem {
        Ecosystem::Go => "the Go build",
        Ecosystem::Github => "the release",
    };
    let root = if sysroot.is_host() {
        "this host"
    } else {
        resolver::the_root(sysroot.path())
    };
    format!(
        "only the program comes from {origin}. Its libraries come from {root}, where its `$ORIGIN` \
         is {}, its directory in the image",
        display::printable(source.image_path.parent().unwrap_or(Path::new("/")))
    )
}

// `loadable` stays empty when no file can get a `sysroot_prefix_warning`, which alone asks it.
fn added_files(
    start: &StartFile,
    binaries: Vec<StartFile>,
    resolution: &resolver::Resolution,
    opts: &PackOptions,
    strip: Option<String>,
) -> Added {
    let root = opts.sysroot.path();
    let files = opts.add_files.iter().chain(&opts.add_binaries);
    let can_warn = |add: &AddFile| {
        under_prefix(root, &add.dst).is_some()
            || add.bare && resolver::under_root(root, &add.src).is_some()
    };
    let mut loadable = HashSet::new();
    if !opts.sysroot.is_host() && files.clone().any(can_warn) {
        let dsts = files.map(|add| add.dst.as_path()).collect();
        let programs = opts.add_binaries.iter().zip(&binaries);
        let programs = programs.map(|(add, read)| (read.path.clone(), add.dst.clone()));
        let packed = (start.path.clone(), resolution.image_path(&start.path));
        let programs = programs.chain([packed]).collect();
        let lib = resolver::lib_value(&opts.sysroot(), &start.object.info);
        loadable = loadable_dsts(programs, &dsts, resolution, &lib);
    }
    let as_lib = |file: &StartFile| {
        let mut libs = resolution.libs.iter();
        let held = libs.any(|lib| lib.path == file.path);
        held.then(|| resolution.image_path(&file.path))
    };
    Added {
        as_libs: binaries.iter().map(as_lib).collect(),
        ways_back: ways_back(&binaries, resolution),
        binaries,
        loadable,
        packed: Packed {
            path: start.path.clone(),
            info: start.object.info.clone(),
            strip,
        },
        starts: stager::Starts::default(),
    }
}

impl Added {
    // Each `--add-binary` file that the image does not already open at its `DST` as a library.
    fn copies<'a>(
        &'a self,
        dest: &'a Path,
        files: &'a [AddFile],
    ) -> impl Iterator<Item = (&'a AddFile, &'a StartFile)> {
        let files = files.iter().zip(&self.binaries).zip(&self.as_libs);
        let is_there = |add: &AddFile, lib: &Path| {
            let lib = stager::opened_file(dest, lib);
            lib.is_some() && lib == stager::opened_file(dest, &add.dst)
        };
        let copies = files.filter(move |((add, _), lib)| {
            let lib = lib.as_deref();
            !lib.is_some_and(|lib| is_there(add, lib))
        });
        copies.map(|(file, _)| file)
    }
}

// A warning for each symbol version that the image lacks, from the one read of each file.
fn version_gaps(
    binary: &Path,
    start: &StartFile,
    added: &[StartFile],
    resolution: &resolver::Resolution,
    opts: &PackOptions,
) -> Vec<String> {
    // musl's loader starts a program whatever versions its libraries lack.
    if resolution.musl.is_some() {
        return Vec::new();
    }
    let names = opts.add_binaries.iter().map(|a| a.src.as_path());
    let objects: Vec<_> = std::iter::once(binary)
        .chain(names)
        .zip(std::iter::once(start).chain(added))
        .collect();
    symbol_version_warnings(&objects, resolution)
}

// TASK-401 (F301, decision-084): UPX hides a Go program's module list from syft and grype, so
// a vulnerability gate on it can pass code it never counted. Only a program with Go build info
// is refused: a C or Rust gate still counts the uncompressed libraries, so it warns (below)
// until 3.0, and refusing it in a minor would break a working gate.
fn refuse_upx_scan_gate_on_go(binary: &[u8], opts: &PackOptions) -> Result<()> {
    let gated = opts.upx && opts.scan.as_ref().is_some_and(|s| s.fail_on.is_some());
    if gated && resolver::has_go_build_info(binary) {
        bail!(crate::error::UsageError(GO_UPX_SCAN_GATE.into()));
    }
    Ok(())
}

pub(crate) const GO_UPX_SCAN_GATE: &str = "--upx (or `upx = true`) cannot go with \
     --scan-fail-on (or `scan-fail-on`) for a Go program: UPX compresses the program, and \
     syft and grype cannot read the Go modules inside it, so the gate could pass \
     vulnerabilities it never counted. Drop --upx, or the gate";

// The deprecation line for --upx with --sbom or --scan, on standard error like every
// deprecation, so a JSON report stays the same.
fn upx_supplychain_deprecation(opts: &PackOptions) -> Option<&'static str> {
    (opts.upx && (opts.sbom.is_some() || opts.scan.is_some())).then_some(
        "--upx with --sbom or --scan is deprecated, and 3.0 will refuse it: syft and grype read \
         the compressed program, and may not list what it was built from, so a severity \
         limit can miss it. Write the SBOM and scan without --upx",
    )
}

// What the resolver read of a library or the loader. It keeps a record of every ELF it typed
// in `elf_types`, so an ELF there with no record is a resolver bug, which a debug build stops
// on. A file that is no ELF has neither.
fn object_of<'a>(
    resolution: &'a resolver::Resolution,
    path: &Path,
) -> Option<&'a resolver::Object> {
    let object = resolution.objects.get(path);
    debug_assert!(
        object.is_some() || !resolution.elf_types.contains_key(path),
        "the resolver kept no record of {}, an ELF it read",
        path.display()
    );
    object
}

// The files whose owner is worth asking for, as `(host path, image path)`: the binary, the
// resolved libraries, the loader and the NSS modules. The two paths are the same for all
// but two. The loader is read from its real file and staged at the path PT_INTERP names,
// and `binary`, its real path, is named by its entrypoint.
fn bundled_files(
    binary: &Path,
    tree: &StagedTree,
    resolution: &resolver::Resolution,
    staged_includes: &[PathBuf],
) -> Vec<(PathBuf, PathBuf)> {
    let mut files = vec![(binary.to_path_buf(), tree.entrypoint.clone())];
    files.extend(
        resolution
            .libs
            .iter()
            .map(|lib| (lib.path.clone(), resolution.image_path(&lib.path))),
    );
    files.extend(
        resolution
            .interpreter
            .iter()
            .map(|i| (i.source.clone(), i.image_path.clone())),
    );
    // The include report also lists nsswitch.conf, which scratchsmith writes itself.
    files.extend(
        staged_includes
            .iter()
            .filter(|p| stager::is_shared_object_name(p))
            .map(|p| (p.clone(), resolution.image_path(p))),
    );
    files
}

// Sum the sizes of the staged rootfs's regular files — the uncompressed image content,
// including the NSS default-includes, the regenerated ld.so.cache, and the runtime extras
// (`--ca-certs`/`--tz`/`--init`), `--add-file` copies and `--locale` data that land after
// `build_rootfs`.
// Symlinks add ~0.
fn staged_size(dir: &Path) -> Result<u64> {
    let mut total = 0u64;
    for entry in crate::walk(dir) {
        let md = entry
            .and_then(|entry| entry.metadata())
            .map_err(crate::walk_error)?;
        if md.is_file() {
            total += md.len();
        }
    }
    Ok(total)
}

// Enforce `--max-size` against the FULLY staged rootfs (after default-includes and
// runtime extras), so the budget reflects the whole image, not just the ELF payload.
fn enforce_max_size(dir: &Path, max_size: Option<u64>) -> Result<()> {
    let Some(max) = max_size else { return Ok(()) };
    let total = staged_size(dir)?;
    if total > max {
        bail!(
            "packed image is {}, over the --max-size limit of {}",
            crate::report::human_size(total),
            crate::report::human_size(max)
        );
    }
    Ok(())
}

/// Everything a pack needs beyond the binary itself. A struct (rather than a long
/// argument list) so new options — sbom, runtime extras, later push/upx — don't keep
/// widening every call site.
#[derive(Debug, Default, Clone)]
// Each bool is one named CLI flag. `Sink::conflict` refuses those that a sink cannot honour.
#[allow(clippy::struct_excessive_bools)]
pub struct PackOptions {
    pub smoke: bool,
    pub strip: bool,
    /// Compress the packed binary with UPX (the executable only — not the loader/libs).
    pub upx: bool,
    pub sbom: Option<SbomRequest>,
    /// Vulnerability-scan the packed rootfs with grype; a `fail_on` gate aborts the pack.
    pub scan: Option<ScanRequest>,
    /// Why the scan gate of a project's grype configuration cannot be read. `pack` always sets
    /// it itself, and fails with it after the checks of the options.
    pub project_error: Option<String>,
    pub extras: RuntimeExtras,
    /// Host files to copy into the image (`--add-file SRC[:DST]`), beyond the fixed paths
    /// `--ca-certs` / `--tz` stage.
    pub add_files: Vec<AddFile>,
    /// ELF files to copy into the image with their shared libraries (`--add-binary
    /// SRC[:DST]`). Each is resolved like the packed binary, and its copy is of the read that
    /// its libraries were resolved from.
    pub add_binaries: Vec<AddFile>,
    /// What a symlink the user named becomes in the image: the packed binary's own path,
    /// and each `--add-file` source (`--symlinks`). Defaults to the historical flattening.
    pub symlinks: stager::SymlinkMode,
    /// Compiled glibc locales to stage under `/usr/lib/locale` (`--locale en_US.UTF-8`).
    pub locales: Vec<String>,
    /// Extra libraries (sonames or paths) to force-stage, e.g. dlopen'd plugins.
    pub includes: Vec<String>,
    /// Which name-service (NSS) modules to stage (`--nss`); default stages files + dns.
    pub nss: NssSelection,
    /// Fail the pack if any of these libraries (by soname) is staged (`--deny`).
    pub deny: Vec<String>,
    /// Fail the pack if any of these libraries (by soname) is absent (`--require`).
    pub require: Vec<String>,
    pub image: ImageConfig,
    /// Sign the pushed image with cosign (and attest the SBOM, if any). `--push` only.
    pub sign: bool,
    /// Attach a signed record of `source` to the pushed image (`--provenance`). Needs `sign`.
    pub provenance: bool,
    /// Push the manifest by its digest only, creating or moving no tag. `--push` only.
    pub push_untagged: bool,
    /// Push the SBOM in Docker's form too, so the tag names an index of the image and that SBOM. `--push`
    /// with `sbom` only.
    pub push_docker_sbom: bool,
    /// Fail the pack if the fully-staged rootfs exceeds this many bytes (`--max-size`).
    pub max_size: Option<u64>,
    /// Container engine (docker, podman or nerdctl) for the default sink and `--smoke` run
    /// (`--runtime`). Ignored by the daemonless sinks (`--oci-archive`, `--push`), which never
    /// invoke a runtime.
    pub runtime: crate::image::Runtime,
    /// Where the owning-package data for the bundled files goes (`--packages`).
    pub packages: PackagesSelection,
    /// Whether the kernel limits where the tools behind `packages` write, with a `sysroot` other
    /// than the host's `/` (`--packages-confine`).
    pub packages_confine: packages::PackagesConfine,
    /// Warnings the caller found before the pack, such as a flag that has no effect. They lead
    /// the report's warnings.
    pub notes: Vec<String>,
    /// Where an explicit `--nss` value is set (`the command line`, or the config file and
    /// profile), before the default applies. A musl pack refuses one.
    pub nss_set_in: Option<String>,
    /// Where an explicit `--locale` value is set, as for `nss_set_in`.
    pub locale_set_in: Option<String>,
    /// The root the libraries are read under: `--sysroot`, canonical, or the host's `/`.
    pub sysroot: Root,
    /// The image whose root replaces `sysroot` (`--sysroot-image`), with a digest. [`pack`] pulls it.
    pub sysroot_image: Option<String>,
    /// Where a fetched binary came from (`pack go`, `pack github`): its image path, and the
    /// report's `source`.
    pub source: Option<crate::fetch::PackedSource>,
}

impl PackOptions {
    // The root to resolve under: `--sysroot`, or the host's.
    fn sysroot(&self) -> Sysroot {
        Sysroot::of(self.sysroot.clone())
    }

    // Whether the libraries come from another root than the host's, also one not yet pulled.
    pub(crate) fn names_root(&self) -> bool {
        !self.sysroot.is_host() || self.sysroot_image.is_some()
    }

    /// Hand what the build learned to the pack: the image path and the report's `source`, the
    /// warnings first among the report's, and the labels that the user did not set.
    pub fn apply_fetched(&mut self, fetched: &crate::fetch::Fetched) {
        let key = |label: &str| label.split_once('=').map(|(k, _)| k.to_string());
        let set: Vec<_> = self.image.labels.iter().filter_map(|l| key(l)).collect();
        for label in &fetched.labels {
            if !key(label).is_some_and(|k| set.contains(&k)) {
                self.image.labels.push(label.clone());
            }
        }
        self.notes.splice(0..0, fetched.warnings.iter().cloned());
        self.source = Some(fetched.source.clone());
    }
}

/// The refusal of `provenance` for a pack of a file.
pub(crate) const NO_PROVENANCE_SOURCE: &str =
    "--provenance (or `provenance = true` in the config) records where a program from a source \
     came from, and this pack takes a file. Use it with pack go or pack github, or drop it";

/// Where a pack delivers its result. Every sink shares the resolve → stage pipeline and
/// differs only in delivery, so adding one is a new variant + a `pack` arm, not a new
/// top-level entry point.
#[derive(Clone)]
#[non_exhaustive] // new delivery sinks land in minors; not a stable exhaustive library API
pub enum Sink {
    /// Stage the rootfs into this directory and build no image (`--no-build --output`).
    Rootfs(PathBuf),
    /// Build the image and load it into the local container engine (docker, podman or
    /// nerdctl; the default sink).
    EngineLoad,
    /// Write a daemonless OCI-archive tarball to this path (`--oci-archive`).
    OciArchive(PathBuf),
    /// Push the image straight to this registry reference, daemonless (`--push`).
    Push(String),
}

/// A pack option that the chosen sink, or `--watch`, cannot honour. [`Sink::conflict`] finds
/// it; the CLI words some of them itself, because only it knows where a config value was set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive] // a new sink or option rule may add one
pub enum Conflict {
    /// `smoke` with [`Sink::Rootfs`]: no image is built, so nothing can run.
    SmokeNoBuild,
    /// `smoke` with [`Sink::OciArchive`]: nothing loads the archive to run it.
    SmokeOciArchive,
    /// `smoke` with [`Sink::Push`]: the image goes to a registry, not to a local engine.
    SmokePush,
    /// `sign` without [`Sink::Push`]: cosign signs a pushed image by its digest.
    SignWithoutPush,
    /// `push_untagged` without [`Sink::Push`]: only a push has a tag to leave alone.
    UntaggedWithoutPush,
    /// `push_docker_sbom` without [`Sink::Push`]: the SBOM goes to the registry of the image.
    DockerSbomWithoutPush,
    /// `push_docker_sbom` without `sbom`: there is no SBOM to push.
    DockerSbomWithoutSbom,
    /// `provenance` without `sign`, which needs [`Sink::Push`] itself.
    ProvenanceWithoutSign,
    /// `--watch` with [`Sink::Push`]: a registry is not the place for a pack on every save.
    WatchPush,
    /// `--watch` with `--format json`: one JSON document per pack is a stream shape nobody
    /// has chosen yet. Refusing it keeps that choice open; allowing it later is additive.
    WatchJson,
}

impl std::fmt::Display for Conflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::SmokeNoBuild => "--smoke needs a built image, so it isn't supported with --no-build; drop --smoke, or remove `smoke = true` from the config and the selected profile",
            Self::SmokeOciArchive => "--smoke needs a running image, so it isn't supported with --oci-archive; load the archive (docker load / skopeo) and run it separately, or drop --smoke",
            Self::SmokePush => "--smoke needs a running image, so it isn't supported with --push; pull the pushed image and run it separately, or drop --smoke",
            Self::SignWithoutPush => "--sign needs a push target. Pass --push or set `push` in the config, or turn signing off",
            Self::UntaggedWithoutPush => "--push-untagged needs a push target. Pass --push or set `push` in the config, or remove `push-untagged = true`",
            Self::DockerSbomWithoutPush => "--push-docker-sbom needs a push target. Pass --push or set `push` in the config, or remove `push-docker-sbom = true`",
            Self::DockerSbomWithoutSbom => "--push-docker-sbom needs --sbom. Pass --sbom or set `sbom = true`, or remove `push-docker-sbom = true`",
            Self::ProvenanceWithoutSign => "--provenance (or `provenance = true` in the config) is a signed record of the pushed image, so it needs --push and --sign. Pass both, or turn provenance off",
            Self::WatchPush => "--watch cannot push: it packs again on every change. Pass --oci-archive, remove `push` from the config/profile, or drop --watch",
            Self::WatchJson => "--watch prints a text report for each pack; it cannot be used with --format json",
        })
    }
}

impl Sink {
    /// The first rule that `opts`, `--watch` and its JSON output break for this sink. Every
    /// sink-versus-option rule lives here, in the order the CLI has always reported them, so a
    /// caller that runs this before staging refuses every one of them before any work.
    #[must_use]
    pub fn conflict(&self, opts: &PackOptions, watch: bool, json: bool) -> Option<Conflict> {
        let push = matches!(self, Self::Push(_));
        if opts.smoke && matches!(self, Self::Rootfs(_)) {
            Some(Conflict::SmokeNoBuild)
        } else if opts.sign && !push {
            Some(Conflict::SignWithoutPush)
        } else if opts.push_untagged && !push {
            Some(Conflict::UntaggedWithoutPush)
        } else if opts.push_docker_sbom && !push {
            Some(Conflict::DockerSbomWithoutPush)
        } else if opts.push_docker_sbom && opts.sbom.is_none() {
            Some(Conflict::DockerSbomWithoutSbom)
        } else if opts.provenance && !opts.sign {
            Some(Conflict::ProvenanceWithoutSign)
        } else if watch && push {
            Some(Conflict::WatchPush)
        } else if watch && json {
            Some(Conflict::WatchJson)
        } else if opts.smoke && matches!(self, Self::OciArchive(_)) {
            Some(Conflict::SmokeOciArchive)
        } else if opts.smoke && push {
            Some(Conflict::SmokePush)
        } else {
            None
        }
    }
}

/// Pack `binary` and deliver it via `sink` — the single entry point the CLI dispatches
/// to. `Rootfs` stops after staging; the image sinks build the scratch image and deliver.
///
/// # Errors
///
/// Fails with a usage error when `sink` cannot honour an option in `opts`. Also fails when the
/// binary cannot be packed, when a gate in `opts`, such as `deny` or `max_size`, does not pass, when
/// the SBOM or the scan that `opts` asks for cannot be made, and when the delivery does not succeed.
/// With a scan, it also fails when it cannot read `fail-on-severity` in a grype configuration in the
/// working directory. With `sysroot_image`, it also fails when the image cannot be pulled.
pub fn pack(binary: &Path, opts: &PackOptions, sink: Sink) -> Result<PackReport> {
    // The CLI has refused these already, worded for where each option was set; this is the
    // check for any other caller, and it runs before any staging.
    if let Some(conflict) = sink.conflict(opts, false, false) {
        bail!(crate::error::UsageError(conflict.to_string()));
    }
    if opts.provenance && opts.source.is_none() {
        bail!(crate::error::UsageError(NO_PROVENANCE_SOURCE.into()));
    }
    crate::stderr::new_run();
    // Here and not at the stage, which can run twice.
    let image = &opts.image;
    let uid = image.user.as_deref().and_then(uid_deprecation);
    let workdir = image.workdir.as_deref().and_then(workdir_deprecation);
    for line in [uid, workdir].into_iter().flatten() {
        crate::stderr::line(format_args!("warning: {line}"));
    }
    let mut opts = opts.clone();
    let (mut warnings, gate) =
        supplychain::project_configuration(opts.sbom.is_some(), opts.scan.is_some());
    opts.project_error = gate.as_ref().err().map(ToString::to_string);
    if let Some(scan) = &mut opts.scan {
        scan.project_fail_on = gate.unwrap_or(None);
    }
    let tell = |warnings: &[String]| {
        // No report holds them then, and the next pack finds no link.
        for warning in warnings {
            crate::stderr::line(format_args!("warning: {warning}"));
        }
    };
    let pulling = Instant::now();
    let pulled = match opts.sysroot_image.clone() {
        Some(image) => {
            // What would fail after the pull for a reason known now.
            let ready = match (&opts.project_error, &sink) {
                (Some(why), _) => Err(anyhow::anyhow!("{why}")),
                (None, Sink::Rootfs(dir)) => {
                    Output::open(dir).and_then(|_| output::refuse_temp_dir(dir, &image))
                }
                _ => Ok(()),
            };
            let pulled = ready.and_then(|()| pull_sysroot(binary, &image, &opts));
            let (root, dir) = pulled.inspect_err(|_| tell(&warnings))?;
            opts.sysroot = root;
            Some((dir, millis(pulling)))
        }
        None => None,
    };
    let opts = &opts;
    let default = opts.sbom.as_ref().filter(|req| req.default_path);
    let link = default.filter(|req| req.path.is_symlink());
    // Each `open_in` and `lstat_in` in the `--sysroot` root starts from this one fd (TASK-563).
    let _root = (!opts.sysroot.is_host())
        .then(|| resolver::hold_root(opts.sysroot.path(), opts.sysroot.image()));
    let packed = match sink {
        Sink::Rootfs(dir) => to_rootfs(binary, &dir, opts),
        Sink::EngineLoad => to_engine(binary, opts, !warnings.is_empty()),
        Sink::OciArchive(out) => to_oci_archive(binary, opts, &out),
        Sink::Push(reference) => to_push(binary, opts, &reference),
    };
    if let Some(req) = link.filter(|req| !req.path.is_symlink()) {
        let path = display::printable(&req.path);
        warnings.push(format!(
            "{path} was a link, and the SBOM took its place. To write through a link, name the path: \
             --sbom-file {path}"
        ));
    }
    let (delivered, mut common) = packed.inspect_err(|_| tell(&warnings))?;
    common.warnings.append(&mut warnings);
    let mut report = report(delivered, common, &opts.sysroot, opts.source.as_ref());
    if let Some((_dir, pull_ms)) = pulled {
        report.timings.total_ms += pull_ms;
    }
    Ok(report)
}

/// What a sink delivered, with only the fields that sink sets. The report's four delivery
/// fields hold exactly one value, and `signed` and `smoke_ok` only on the sink that can set
/// them, because no other shape of this enum exists.
enum Delivered {
    Rootfs {
        staged_dir: String,
    },
    /// `smoked` is true when the smoke-run passed. A failed smoke-run is an error, so the
    /// report's `smoke_ok` is never `Some(false)`. `start_unproven`: it passed with a warning
    /// that the program did not start, may not have run or probably crashed.
    EngineLoad {
        tag: String,
        smoked: bool,
        start_unproven: bool,
    },
    OciArchive {
        archive: String,
    },
    Push {
        pushed: String,
        docker_sbom: Option<DockerSbom>,
        signed: Option<String>,
    },
}

/// The report fields that every sink fills the same way.
struct Common {
    entrypoint: String,
    interpreter: Option<String>,
    libc: Option<Libc>,
    size: SizeReport,
    warnings: Vec<String>,
    sbom: Option<String>,
    scan: Option<ScanSummary>,
    packages: Reported,
    clock: Clock,
}

// The one place a PackReport is built. The --format json shape is a v1.0 contract, so the
// fields keep their order and meaning: the JSON for every sink is unchanged.
fn report(
    delivered: Delivered,
    c: Common,
    sysroot: &Root,
    source: Option<&crate::fetch::PackedSource>,
) -> PackReport {
    let (mut tag, mut archive, mut pushed, mut staged_dir) = (None, None, None, None);
    let (mut smoke_ok, mut signed, mut docker_sbom) = (None, None, None);
    let mut smoke_start_unproven = false;
    match delivered {
        Delivered::Rootfs { staged_dir: dir } => staged_dir = Some(dir),
        Delivered::EngineLoad {
            tag: t,
            smoked,
            start_unproven,
        } => {
            tag = Some(t);
            smoke_start_unproven = start_unproven;
            smoke_ok = smoked.then_some(true);
        }
        Delivered::OciArchive { archive: a } => archive = Some(a),
        Delivered::Push {
            pushed: p,
            docker_sbom: d,
            signed: s,
        } => {
            pushed = Some(p);
            docker_sbom = d;
            signed = s;
        }
    }
    PackReport {
        tag,
        archive,
        pushed,
        staged_dir,
        entrypoint: c.entrypoint,
        interpreter: c.interpreter,
        libc: c.libc,
        sysroot: sysroot.path().display().to_string(),
        sysroot_image: sysroot.image().map(str::to_owned),
        size: c.size,
        warnings: c.warnings,
        smoke_ok,
        smoke_start_unproven,
        sbom: c.sbom,
        scan: c.scan,
        signed,
        docker_sbom,
        timings: {
            let mut timings = c.clock.finish();
            // The fetch ran before the pack's clock started, and the total counts it.
            if let Some(source) = source {
                timings.fetch_ms = Some(source.fetch_ms);
                timings.total_ms += source.fetch_ms;
            }
            timings
        },
        packages: c.packages.packages,
        apk_packages: c.packages.apk,
        source: source.map(|s| s.report.clone()),
    }
}

/// What `finish_staging` produced. `extras` matters only to the image sinks (tini wrapping);
/// `to_rootfs` ignores it.
struct Finished {
    extras: stager::RuntimeResult,
    /// The packages that own the bundled files, when a lookup ran and the host could answer.
    owners: Option<Owners>,
    /// What `--init` added for a dynamic tini, for the size report.
    init_libs: Vec<SizeEntry>,
    sbom: Option<String>,
    /// The SPDX document for `--push-docker-sbom`.
    docker_sbom: Option<String>,
    scan: Option<ScanSummary>,
}

/// Where the staged tree goes.
#[derive(Clone, Copy)]
enum Goes<'a> {
    /// To this `--no-build` directory, as a copy.
    To(&'a Output<'a>),
    /// Nowhere: it is the stage of an image, or in that directory already. `warned` says that a
    /// message told the user of a `$TMPDIR` that is no use to syft and grype. `within` is that
    /// directory.
    Stays {
        warned: bool,
        within: Option<&'a Output<'a>>,
    },
}

// The end of a deprecation whose case fails the pack in 3.0.
const WILL_FAIL: &str = "A pack that goes on like this is deprecated, and 3.0 will fail it";

// Everything BOTH sinks do after `build_rootfs`, in an order that matters: runtime extras,
// added files, locales, the locale warning, what a dynamic tini loads, the package lookup, the
// `--packages image` records, the check for dangling links, the max-size gate, then the SBOM and
// the scan -- those two last because they read the staged tree, which is temporary for an image
// sink.
//
// Extracted because keeping two copies in step is a PROVEN hazard rather than a theoretical
// one: `--locale` and `--symlinks` each had to be added to both, and a third addition that
// reached only one would silently apply to one sink and not the other.
fn finish_staging(
    tree: &StagedTree,
    goes: Goes,
    opts: &PackOptions,
    warnings: &mut Vec<String>,
    timings: &mut Timings,
    bundled: Vec<(PathBuf, PathBuf)>,
    mut added: Added,
) -> Result<Finished> {
    let (dest, machine) = (tree.root.as_path(), tree.machine.map(|m| m.number));
    let staging = Instant::now();
    let db_root = database_root(opts)?;
    let from = stager::ExtrasFrom {
        root: &db_root,
        machine,
    };
    let (extras, said) = stage_requested_files(dest, opts, &mut added, from)?;
    warnings.extend(said);
    // Each refusal of the command line comes before this, and syft and grype have not run yet.
    if let Some(why) = &opts.project_error {
        bail!("{why}");
    }
    // With what tini loads, everything a package can own is in the tree, so this is where the owners
    // are asked for: the files the flags above copied in, on top of the binary and its libraries.
    let mut bundled = owned_files(dest, opts, &extras, &added, bundled);
    let init_libs = add_init_libs(dest, opts, &added.packed, &extras, &mut bundled, warnings)?;
    // Copied, so close them: the SBOM, the scan and the delivery can take minutes.
    drop(added);
    #[cfg(test)]
    tests::run_hook(&tests::AFTER_COPY, dest);
    let conventions = ca_convention(dest, opts, &extras, &db_root);
    let reads_tree = opts.sbom.is_some() || opts.scan.is_some();
    let selection = drop_unread_sbom(opts.packages, reads_tree, warnings);
    let confined = limits_tool_writes(opts, selection)?;
    match goes {
        Goes::To(_) if reads_tree || selection.image => output::room_for_tools(dest)?,
        Goes::Stays { warned: false, .. } if reads_tree => {
            if let Some(warning) = output::room_warning(dest, opts.source.as_ref()) {
                crate::stderr::line(format_args!("warning: {warning}"));
            }
        }
        _ => {}
    }
    let near = match goes {
        Goes::To(output) => Some(output),
        Goes::Stays { within, .. } => within,
    };
    let mut readers = Readers::of(opts);
    let (selection, found) = lookup_owners(
        &bundled,
        &conventions,
        selection,
        &db_root,
        || packages::database_in(&db_root, &output::spare_dirs(near), confined),
        &mut readers,
        warnings,
    )?;
    // A record must never land on a file the user added in this pack. One that `skip-unsafe` left out
    // is not there.
    let files = opts.add_files.iter().chain(&opts.add_binaries);
    let files = files.filter(|f| staged_meta(dest, &f.dst).is_some());
    let added: Vec<PathBuf> = files.map(|f| f.dst.clone()).collect();
    let stage_records =
        |owners: &Owners| packages::stage_records_in(dest, owners, &added, &db_root);
    // `--packages image`: the records are image content, so they land before the size gate.
    let owners = found.as_ref().filter(|o| !o.packages.is_empty());
    if let (true, Some(owners)) = (selection.image, owners) {
        warnings.extend(keep_image_records(stage_records(owners), selection)?);
    }
    warnings.extend(stager::dangling_links(dest, &opts.add_files));
    enforce_max_size(dest, opts.max_size)?;
    if let Goes::To(output) = goes {
        output.copy(dest, reads_tree, opts.sbom.as_ref())?;
    }
    timings.stage_ms += millis(staging);
    // `--packages sbom` without `image`: syft and grype must see the records and the image
    // must not carry them, so they are in the tree only while those two run. The guard
    // removes them on every path out of this function, a failed SBOM included.
    // `drop_unread_sbom` turned `sbom` off already when neither of the two runs.
    let _records = match owners {
        Some(owners) if selection.sbom && !selection.image => {
            let staged = stage_records(owners);
            let (records, warning) = sbom_records(staged, selection, owners, &mut readers)?;
            warnings.extend(warning);
            records
        }
        _ => None,
    };
    // After the copy into the output directory and before the image layer, so both have the own
    // mode of each file. Only a pack in the output directory itself changes a delivered file.
    let readable = reads_tree.then(|| Readable::make(dest)).transpose()?;
    let unread = readable
        .as_ref()
        .and_then(|tree| tree.warning(opts.sbom.is_some(), opts.scan.is_some()));
    if let Some(why) = unread {
        warnings.push(accept_unread(why, &readers)?);
    }
    // Last, so it has the records and files that can be read.
    let view = View::for_tools(dest, opts, goes, warnings)?;
    let seen = view.as_ref();
    let root = seen.map_or(dest, View::root);
    let databases = NixDatabases::of(root);
    let ((sbom, loss, docker_sbom), ms) = timed(|| {
        let (sbom, source) = (opts.sbom.as_ref(), opts.source.as_ref());
        let to = (opts.sign, opts.push_docker_sbom);
        let (sbom, loss, docker) = maybe_sbom(tree, seen, sbom, source, goes, to)?;
        Ok((sbom, databases.second_look(Tool::Syft, loss), docker))
    })?;
    timings.sbom_ms = opts.sbom.is_some().then_some(ms);
    warnings.extend(loss.map(|loss| loss_warning("syft", "SBOM", loss)));
    let (scan, ms) = timed(|| maybe_scan(root, &databases, opts.scan.as_ref(), readers, warnings))?;
    timings.scan_ms = opts.scan.is_some().then_some(ms);
    warnings.extend(view.and_then(View::close));
    readable.map_or(Ok(()), Readable::restore)?;
    Ok(Finished {
        extras,
        init_libs,
        owners: found,
        // The report's field is text, so only it is lossy. The tools got the path itself.
        sbom: sbom.map(|p| p.display().to_string()),
        docker_sbom,
        scan,
    })
}

// The warning for a file that syft and grype cannot read, with its deprecation, or the error of a scan
// gate: as in `maybe_scan`, a gate must not pass what grype did not see.
fn accept_unread(why: String, readers: &Readers) -> Result<String> {
    if readers.gate {
        bail!("--scan-fail-on cannot pass this pack: {why}");
    }
    crate::stderr::once(format_args!(
        "warning: {why}. {WILL_FAIL}. Give the owner read access to the source of that file"
    ));
    Ok(why)
}

// Stage what the flags ask for beyond the binary: the runtime extras, the added files and the
// locales, in that order. Returns the extras and the warnings of all of them.
fn stage_requested_files(
    dest: &Path,
    opts: &PackOptions,
    added: &mut Added,
    from: stager::ExtrasFrom,
) -> Result<(stager::RuntimeResult, Vec<String>)> {
    let starts = &mut added.starts;
    let mut extras = stager::stage_runtime_extras_over(dest, opts.extras, from, starts)?;
    let mut warnings = std::mem::take(&mut extras.warnings);
    let sysroot = opts.sysroot();
    let root = sysroot.root().path();
    let (files, mode, flag) = (&opts.add_files, opts.symlinks, "--add-file");
    let (said, misjudged) = stager::stage_added_files_in(dest, files, mode, flag, root)?;
    warnings.extend(said);
    for (add, read) in added.copies(dest, &opts.add_binaries) {
        let (add, read) = (std::slice::from_ref(add), std::slice::from_ref(read));
        stager::stage_added_binaries(dest, add, read, root)?;
    }
    warnings.extend(stager::stage_locales_in(dest, &opts.locales, from.root)?);
    let (locales, env) = (&opts.locales, &opts.image.env);
    let roots = [from.root, Path::new("/")];
    let c_utf8 = CUtf8::of(dest, locales, env, &added.packed.info, roots);
    let charmap = |name: &str| charmap(dest, name);
    warnings.extend(locale_env_warning(locales, env, &c_utf8, &charmap));
    // After the locales, which can take the place that a warning names. Before the CA link, which
    // yields to an added file.
    let files = opts.add_files.iter().map(|add| (add, "--add-file", false));
    debug_assert_eq!(opts.add_binaries.len(), added.binaries.len());
    let binaries = opts.add_binaries.iter().zip(&added.binaries);
    let binaries = binaries.map(|(add, read)| (add, "--add-binary", read.needs_host_dir));
    for (add, flag, needs_host_dir) in files.chain(binaries) {
        // `--symlinks skip-unsafe` can leave a source out.
        let is_later = misjudged.iter().any(|(file, _)| file.dst == add.dst);
        if staged_meta(dest, &add.dst).is_none() && !is_later {
            continue;
        }
        let keep = if needs_host_dir {
            Some("pack accepts its `$ORIGIN` only at the path with the prefix")
        } else {
            let loadable = added.loadable.contains(&add.dst);
            loadable.then_some("Another file in the image can load it from this path")
        };
        match sysroot_prefix_warning(dest, root, add, flag, keep) {
            // A deprecation, so on standard error like every other.
            Some(line) if add.bare => crate::stderr::once(format_args!("warning: {line}")),
            line => warnings.extend(line),
        }
    }
    // After the warnings above, which look at what is at a place.
    for (add, ways) in opts.add_binaries.iter().zip(&added.ways_back) {
        warnings.extend(link_ways_back(dest, &add.dst, ways)?);
    }
    if opts.extras.ca_certs {
        warnings.extend(stager::stage_ca_bundle_links(dest)?);
    }
    // Last, so that each step above finds the tree of 2.7.7 and cannot fail or lose its path to a link.
    let reads_tree = opts.sbom.is_some() || opts.scan.is_some();
    let records = opts.packages.image || opts.packages.sbom && reads_tree;
    // This can run the host's rpm.
    let dirs = std::cell::LazyCell::new(|| packages::record_dirs(dest, from.root));
    let taken = |at: &Path| {
        records
            && (packages::blocks_records(dest, &dirs, at)
                || packages::apk::blocks_record(dest, from.root, at))
    };
    warnings.extend(stager::correct_links(dest, mode, flag, &misjudged, taken));
    Ok((extras, warnings))
}

// The warning for a source under the `--sysroot` root that lands at its host path, or whose DST
// holds the root's prefix (TASK-690, decision-141). 3.0 changes only the default of a bare SRC, so
// only that one is a deprecation. `keep` says why a DST with the prefix is right: the `$ORIGIN` of a
// program works only there (see `origin_fits`), or the loader can open the file there (see
// `loadable_dsts`). `pack` cannot see each use, such as `dlopen`, so any other advice holds only if
// nothing opens the file there.
fn sysroot_prefix_warning(
    dest: &Path,
    root: &Path,
    add: &AddFile,
    flag: &str,
    keep: Option<&str>,
) -> Option<String> {
    if keep.is_some() && !add.bare {
        return None;
    }
    // Not a plain prefix test: a host link can spell the root another way.
    let src = resolver::under_root(root, &add.src)?;
    let below = under_prefix(root, &add.dst);
    let rel = if add.bare {
        src.strip_prefix(root).ok()?
    } else {
        below?
    };
    let place = Path::new("/").join(rel);
    // A host link into the root can make the two the same path.
    if place == add.dst {
        return None;
    }
    let taken = staged_meta(dest, &place).is_some();
    let place = display::printable(&place);
    let shown = display::printable(&add.src);
    let at = if add.bare {
        "its full host path".to_string()
    } else {
        display::printable(&add.dst)
    };
    // A host link to a path inside the root can lead a bare SRC there, and then its path has no
    // prefix.
    let prefix = if below.is_some() {
        ", --sysroot prefix included"
    } else {
        ""
    };
    let lands = format!("{flag} {shown} lands in the image at {at}{prefix}.");
    let default = "This default for a SRC with no DST is deprecated";
    let unused = "If nothing in the image opens it at this path,";
    // What 3.0 does with a taken place is open (TASK-755), so the notice does not say.
    let use_another = format!(
        "The image already holds {place}, the path inside the --sysroot root. {unused} set another \
         DST or leave the entry out"
    );
    if let Some(why) = keep {
        // The place that 3.0 gives a link's source is open too (TASK-755).
        let moves = if below.is_some() {
            ", and 3.0 will drop the prefix"
        } else {
            ""
        };
        return Some(format!(
            "{lands} {default}{moves}. {why}, so set DST to {shown} now"
        ));
    }
    let set_place = format!("{unused} set DST to {place}");
    Some(match (add.bare, taken) {
        (true, true) => format!("{lands} {default}. {use_another}"),
        (true, false) if below.is_none() => format!("{lands} {default}. {set_place} now"),
        (true, false) => {
            format!("{lands} {default}, and 3.0 will put the file at {place}. {set_place} now")
        }
        (false, true) => format!("{lands} {use_another}"),
        (false, false) => format!("{lands} {set_place}"),
    })
}

// The part of `dst` below the `--sysroot` root, when `dst` starts with a path of the root itself.
// Not `under_root`: a host link to a directory in the root, such as `/opt/app`, does not make the
// image path `/opt/app/x` hold the prefix.
fn under_prefix<'a>(root: &Path, dst: &'a Path) -> Option<&'a Path> {
    let is_root = |at: &&Path| std::fs::canonicalize(at).is_ok_and(|real| real == root);
    dst.strip_prefix(dst.ancestors().find(is_root)?).ok()
}

// What the tree holds at an image path. Read inside the image: a link this pack staged (an
// `--add-file` link) must not answer from the host.
fn staged_meta(dest: &Path, image: &Path) -> Option<std::fs::Metadata> {
    let path = stager::staged_path(dest, image, false).ok()?;
    path.symlink_metadata().ok()
}

// The files to ask the package owners of: `bundled`, the runtime extras and the added files.
fn owned_files(
    dest: &Path,
    opts: &PackOptions,
    extras: &stager::RuntimeResult,
    added: &Added,
    mut bundled: Vec<(PathBuf, PathBuf)>,
) -> Vec<(PathBuf, PathBuf)> {
    bundled.extend(extras.copied.iter().cloned());
    // An `--add-file` entry is credited only when its BYTES are in the image: a regular file
    // at the destination. A symlink mode can skip the entry, or stage a link in its place,
    // and a link carries none of the package's content, so naming the package for it would
    // put something in the SBOM that the image does not hold.
    bundled.extend(
        opts.add_files
            .iter()
            .filter(|f| staged_meta(dest, &f.dst).is_some_and(|m| m.is_file()))
            .map(|f| {
                let host = resolver::locate_in(opts.sysroot.path(), &f.src)
                    .unwrap_or_else(|| f.src.clone());
                (host, f.dst.clone())
            }),
    );
    let binaries = added.copies(dest, &opts.add_binaries);
    bundled.extend(binaries.map(|(f, read)| (read.path.clone(), f.dst.clone())));
    // Nothing is named that is not in the tree.
    bundled.retain(|(_, image)| staged_meta(dest, image).is_some());
    bundled
}

// On a Debian host, `update-ca-certificates` generates the CA bundle, so no package owns
// its path. It is built from the `ca-certificates` package, and that is the name a
// reader of the SBOM needs, so it is credited by convention and the docs say so.
// Under --sysroot the convention holds only for a bundle read from the root: the host's
// was built from the host's package.
fn ca_convention(
    dest: &Path,
    opts: &PackOptions,
    extras: &stager::RuntimeResult,
    db_root: &Path,
) -> Vec<(&'static str, PathBuf)> {
    let ca_bundle = PathBuf::from(stager::CA_BUNDLE);
    let ca_from_db = extras
        .ca_source
        .as_ref()
        .is_some_and(|src| src.starts_with(db_root));
    if opts.extras.ca_certs
        && ca_from_db
        && staged_meta(dest, &ca_bundle).is_some_and(|m| m.is_file())
    {
        vec![("ca-certificates", ca_bundle)]
    } else {
        Vec::new()
    }
}

// Leave the `--packages image` records in the tree. Returns the warning that they are a
// Berkeley DB.
fn keep_image_records(
    staged: Result<packages::StagedRecords>,
    selection: PackagesSelection,
) -> Result<Option<String>> {
    let records = staged.map_err(|err| records_refused(err, selection.records_label()))?;
    let warning = records.berkeley_db().then(|| {
        "--packages image: this host's rpm database is a Berkeley DB, and rpm writes \
         different bytes each time it builds one, so this image is not reproducible. \
         Remove image from --packages to keep a stable digest"
            .to_string()
    });
    records.keep();
    Ok(warning)
}

// The guard on the `--packages sbom` records, which the caller holds while they are read, or
// `None` and the warning when the default selection goes on without them.
fn sbom_records(
    staged: Result<packages::StagedRecords>,
    selection: PackagesSelection,
    owners: &Owners,
    readers: &mut Readers,
) -> Result<(Option<packages::StagedRecords>, Option<String>)> {
    match staged {
        Ok(records) => Ok((Some(records), None)),
        // 1.9 never staged records for the default, so records it cannot make do not
        // fail the pack. A file the user added wins over a record they did not ask
        // for. A write error in the tree still fails: the rest of the pack writes there.
        Err(err) if !selection.explicit && is_without_records(&err) => {
            let cause = display::escape_for_display(&format!("{err:#}"));
            if !err.is::<packages::RecordsBlocked>() {
                // Whether 3.0 fails a gate without the apk records is open (decision-243).
                if !owners.is_apk() {
                    readers.warn_of_blind_gate(&cause);
                }
            } else if readers.gate {
                bail!(
                    "--scan-fail-on cannot pass this pack: the scan would not see the packages. \
                     {cause}. Set --packages report to scan without them"
                );
            } else {
                readers.blocked = Some(cause.clone());
            }
            let warning = format!(
                "--packages: the SBOM and the scan see no package records. {cause}. Set \
                 --packages report to pack without them and without this warning"
            );
            Ok((None, Some(warning)))
        }
        Err(err) => Err(records_refused(err, selection.records_label())),
    }
}

// Whether the records cannot be made, and the tree itself can be written.
fn is_without_records(err: &anyhow::Error) -> bool {
    err.is::<packages::RecordsSkipped>() || err.is::<packages::RecordsBlocked>()
}

// An explicit `sbom` or `image` whose records cannot be made fails the pack. Name the way
// out, as the default's warning does. A write error in the tree is not that, and stays as is.
fn records_refused(err: anyhow::Error, asked: &str) -> anyhow::Error {
    if !is_without_records(&err) {
        return err;
    }
    anyhow::anyhow!("{err:#}. Remove {asked} from --packages to pack without the records")
}

/// Stage `binary`'s rootfs into `out_dir` and stop — no image is built (`-n -o`).
///
/// # Errors
///
/// As [`pack`] with [`Sink::Rootfs`], such as when `out_dir` is not empty.
pub fn stage_only(binary: &Path, out_dir: &Path, opts: &PackOptions) -> Result<PackReport> {
    pack(binary, opts, Sink::Rootfs(out_dir.to_path_buf()))
}

fn to_rootfs(binary: &Path, out_dir: &Path, opts: &PackOptions) -> Result<(Delivered, Common)> {
    let output = Output::open(out_dir)?;
    let started = Instant::now();
    let reads_tree = opts.sbom.is_some() || opts.scan.is_some();
    let staged = output.private_dir().and_then(|work| {
        let dest = work.path().join("rootfs");
        let mut common = match stage_rootfs(binary, Goes::To(&output), &dest, opts) {
            // The private directory goes away here.
            Err(e) if output::helps_in_place(&e) => return Err(e),
            common => common.map_err(|e| output.named(e, &dest)),
        };
        let copying = Instant::now();
        // A failed pack leaves what it staged, so the user can look at it.
        let filled = if dest.exists() {
            output.fill(&dest, reads_tree)
        } else {
            Ok(Vec::new())
        };
        for warning in filled.iter().flatten() {
            crate::stderr::line(format_args!("warning: {warning}"));
        }
        if let Ok(common) = &mut common {
            common.clock.timings.stage_ms += millis(copying);
        }
        let piped = output.write_pending();
        let common = common.and_then(|common| filled.and(piped).map(|()| common));
        Ok(name_cleared(common, &dest))
    });
    let mut common = match staged {
        Ok(common) => common?,
        Err(why) => {
            let tools = reads_tree || opts.packages.image;
            let mut warning = output.in_place_warning(&why, tools, opts.source.as_ref());
            let warned = reads_tree && output::is_about_temp_dir(&why);
            if warned {
                warning += ". syft and grype unpack archives and copy files of the image in \
                            TMPDIR too, and leave out what they cannot write there";
            }
            crate::stderr::line(format_args!("warning: {warning}"));
            let lost = millis(started);
            let mut opts = opts.clone();
            // The tree passed the check before a tool ran, and a cache of that tool is no part of it.
            if output.clear()? && !output::is_taken(&why) {
                opts.max_size = None;
            }
            let goes = Goes::Stays {
                warned,
                within: Some(&output),
            };
            let staged = stage_rootfs(binary, goes, out_dir, &opts);
            let mut common = name_cleared(staged, out_dir)?;
            common.clock.timings.stage_ms += lost;
            common
        }
    };
    common.clock.started = started;
    let staged_dir = out_dir.display().to_string();
    Ok((Delivered::Rootfs { staged_dir }, common))
}

// Name the files staged in `dest` whose bits were cleared: in the report, or on standard error for a
// failed pack, whose partial tree stays. Not for an image, whose layer sets its own modes. A stage
// that is given up for one in the output directory does not come here, so the second names them.
fn name_cleared(mut packed: Result<Common>, dest: &Path) -> Result<Common> {
    let cleared = stager::take_cleared(dest);
    if let Ok(common) = &mut packed {
        common.warnings.extend(cleared);
    } else {
        for warning in cleared {
            crate::stderr::line(format_args!("warning: {warning}"));
        }
    }
    packed
}

fn stage_rootfs(binary: &Path, goes: Goes, dest: &Path, opts: &PackOptions) -> Result<Common> {
    let StagedRootfs {
        tree,
        mut size,
        mut warnings,
        token_needs,
        loads,
        interpreter,
        libc,
        bundled,
        added,
        mut clock,
        ..
    } = build_rootfs(binary, dest, opts, false)?;
    let Finished {
        extras,
        init_libs,
        owners,
        sbom,
        scan,
        ..
    } = finish_staging(
        &tree,
        goes,
        opts,
        &mut warnings,
        &mut clock.timings,
        bundled,
        added,
    )?;
    size.add(init_libs);
    let unopened = token_warnings(&token_needs, dest, None);
    warnings.extend(unopened.into_iter().map(|(warning, _)| warning));
    warnings.extend(library_warnings(loads.as_ref(), dest, None, opts, &extras.lost_libs).0);
    Ok(Common {
        entrypoint: tree.entrypoint.display().to_string(),
        interpreter,
        libc,
        size,
        warnings,
        sbom,
        scan,
        packages: report_packages(opts.packages, owners),
        clock,
    })
}

// The shared prep for every image sink: resolve → stage → runtime extras → SBOM →
// effective image config (tini wrap, root warning) → tag. The temp dir is held in the
// return value so the staged rootfs outlives the delivery step.
struct StagedImage {
    _work: crate::tempdir::PrivateDir,
    tree: StagedTree,
    cfg: ImageConfig,
    tag: String,
    size: SizeReport,
    warnings: Vec<String>,
    /// `StagedRootfs::will_not_start`, the `token_warnings` for every CPU, and the second list of
    /// `Loads::warnings`, for the smoke-run.
    will_not_start: Vec<String>,
    /// `IncludeReport::routine`, for the smoke-run.
    routine: usize,
    /// The program that the tini of `--init` starts.
    behind_init: Option<String>,
    sbom: Option<String>,
    /// `Finished::docker_sbom`.
    docker_sbom: Option<String>,
    scan: Option<ScanSummary>,
    /// The loader's image path, carried through to every image sink's report.
    interpreter: Option<String>,
    libc: Option<Libc>,
    /// The report's `packages` and `apk_packages` fields, ready to move into it.
    packages: Reported,
    clock: Clock,
}

impl StagedImage {
    // The common report fields. The temp dir goes with it: delivery is done by now.
    fn into_common(self) -> Common {
        Common {
            entrypoint: self.tree.entrypoint.display().to_string(),
            interpreter: self.interpreter,
            libc: self.libc,
            size: self.size,
            warnings: self.warnings,
            sbom: self.sbom,
            scan: self.scan,
            packages: self.packages,
            clock: self.clock,
        }
    }
}

// TASK-386 (F303): the runtime runs an empty uid as root. Refusing it is a tightened
// validation, which only a major version may make.
const EMPTY_UID_DEPRECATION: &str = "an empty uid in --user (or the user key) is deprecated, \
     and 3.0 will refuse it. Write a uid such as 65532, or leave user out for the non-root \
     default";

// TASK-403 (F303): a uid of only whitespace is no uid either. Docker looks it up as a name in
// the image's passwd, finds none and does not start the container, so it is not counted as
// root. 3.0 refuses it with the empty uid.
const BLANK_UID_DEPRECATION: &str = "a uid of only whitespace in --user (or the user key) is \
     deprecated, and 3.0 will refuse it. A container runtime that looks it up in the image's \
     passwd finds no such user. Write a uid such as 65532, or leave user out for the non-root \
     default";

// The deprecation line for a `--user` with no uid, for every sink: 3.0 refuses it with `--no-build`
// too, where the pack makes no image.
fn uid_deprecation(user: &str) -> Option<&'static str> {
    match user.split(':').next() {
        Some("") => Some(EMPTY_UID_DEPRECATION),
        Some(uid) if uid.trim().is_empty() => Some(BLANK_UID_DEPRECATION),
        _ => None,
    }
}

// TASK-1162 (decision-291): runc refuses a relative working directory and crun starts it under /, so
// the line does not say that the image will not start. With an empty one, the program starts in /.
fn workdir_deprecation(workdir: &str) -> Option<&'static str> {
    (!workdir.is_empty() && !workdir.starts_with('/')).then_some(
        "a relative --workdir (or the workdir key) is deprecated, and 3.0 will refuse it. Many \
         container runtimes do not start such an image. Write an absolute path, such as /data",
    )
}

fn stage_for_image(binary: &Path, opts: &PackOptions) -> Result<StagedImage> {
    let work = crate::tempdir::private_tempdir(".tmp")
        .context("creating a directory to stage the image in")?;
    let dest = work.path().join("rootfs");
    let StagedRootfs {
        tree,
        mut size,
        mut warnings,
        mut will_not_start,
        routine,
        relative_needs,
        token_needs,
        loads,
        interpreter,
        libc,
        bundled,
        added,
        mut clock,
    } = build_rootfs(binary, &dest, opts, true)?;
    // finish_staging generates the SBOM and scan while the staged rootfs still exists (dest is
    // temporary), which is why this call sits here rather than after the image config.
    let Finished {
        extras,
        init_libs,
        owners,
        sbom,
        docker_sbom,
        scan,
    } = finish_staging(
        &tree,
        Goes::Stays {
            warned: false,
            within: None,
        },
        opts,
        &mut warnings,
        &mut clock.timings,
        bundled,
        added,
    )?;
    size.add(init_libs);
    if let Some(machine) = tree.machine {
        warnings.extend(image::architecture_warning(binary, machine));
    }
    let workdir = opts.image.workdir.as_deref();
    warnings.extend(workdir_warnings(&relative_needs, &dest, workdir));
    warnings.extend(loader_warning(interpreter.as_deref(), &dest, workdir));
    let unopened = token_warnings(&token_needs, &dest, workdir);
    for (warning, everywhere) in unopened {
        // The smoke-run's CPU may be one on which the file starts.
        if everywhere {
            will_not_start.push(warning.clone());
        }
        warnings.push(warning);
    }
    let (unfound, no_start) =
        library_warnings(loads.as_ref(), &dest, workdir, opts, &extras.lost_libs);
    warnings.extend(unfound);
    will_not_start.extend(no_start);

    // Effective image config: if --init staged tini, wrap the entrypoint so tini is
    // pid 1 and reaps/forwards for the real binary.
    let mut cfg = opts.image.clone();
    let mut behind_init = None;
    if let Some(tini) = &extras.tini_image_path {
        let base = if cfg.entrypoint.is_empty() {
            vec![tree.entrypoint.display().to_string()]
        } else {
            cfg.entrypoint.clone()
        };
        behind_init = base.first().cloned();
        cfg.entrypoint = init_entrypoint(tini, base);
    }

    if let Some(user) = &cfg.user {
        if image::is_root_user(user) {
            // An empty value would print as nothing at all, so it is quoted.
            let shown = match user.as_str() {
                "" => "\"\"".to_string(),
                user => user.to_string(),
            };
            warnings.push(format!(
                "--user {shown} runs the image as root; the default non-root user is recommended"
            ));
        }
    }

    let tag = image_tag(binary);
    Ok(StagedImage {
        _work: work,
        tree,
        cfg,
        tag,
        size,
        warnings,
        will_not_start,
        routine,
        behind_init,
        sbom,
        docker_sbom,
        scan,
        interpreter,
        libc,
        packages: report_packages(opts.packages, owners),
        clock,
    })
}

/// Pack `binary` into a scratch image loaded in the local container engine. With
/// `opts.smoke`, run the image once afterwards and fail if the dynamic loader could
/// not start it — the guard against a silently broken image.
///
/// # Errors
///
/// As [`pack`], a failed smoke-run included.
pub fn run(binary: &Path, opts: &PackOptions) -> Result<PackReport> {
    pack(binary, opts, Sink::EngineLoad)
}

// `warned`: the caller holds a warning for the report.
fn to_engine(binary: &Path, opts: &PackOptions, warned: bool) -> Result<(Delivered, Common)> {
    let mut s = stage_for_image(binary, opts)?;
    let smoke_image = opts.smoke.then(|| smoke::SmokeImage::new(opts.runtime));
    let smoke_name = smoke_image.as_ref().map(smoke::SmokeImage::name);
    let ((), ms) =
        timed(|| image::load_into_engine(&s.tree, &s.tag, smoke_name, &s.cfg, opts.runtime))?;
    if let Some(image) = &smoke_image {
        image.loaded();
    }
    s.clock.timings.deliver_ms = Some(ms);

    let (mut smoked, mut start_unproven) = (false, false);
    if let Some(name) = smoke_name {
        // Before the run, whose own warnings do not count.
        let warned = warned || crate::stderr::warned() || s.warnings.len() > s.routine;
        let platform = smoke::smoke_platform(s.tree.machine);
        let (outcome, ms) = timed(|| {
            smoke::smoke_run(
                opts.runtime,
                name,
                platform.as_deref(),
                &[],
                SMOKE_TIMEOUT_SECS,
            )
        })?;
        s.clock.timings.smoke_ms = Some(ms);
        let entrypoint = match s.cfg.entrypoint.first() {
            Some(first) => first.clone(),
            None => s.tree.entrypoint.to_string_lossy().into_owned(),
        };
        let warnings = smoke_verdict(
            &outcome,
            platform.as_deref(),
            &entrypoint,
            s.behind_init.as_deref(),
            &s.will_not_start,
            warned,
            opts.runtime,
        )
        .inspect_err(|_| {
            // No report holds them then.
            for warning in &s.warnings {
                crate::stderr::line(format_args!("warning: {warning}"));
            }
        })?;
        for line in warnings {
            crate::stderr::line(format_args!("warning: {line}"));
        }
        smoked = true;
        // A refused program that gets here had a warning.
        start_unproven = outcome.start_unproven()
            || outcome.start_refused(&entrypoint, s.behind_init.as_deref());
    }
    let tag = s.tag.clone();
    let delivered = Delivered::EngineLoad {
        tag,
        smoked,
        start_unproven,
    };
    Ok((delivered, s.into_common()))
}

// Whether a smoke-run passed: the runtime ran the image and the loader started the binary. A
// pass may come with warnings for standard error. One is for a run that the engine gave no clear
// answer about, or had not started at the time limit. One is for a probable crash, also in 3.0
// (decision-303). The others are deprecations: an exit code 125 from a container that the engine
// does not say has started, or a gap the pack already warned of (`will_not_start`), fails the pack
// only in 3.0 (decision with TASK-346 F27). Both passed before 2.6.0, and a gap in an --add-binary
// file the program never runs leaves a working image, so failing either in a minor would break a
// pack that works. The last deprecation is for a program that the kernel refused in a way that 2.11.0
// missed (`start_refused`, TASK-1207, TASK-1206): the run passes only if the pack `warned` before it
// (decision-316, decision-320).
fn smoke_verdict(
    outcome: &smoke::SmokeOutcome,
    platform: Option<&str>,
    entrypoint: &str,
    behind_init: Option<&str>,
    will_not_start: &[String],
    warned: bool,
    runtime: image::Runtime,
) -> Result<Vec<String>> {
    let refused = outcome.start_refused(entrypoint, behind_init);
    // A host fact, not a usage error, so exit 1 (R6): the image may be fine.
    let emulated = platform.filter(|platform| !smoke::host_cpu_runs(platform));
    let messages = format!(
        "Its messages:{}",
        crate::proc::quote_output(outcome.stderr.as_bytes(), crate::proc::QUOTED_LINES)
    );
    let no_emulator = |platform: &str| {
        format!(
            "{} cannot run a {platform} image on this host: it has no \
             emulator registered for that architecture. Register a static qemu-user \
             emulator for it with binfmt_misc, such as the qemu-user-static package \
             installs, or drop --smoke. {messages}",
            runtime.binary(),
        )
    };
    if let (Some(platform), true) = (
        emulated,
        outcome.exec_format_failed() || (refused && !warned),
    ) {
        bail!("smoke-run failed: {}", no_emulator(platform));
    }
    if outcome.loader_failed() || outcome.exec_refused(entrypoint) || (refused && !warned) {
        // Only the end of the messages is quoted, so say what an earlier one was.
        let why = if outcome.version_refused() {
            "the image could not start the binary, because the loader refused a library version"
        } else {
            "the image could not start the binary"
        };
        bail!(
            "smoke-run failed: {why}. Its messages:{}",
            crate::proc::quote_output(outcome.stderr.as_bytes(), crate::proc::QUOTED_LINES)
        );
    }
    if outcome.never_started() {
        bail!(
            "smoke-run failed: {} did not start the container. Its messages:{}",
            runtime.binary(),
            crate::proc::quote_output(outcome.stderr.as_bytes(), crate::proc::QUOTED_LINES)
        );
    }
    let mut warnings = Vec::new();
    let refused_at_limit = outcome.refused_at_limit(entrypoint, behind_init);
    if refused || refused_at_limit {
        let why = emulated.map_or_else(|| messages.clone(), no_emulator);
        warnings.push(if refused {
            format!(
                "the kernel refused the program, so it did not start. The smoke-run passes only because this \
                 pack gave a warning before the run. That is deprecated, and 3.0 will fail the pack. {why}"
            )
        } else {
            // 2.11.0 warned of such a run too, so it can fail only in 3.0.
            format!(
                "the kernel refused the program, so it did not start, but the smoke-run did not end within \
                 its time limit. {why}"
            )
        });
    } else if outcome.runtime_failed() {
        warnings.push(format!(
            "the smoke-run exited 125, and {} does not say that the container started, so the \
             program probably did not run. --smoke passing such a run is deprecated, and 3.0 \
             will fail the pack. Its messages:{}",
            runtime.binary(),
            crate::proc::quote_output(outcome.stderr.as_bytes(), crate::proc::QUOTED_LINES)
        ));
    } else if let (Some(code), Some(signal)) = (outcome.code, outcome.crash_signal()) {
        // It says more than an unclear answer of the engine, so it comes first.
        warnings.push(format!(
            "the smoke-run exited {code}, which usually means that the program crashed ({signal}). \
             It may not work in the image. Its messages:{}",
            crate::proc::quote_output(outcome.stderr.as_bytes(), crate::proc::QUOTED_LINES)
        ));
    } else if outcome.engine_says_started == Some(smoke::Started::Unclear) {
        warnings.push(format!(
            "{} does not say whether the smoke-run's container started, so the program may not \
             have run. Its messages:{}",
            runtime.binary(),
            crate::proc::quote_output(outcome.stderr.as_bytes(), crate::proc::QUOTED_LINES)
        ));
    }
    if !refused_at_limit
        && outcome.timed_out
        && outcome.engine_says_started == Some(smoke::Started::Never)
    {
        warnings.push(format!(
            "{} had not started the smoke-run's container at the time limit, so the program did \
             not run. Its messages:{}",
            runtime.binary(),
            crate::proc::quote_output(outcome.stderr.as_bytes(), crate::proc::QUOTED_LINES)
        ));
    }
    // The pack already warned that the binary, an added binary or a staged library needs a
    // version or a library that the image's loader does not find. The loader refuses that in the
    // binary and the libraries it loads, which the check above caught, so what is left is an object
    // the program did not load.
    if !will_not_start.is_empty() {
        let what = if refused || outcome.start_unproven() {
            "This will not start"
        } else {
            "The program started, but this will not"
        };
        warnings.push(format!(
            "--smoke passing a pack that warned that a file will not start is deprecated, and \
             3.0 will fail the pack. {what}: {}",
            will_not_start.join("; ")
        ));
    }
    Ok(warnings)
}

/// Pack `binary` into a daemonless OCI-archive tarball at `out`. No Docker daemon is
/// contacted; `docker load` / `skopeo copy oci-archive:<out>` accept the result.
fn to_oci_archive(binary: &Path, opts: &PackOptions, out: &Path) -> Result<(Delivered, Common)> {
    let mut s = stage_for_image(binary, opts)?;
    let ((), ms) = timed(|| image::write_oci_archive(&s.tree, &s.tag, &s.cfg, out))?;
    s.clock.timings.deliver_ms = Some(ms);
    let archive = out.display().to_string();
    Ok((Delivered::OciArchive { archive }, s.into_common()))
}

/// Pack `binary` and push it straight to a registry reference — no Docker daemon.
/// Credentials come from the local Docker config. A blob the registry already has, by a HEAD
/// check, is not uploaded again (see `registry::push_to_registry`).
fn to_push(binary: &Path, opts: &PackOptions, reference: &str) -> Result<(Delivered, Common)> {
    let mut s = stage_for_image(binary, opts)?;
    // After staging, so a bad binary or option is reported first; before the push, which
    // would make the image public.
    if opts.provenance {
        supplychain::check_cosign_for_provenance()?;
    } else if opts.sign {
        supplychain::check_cosign()?;
    }
    // Before the push too: what the record cannot say must not leave a public image without one.
    let provenance = match &opts.source {
        Some(source) if opts.provenance => {
            let (root, to) = (&s.tree.root, s.tree.root.with_file_name("provenance.json"));
            crate::provenance::write(source, root, opts.sysroot_image.as_deref(), &to)
                .context("writing the provenance record, so nothing was pushed")?;
            Some(to)
        }
        _ => None,
    };
    // The push returns the pushed image's digest when the registry reports one; a plain push
    // never fails on a missing or mismatched digest — only signing does, on a mismatched one.
    let docker_sbom = s.docker_sbom.take();
    let (outcome, ms) = timed(|| {
        let (untagged, sbom) = (opts.push_untagged, docker_sbom.as_deref());
        crate::registry::push_to_registry(&s.tree, reference, &s.cfg, untagged, sbom)
    })?;
    let crate::registry::Pushed {
        digest: digest_ref,
        by_digest,
        image,
    } = outcome;
    let docker_sbom = image.map(|image| DockerSbom {
        index: by_digest.clone(),
        image,
    });
    s.clock.timings.deliver_ms = Some(ms);
    // An untagged push has no reference but its digest, so that is what the report names, and
    // what a signing failure names as the image to sign by hand.
    let pushed = if opts.push_untagged {
        by_digest
    } else {
        reference.to_string()
    };
    // A registry that names a manifest other than the one just pushed must not pass in silence.
    // With --sign, it fails the pack.
    s.warnings.extend(digest_ref.warning());
    let signed = if opts.sign {
        let (signed, ms) = timed(|| {
            sign_pushed(
                &pushed,
                digest_ref,
                &s.tree.root,
                provenance.as_deref(),
                opts,
            )
        })?;
        s.clock.timings.sign_ms = Some(ms);
        Some(signed)
    } else {
        None
    };
    let delivered = Delivered::Push {
        pushed,
        docker_sbom,
        signed,
    };
    Ok((delivered, s.into_common()))
}

// cosign-sign the pushed image by digest, and — if an SBOM was generated — attach it as a
// signed attestation, and the record at `provenance` too. Signing by digest (not tag) pins the exact
// image just pushed. Returns the signed digest reference for the report. The image is public by now, so
// each failure says how far signing got. The attested SBOM is the private one of the stage at `rootfs`: the file at the
// user's path can have changed since.
fn sign_pushed(
    reference: &str,
    digest: crate::registry::PushedDigest,
    rootfs: &Path,
    provenance: Option<&Path>,
    opts: &PackOptions,
) -> Result<String> {
    let not_signed = || format!("{reference} was pushed, but it is not signed");
    let digest_ref = digest.for_signing().with_context(not_signed)?;
    supplychain::cosign_sign(&digest_ref).with_context(not_signed)?;
    if let Some(req) = &opts.sbom {
        let sbom = output::private_sbom(rootfs);
        supplychain::cosign_attest(&digest_ref, &sbom, req.format.cosign_predicate_type())
            .with_context(|| {
                let temp = output::shown_temp_dir();
                let also = if provenance.is_some() {
                    ", so no provenance record was attached either"
                } else {
                    ""
                };
                format!(
                    "{reference} was pushed and signed, but its SBOM attestation failed{also}. cosign \
                     reads the SBOM from a private folder in $TMPDIR ({temp}), so a cosign in a \
                     container must see that folder"
                )
            })?;
    }
    if let Some(record) = provenance {
        supplychain::cosign_attest(&digest_ref, record, crate::provenance::COSIGN_TYPE)
            .with_context(|| {
                let temp = output::shown_temp_dir();
                format!(
                    "{reference} was pushed and signed, but its provenance attestation failed. \
                     cosign reads the record from a private folder in $TMPDIR ({temp}), so a cosign \
                     in a container must see that folder"
                )
            })?;
    }
    Ok(digest_ref)
}

// TASK-564 (decision-104): the default entrypoint is the binary's real path, after links.
// `--cmd` does not silence it: busybox, toybox and the uutils coreutils take an applet as
// the first argument, GNU coreutils built as one binary does not, and pack cannot tell
// which one it packed.
// TASK-586: 3.0 changes this default. The notice goes to standard error, like every
// deprecation, and the returned warning for the report names the change too.
fn warn_of_linked_name(
    tree: &StagedTree,
    opts: &PackOptions,
    builds_image: bool,
) -> Option<String> {
    let named = tree.named.as_ref()?;
    if !opts.image.entrypoint.is_empty() {
        return None;
    }
    let keep = if tree.named_linked {
        KeepLink::Kept
    } else if opts.add_files.iter().any(|add| add.dst == *named) {
        KeepLink::Taken("--add-file")
    } else if opts.add_binaries.iter().any(|add| add.dst == *named) {
        KeepLink::Taken("--add-binary")
    } else {
        KeepLink::Free
    };
    let warning = linked_name_warning(named, &tree.entrypoint, keep, builds_image)?;
    let line = linked_name_deprecation(named, &tree.entrypoint, builds_image);
    crate::stderr::once(format_args!("warning: {line}"));
    Some(warning)
}

// What `linked_name_warning` must advise so that the image has the named path, for `--entrypoint`.
#[derive(Clone, Copy)]
enum KeepLink {
    // The tree has it: a link, or what was staged there.
    Kept,
    // `--symlinks` can keep the link.
    Free,
    // So it can, but only without the entry of this flag that lands there.
    Taken(&'static str),
}

// A binary named by a link to a file of another name, such as `/usr/bin/id` to busybox. The
// default entrypoint is the real path, so a program that acts on the name it runs as (busybox,
// toybox, a single-binary coreutils) runs as itself there. A versioned name, such as `python3` for
// `python3.13` or `clang` for `clang-18`, is the real name up to a digit, `.` or `-`, and is
// no such program. `cc` for `ccache` is. With no image built (`--no-build`), `--entrypoint` sets
// nothing, so the fix is for the image built from the tree.
fn linked_name_warning(
    named: &Path,
    entrypoint: &Path,
    keep: KeepLink,
    builds_image: bool,
) -> Option<String> {
    let (Some(name), Some(real)) = (named.file_name(), entrypoint.file_name()) else {
        return None;
    };
    let rest = real
        .as_encoded_bytes()
        .strip_prefix(name.as_encoded_bytes());
    if let Some(&[] | [b'0'..=b'9' | b'.' | b'-', ..]) = rest {
        return None;
    }
    let shown = prose(named);
    let real_name = prose(Path::new(real));
    let name = prose(Path::new(name));
    let real = prose(entrypoint);
    // A name that cannot be pasted gets the fix in words: in command form, its `;` or `$(`
    // would run when pasted.
    let fix = match (shell_word(named), builds_image) {
        (Some(word), true) => {
            let (leave_out, flag) = match keep {
                KeepLink::Kept => (String::new(), ""),
                KeepLink::Free => (String::new(), "--symlinks copy-unsafe "),
                KeepLink::Taken(by) => (
                    format!("leave out the {by} entry for that path and "),
                    "--symlinks copy-unsafe ",
                ),
            };
            format!("{leave_out}add `{flag}--entrypoint {word}`.")
        }
        // The entrypoint goes into an image config, not a shell, so the prose names the path
        // escaped, and only the command holds the shell word.
        (Some(word), false) => format!(
            "{}make {shown} the entrypoint of the image you build from this tree. \
             `--entrypoint {word}` stops this warning.",
            keep_the_link(keep)
        ),
        (None, _) => {
            // An entrypoint is text, so a path that is not UTF-8 must get a UTF-8 path first.
            let rename = match named.to_str() {
                Some(_) => "",
                None => "give the link a UTF-8 path, as an entrypoint is text, then ",
            };
            let keep = keep_the_link(keep);
            if builds_image {
                format!("{rename}{keep}make the link the entrypoint.{NO_COMMAND}")
            } else {
                format!(
                    "{rename}{keep}make the link the entrypoint of the image you build from \
                     this tree. An --entrypoint flag stops this warning.{NO_COMMAND}"
                )
            }
        }
    };
    Some(if builds_image {
        format!(
            "{shown} is a link to {real}, and the image runs {real}. A program that acts on \
             the name it runs as, such as busybox, runs as {real_name} there. To run it as \
             {name}, {fix} In 3.0, the default entrypoint becomes {shown}."
        )
    } else {
        format!(
            "{shown} is a link to {real}, and the staged entrypoint is {real}. A program that \
             acts on the name it runs as, such as busybox, runs as {real_name} when that is the \
             entrypoint. To run it as {name}, {fix} In 3.0, the default entrypoint becomes {shown}."
        )
    })
}

// The notice for `linked_name_warning`'s case (decision-104).
// With no image built, `--entrypoint` sets nothing, so there is no advice to give.
fn linked_name_deprecation(named: &Path, entrypoint: &Path, builds_image: bool) -> String {
    let (shown, real) = (prose(named), prose(entrypoint));
    let keep = if builds_image {
        format!(". To keep {real}, set --entrypoint to it")
    } else {
        String::new()
    };
    format!(
        "the default entrypoint {real} for {shown}, a link to it, is deprecated, and 3.0 will \
         make {shown} the default{keep}"
    )
}

const NO_COMMAND: &str =
    " The link's path holds characters that cannot be pasted safely, so no command is given.";

fn keep_the_link(keep: KeepLink) -> String {
    const KEEP: &str = "keep the link with `--symlinks copy-unsafe` and ";
    match keep {
        KeepLink::Kept => String::new(),
        KeepLink::Free => KEEP.to_string(),
        KeepLink::Taken(by) => format!("leave out the {by} entry for that path, {KEEP}"),
    }
}

// A path in the warning's prose: escaped as every printed path is, and with a backtick as
// `\u{60}`, so a name cannot pair with the message's own backticks and forge a command span.
fn prose(path: &Path) -> String {
    display::printable(path).replace('`', r"\u{60}")
}

// `path` as one shell word, so the fix pastes as it is. An allowlist: a word only when every
// character is ASCII and in `[A-Za-z0-9 /._+-]`, because the POSIX shells, fish, tcsh, elvish,
// nushell and PowerShell all read `'...'` with these characters literally, and no quote can
// occur to need an escape. Any other character gives `None`, so the fix comes in words: that
// covers a name that is not UTF-8, controls, bidi, quotes of every kind, backslash, backtick,
// `!`, `$`, `;`, globs and all non-ASCII. Bare only for `[A-Za-z0-9/_.-]` with no `...`
// (nushell expands it).
fn shell_word(path: &Path) -> Option<String> {
    let raw = path.to_str()?;
    let bare = |b: u8| b.is_ascii_alphanumeric() || b"/._-".contains(&b);
    if !raw.bytes().all(|b| bare(b) || b" +".contains(&b)) {
        return None;
    }
    if raw.bytes().all(bare) && !raw.contains("...") {
        return Some(raw.to_string());
    }
    Some(format!("'{raw}'"))
}

// `SRC:DST` as one shell word, under the rule of `shell_word` for each path.
fn shell_pair(src: &Path, dst: &Path) -> Option<String> {
    let (src_word, dst_word) = (shell_word(src)?, shell_word(dst)?);
    let quoted = src_word.starts_with('\'') || dst_word.starts_with('\'');
    let pair = format!("{}:{}", src.to_str()?, dst.to_str()?);
    Some(if quoted { format!("'{pair}'") } else { pair })
}

// Wrap the entrypoint so tini is pid 1: [tini, --, <original entrypoint...>].
fn init_entrypoint(tini: &str, base: Vec<String>) -> Vec<String> {
    [tini.to_string(), "--".to_string()]
        .into_iter()
        .chain(base)
        .collect()
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use crate::fetch::Ecosystem;
    use crate::resolver::tests::{assert_not_found, swap_once, SWAP};
    use crate::test_support::required;

    pub(super) const NO_GLIBC_ID: &str = "no dynamic glibc /usr/bin/id";

    #[test]
    fn a_walk_error_of_the_size_check_is_escaped() {
        crate::tests::escapes_a_walk_error(staged_size);
    }

    // TASK-781: such as a Go module that syft downloads for its license.
    #[test]
    fn a_temporary_file_that_a_tool_could_not_write_is_no_lost_file_of_the_image() {
        let loss = Loss {
            what: Unwritten::Other,
            reason: "file too large",
            hint: ". Do it",
            unread: [false; 4],
            nix: Nix::Fine,
            late: false,
        };
        let say = |loss: Loss| loss_warning("syft", "SBOM", loss);
        let text = say(loss.clone());
        let start = "syft could not write a temporary file in ";
        assert!(text.starts_with(start), "{text}");
        assert!(text.ends_with(" (file too large). Do it"), "{text}");
        // An archive that it could not read is named beside it, not in its place.
        let unread = [true, false, false, false];
        let both = say(Loss {
            unread,
            ..loss.clone()
        });
        let rest = both.strip_prefix(&text).unwrap();
        let archive =
            "syft could not read all of an archive of the image, which can be damaged, so \
                      the SBOM does not cover all files in it";
        assert_eq!(rest, format!(". {archive}"));
        let what = Unwritten::Nothing;
        let alone = say(Loss {
            what,
            unread,
            ..loss.clone()
        });
        assert_eq!(alone, archive);
        let unread = [false, true, true, false];
        // Also beside a Nix database that a second try lost.
        let nix = Nix::Failed("no\nway".into());
        let more = say(Loss {
            unread,
            nix,
            ..loss
        });
        assert!(more.starts_with(&text), "{more}");
        assert!(
            more.contains("all of an RPM database and a kernel module of the image"),
            "{more}"
        );
        let last =
            "found no package in a Nix database of the image, and a second try failed, so the \
                    SBOM can miss its packages: no\nway";
        assert!(more.ends_with(last), "{more}");
    }

    #[test]
    fn a_pack_of_a_file_makes_no_provenance_record() {
        let opts = PackOptions {
            sign: true,
            provenance: true,
            ..Default::default()
        };
        let push = Sink::Push("localhost:5000/x:1".into());
        let err = pack(Path::new("/nonexistent"), &opts, push).unwrap_err();
        assert!(crate::error::is_usage(&err), "{err:#}");
        assert_eq!(err.to_string(), NO_PROVENANCE_SOURCE);
    }

    #[test]
    fn apply_fetched_hands_the_build_to_the_pack_and_keeps_the_users_labels() {
        let source = crate::fetch::PackedSource {
            image_path: "/usr/local/bin/hello".into(),
            size: 0,
            platform: Some("linux/amd64".into()),
            report: crate::fetch::SourceReport {
                ecosystem: crate::fetch::Ecosystem::Go,
                spec: "example.com/hello@v1.0.0".into(),
                name: "example.com/hello".into(),
                version: "v1.0.0".into(),
                asset: None,
                asset_member: None,
                digest: None,
                builder: "host:go1.24.7".into(),
                verified: vec![],
                signer: None,
                cgo: None,
                confinement: None,
            },
            fetch_ms: 7,
        };
        let fetched = crate::fetch::Fetched::for_test(
            "/tmp/x/bin/hello".into(),
            source.clone(),
            vec!["GOOS=windows is ignored: pack go builds for Linux".into()],
            vec![
                "org.opencontainers.image.source=https://example.com/hello".into(),
                "org.opencontainers.image.version=v1.0.0".into(),
            ],
            crate::proc::DirAtSignal::new(|| crate::tempdir::private_tempdir(".tmp")).unwrap(),
        );
        let mut opts = PackOptions {
            notes: vec!["a note from the pack".into()],
            ..Default::default()
        };
        opts.image.labels = vec!["org.opencontainers.image.version=1.0".into()];
        opts.apply_fetched(&fetched);
        assert_eq!(
            opts.image.labels,
            [
                "org.opencontainers.image.version=1.0",
                "org.opencontainers.image.source=https://example.com/hello",
            ]
        );
        assert_eq!(
            opts.notes,
            [
                "GOOS=windows is ignored: pack go builds for Linux",
                "a note from the pack",
            ]
        );
        assert_eq!(opts.source, Some(source));
    }

    // TASK-1197: with umask 002 a folder for `$TMPDIR` has mode 0775. The group can put another
    // directory in place of each one below it, so an output directory there is always shared.
    pub(super) fn unshared_tempdir() -> tempfile::TempDir {
        let me = rustix::process::geteuid().as_raw();
        let places = [std::env::temp_dir(), "/var/tmp".into(), "/tmp".into()];
        let unshared = places.into_iter().find(|dir| {
            let real = std::fs::canonicalize(dir);
            real.is_ok_and(|real| {
                let mut ways = real.ancestors();
                !ways.any(|up| output::others_rename_in(up, me))
            })
        });
        let dir = unshared.expect("other users can rename entries in $TMPDIR, /var/tmp and /tmp");
        tempfile::tempdir_in(dir).unwrap()
    }

    // This host's `/usr/bin/id`, when it is a dynamic glibc ELF: the tests that pack or patch
    // a real glibc program read only this.
    pub(super) fn glibc_id() -> Option<&'static Path> {
        let id = Path::new("/usr/bin/id");
        let info = resolver::read_elf_info(id).ok()?;
        (info.uses_libc() == Some(Libc::Glibc)).then_some(id)
    }

    // A dynamic glibc program for this host's machine, built in code.
    pub(super) fn glibc_program() -> resolver::ElfInfo {
        let machine = resolver::host_machine();
        let loader = if machine == goblin::elf::header::EM_AARCH64 {
            "/lib/ld-linux-aarch64.so.1"
        } else {
            "/lib64/ld-linux-x86-64.so.2"
        };
        resolver::ElfInfo {
            machine,
            needed: vec!["libc.so.6".into()],
            ..program(loader)
        }
    }

    type Hook = std::thread::LocalKey<std::cell::Cell<Option<fn(&Path)>>>;

    // Each runs for the binary and for each `--add-binary` file: between its `locate` and its
    // read (TASK-563), and between that read and everything after it (TASK-614).
    thread_local! {
        pub(super) static AFTER_LOCATE: std::cell::Cell<Option<fn(&Path)>> =
            const { std::cell::Cell::new(None) };
        pub(super) static AFTER_READ: std::cell::Cell<Option<fn(&Path)>> =
            const { std::cell::Cell::new(None) };
        // Runs once, on the staging directory, after the added files are copied.
        pub(super) static AFTER_COPY: std::cell::Cell<Option<fn(&Path)>> =
            const { std::cell::Cell::new(None) };
    }

    pub(super) fn run_hook(hook: &'static Hook, path: &Path) {
        if let Some(run) = hook.with(std::cell::Cell::get) {
            run(path);
        }
    }

    // `f`, with `dir` swapped for a link to `link` after the `locate` it runs.
    pub(super) fn swapped_after_locate<T>(dir: PathBuf, link: PathBuf, f: impl FnOnce() -> T) -> T {
        SWAP.with(|swap| *swap.borrow_mut() = Some((dir, link)));
        AFTER_LOCATE.with(|hook| hook.set(Some(swap_once)));
        let out = f();
        AFTER_LOCATE.with(|hook| hook.set(None));
        assert!(
            SWAP.with(|swap| swap.borrow_mut().take()).is_none(),
            "no swap"
        );
        out
    }

    // TASK-425 (TASK-405): a library only an `--add-binary` program needs is held open like
    // the packed binary's own, so one swapped in after the resolution does not ship.
    #[test]
    fn an_added_programs_library_swapped_after_resolution_ships_what_was_read() {
        use resolver::LinkInfoSource;
        let bin = required!(glibc_id(), NO_GLIBC_ID);
        let mut ours = resolver::resolve(bin, &resolver::Sysroot::new(Path::new("/"))).unwrap();
        let libc = ours.libs.iter().find(|l| l.soname == "libc.so.6").unwrap();
        let loader = ours.interpreter.as_ref().unwrap().source.clone();
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        // The added program's own library, which the packed binary does not need.
        let lib = base.join("added/lib/libadded.so.1");
        std::fs::create_dir_all(lib.parent().unwrap()).unwrap();
        std::fs::copy(&libc.path, &lib).unwrap();
        let (info, pin) = resolver::GoblinSource.read_pinned(&lib).unwrap();
        let mut theirs = resolver::Resolution::default();
        theirs.libs.push(resolver::ResolvedLib {
            soname: "libadded.so.1".into(),
            path: lib.clone(),
        });
        theirs.elf_types.insert(lib.clone(), info.unwrap().e_type);
        theirs.pins.insert(lib.clone(), pin);
        ours.merge(theirs);
        assert!(
            ours.pins.get(&lib).is_some(),
            "the added library is not held"
        );
        // Another shared object of the same type at its path, so only the bytes tell.
        let original = std::fs::read(&lib).unwrap();
        std::fs::remove_file(&lib).unwrap();
        std::fs::copy(&loader, &lib).unwrap();
        let out = base.join("out");
        crate::stager::stage(bin, &ours, &out, stager::SymlinkMode::default()).unwrap();
        let staged = out.join(ours.image_path(&lib).strip_prefix("/").unwrap());
        assert!(
            std::fs::read(&staged).unwrap() == original,
            "the added library was not staged from what the resolver read"
        );
    }

    // TASK-1206: the runtime's refusal came, but its CLI had not ended at the limit.
    #[test]
    fn a_refusal_at_the_time_limit_names_a_missing_emulator_and_fails_only_with_proof() {
        let refused = "exec /app: exec format error";
        for (platform, hint) in [
            (None, "its time limit. Its messages:"),
            (Some("linux/arm64"), "cannot run a linux/arm64 image"),
        ] {
            let verdict = |outcome: &smoke::SmokeOutcome, gaps: &[String], warned| {
                let runtime = image::Runtime::Docker;
                smoke_verdict(outcome, platform, "/app", None, gaps, warned, runtime)
            };
            for says in [smoke::Started::Never, smoke::Started::Unclear] {
                let mut slow = smoke::SmokeOutcome::of(None, refused);
                slow.timed_out = true;
                slow.engine_says_started = Some(says);
                for warned in [false, true] {
                    let lines = verdict(&slow, &[], warned).unwrap();
                    assert_eq!(lines.len(), 1, "{lines:?}");
                    assert!(
                        lines[0].contains("did not end within its time limit"),
                        "{lines:?}"
                    );
                    assert!(lines[0].contains(hint), "{lines:?}");
                    assert!(lines[0].contains(refused), "{lines:?}");
                }
            }
            // The engine says that the program ended. Only a pack that gave no warning fails.
            let mut ended = smoke::SmokeOutcome::of(None, refused);
            ended.timed_out = true;
            ended.engine_says_started = Some(smoke::Started::Yes);
            ended.code_at_limit = Some(255);
            let error = verdict(&ended, &[], false).unwrap_err().to_string();
            let hint = platform.map_or("the image could not start the binary", |_| hint);
            assert!(error.starts_with("smoke-run failed: "), "{error}");
            assert!(error.contains(hint), "{error}");
            let gap = ["/x needs `liby.so`, so it will not start".to_string()];
            let lines = verdict(&ended, &gap, true).unwrap();
            assert_eq!(lines.len(), 2, "{lines:?}");
            let passes = "only because this pack gave a warning before the run";
            assert!(lines[0].contains(passes), "{lines:?}");
            assert_eq!(lines[0].contains(hint), platform.is_some(), "{lines:?}");
            assert!(lines[1].contains("This will not start: /x"), "{lines:?}");
            for code in [Some(0), None] {
                ended.code_at_limit = code;
                assert!(verdict(&ended, &[], false).unwrap().is_empty(), "{code:?}");
            }
        }
    }

    #[test]
    fn a_smoke_run_fails_on_a_version_error_and_warns_on_125_or_a_known_gap() {
        // TASK-346 (F27): 125 and a known gap warn until 3.0.
        let ran = smoke::SmokeOutcome::of;
        let runtime = image::Runtime::Docker;
        let verdict = |outcome, gaps: &[String]| {
            smoke_verdict(&outcome, None, "/app", None, gaps, false, runtime)
                .map_err(|e| format!("{e:#}"))
        };
        // The binary ran and chose to exit non-zero: a pass, with no deprecation.
        assert_eq!(verdict(ran(Some(2), "usage: app"), &[]), Ok(Vec::new()));
        // TASK-415: a 125 from a container that started is the program's own.
        let mut own = ran(Some(125), "app: failed");
        own.engine_says_started = Some(smoke::Started::Yes);
        assert_eq!(verdict(own, &[]), Ok(Vec::new()));
        // The engine did not start the container: a pass, with a deprecation line that quotes
        // its messages.
        let lines = verdict(ran(Some(125), "Error response from daemon"), &[]).unwrap();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("exited 125"), "{lines:?}");
        assert!(lines[0].contains("3.0 will fail the pack"), "{lines:?}");
        assert!(lines[0].contains("Error response from daemon"), "{lines:?}");
        // The kernel refused the entrypoint.
        let err = verdict(ran(Some(255), "exec /app: exec format error"), &[]).unwrap_err();
        assert!(err.contains("could not start the binary"), "{err}");
        // TASK-1104: under an emulator too, a program that exits 0 or still runs started, also if it
        // prints this phrase.
        let on = |platform, code, says| {
            let outcome = ran(code, says);
            smoke_verdict(&outcome, Some(platform), "/app", None, &[], false, runtime)
                .map_err(|e| format!("{e:#}"))
        };
        let phrase = "plugin: exec format error, ignored";
        assert_eq!(on("linux/arm64", Some(0), phrase), Ok(Vec::new()));
        assert_eq!(on("linux/arm64", None, phrase), Ok(Vec::new()));
        // crun with a bare entrypoint, and tini, do not name the entrypoint of the image.
        let crun = "Error: crun: exec container process `/usr/bin/app`: Exec format error";
        let tini = "[FATAL tini (7)] exec /opt/app failed: Exec format error";
        for (platform, says) in [
            ("linux/arm64", phrase),
            ("linux/arm", phrase),
            ("linux/arm64", crun),
            ("linux/arm64", tini),
        ] {
            let err = on(platform, Some(1), says).expect_err(says);
            assert!(
                err.contains(&format!("cannot run a {platform} image")),
                "{err}"
            );
        }
        // TASK-1196: an amd64 CPU runs a `386` program itself, so the phrase alone says nothing there.
        let small = on("linux/386", Some(3), phrase);
        if image::host_architecture() == "amd64" {
            assert_eq!(small, Ok(Vec::new()));
            let err = on("linux/386", Some(255), "exec /app: exec format error").unwrap_err();
            assert!(err.contains("could not start the binary"), "{err}");
        } else {
            assert!(small.unwrap_err().contains("cannot run a linux/386 image"));
        }
        // At the time limit, a run with no message of a refusal passes, and only a running container gives no
        // warning.
        for (says, warning) in [
            (smoke::Started::Yes, None),
            (smoke::Started::Never, Some("at the time limit")),
            (smoke::Started::Unclear, Some("may not have run")),
        ] {
            let mut slow = ran(None, "");
            slow.timed_out = true;
            slow.engine_says_started = Some(says);
            let lines = verdict(slow, &[]).unwrap();
            assert_eq!(lines.len(), usize::from(warning.is_some()), "{lines:?}");
            assert!(warning.is_none_or(|w| lines[0].contains(w)), "{lines:?}");
        }
        // TASK-746: nerdctl exits 1 for its own failure. A clear answer fails, an unclear one warns.
        let mut never = ran(Some(1), "no users found");
        never.engine_says_started = Some(smoke::Started::Never);
        let err = verdict(never.clone(), &[]).unwrap_err();
        assert!(err.contains("did not start the container"), "{err}");
        assert!(err.contains("no users found"), "{err}");
        never.engine_says_started = Some(smoke::Started::Unclear);
        let lines = verdict(never.clone(), &[]).unwrap();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("may not have run"), "{lines:?}");
        assert!(lines[0].contains("no users found"), "{lines:?}");
        // A 125 keeps its deprecation, whatever the answer.
        (never.code, never.engine_says_started) = (Some(125), Some(smoke::Started::Never));
        let lines = verdict(never, &[]).unwrap();
        assert!(lines[0].contains("3.0 will fail the pack"), "{lines:?}");
        // ld.so refused a version the staged libc lacks, with exit 1.
        let line = "/app: /lib/libc.so.6: version `GLIBC_2.38' not found (required by /app)";
        let err = verdict(ran(Some(1), line), &[]).unwrap_err();
        assert!(err.contains("could not start the binary"), "{err}");
        // TASK-757: a version needed only weakly, which ld.so names and does without.
        let weak = line.replace("version", "weak version");
        assert_eq!(verdict(ran(Some(0), &weak), &[]), Ok(Vec::new()));
        // The pack already warned of a version gap in an object the program did not load: a
        // pass, with a deprecation line.
        let gap = "/opt/tool needs GLIBC_2.38 from libc.so.6, ... so it will not start".to_string();
        let lines = verdict(ran(Some(0), ""), std::slice::from_ref(&gap)).unwrap();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("3.0 will fail the pack"), "{lines:?}");
        assert!(lines[0].contains("/opt/tool needs GLIBC_2.38"), "{lines:?}");
        assert!(lines[0].contains("The program started, but"), "{lines:?}");
        // Both at once give both lines, and the second does not say that the program started.
        for code in [125, 139] {
            let both = verdict(ran(Some(code), ""), std::slice::from_ref(&gap)).unwrap();
            assert_eq!(both.len(), 2, "{both:?}");
            assert!(
                both[1].contains("This will not start: /opt/tool"),
                "{both:?}"
            );
        }
    }

    // TASK-1207: what 2.11.0 missed fails, unless the pack gave a warning.
    #[test]
    fn a_refused_program_fails_the_smoke_run_unless_the_pack_warned() {
        let says = "[FATAL tini (7)] exec app failed: Exec format error";
        let verdict = |outcome: &smoke::SmokeOutcome, gaps: &[String], warned| {
            let runtime = image::Runtime::Docker;
            smoke_verdict(outcome, None, "/tini", Some("app"), gaps, warned, runtime)
                .map_err(|e| format!("{e:#}"))
        };
        let mut run = smoke::SmokeOutcome::of(Some(1), says);
        let err = verdict(&run, &[], false).unwrap_err();
        assert!(err.contains("could not start the binary"), "{err}");
        assert!(err.contains(says), "{err}");
        let refused = |lines: &[String]| {
            let says_so =
                lines[0].starts_with("the kernel refused the program, so it did not start");
            assert!(says_so && lines[0].contains(says), "{lines:?}");
        };
        let lines = verdict(&run, &[], true).unwrap();
        assert_eq!(lines.len(), 1, "{lines:?}");
        refused(&lines);
        let gap = "/opt/tool needs GLIBC_2.38, so it will not start".to_string();
        let lines = verdict(&run, std::slice::from_ref(&gap), true).unwrap();
        assert_eq!(lines.len(), 2, "{lines:?}");
        refused(&lines);
        assert!(
            lines[1].contains("This will not start: /opt/tool"),
            "{lines:?}"
        );
        // TASK-1206: at the time limit too, if the container had ended with tini's exit code.
        (run.code, run.timed_out) = (None, true);
        run.engine_says_started = Some(smoke::Started::Yes);
        assert_eq!(verdict(&run, &[], false), Ok(Vec::new()));
        run.code_at_limit = Some(1);
        let err = verdict(&run, &[], false).unwrap_err();
        assert!(err.contains("could not start the binary"), "{err}");
        refused(&verdict(&run, &[], true).unwrap());
        // With no clear answer, only a warning.
        (run.code_at_limit, run.engine_says_started) = (None, Some(smoke::Started::Unclear));
        refused(&verdict(&run, &[], false).unwrap());
    }

    // TASK-582: an ELF the resolver typed with no record of its read is a resolver bug.
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "the resolver kept no record of /lib/libx.so.1")]
    fn an_elf_with_no_record_of_its_read_stops_a_debug_build() {
        let mut res = resolver::Resolution::default();
        let lib = PathBuf::from("/lib/libx.so.1");
        // A file that is no ELF has no record, and that is fine.
        assert!(object_of(&res, &lib).is_none());
        res.elf_types
            .insert(lib.clone(), goblin::elf::header::ET_DYN);
        object_of(&res, &lib);
    }

    fn line(text: &str) -> resolver::Line {
        resolver::Line::new("a test", text.to_string())
    }

    #[test]
    fn an_added_binarys_libraries_join_the_resolution_once() {
        let lib = |soname: &str, path: &str| resolver::ResolvedLib {
            soname: soname.to_string(),
            path: PathBuf::from(path),
        };
        let mut into = resolver::Resolution {
            libs: vec![lib("libc.so.6", "/lib/libc.so.6")],
            missing: vec!["libgone.so.1".to_string()],
            ..Default::default()
        };
        let theirs = resolver::Resolution {
            libs: vec![
                lib("libc.so.6", "/lib/libc.so.6"),
                lib("libtinfo.so.6", "/lib/libtinfo.so.6"),
            ],
            missing: vec!["libgone.so.1".to_string(), "libnew.so.2".to_string()],
            notes: vec![line("a note")],
            ..Default::default()
        };
        into.merge(theirs);
        assert_eq!(
            into.libs,
            [
                lib("libc.so.6", "/lib/libc.so.6"),
                lib("libtinfo.so.6", "/lib/libtinfo.so.6")
            ]
        );
        assert_eq!(into.missing, ["libgone.so.1", "libnew.so.2"]);
        assert_eq!(into.notes, ["a note"]);
    }

    #[test]
    fn an_added_binarys_elf_types_keep_the_first_and_its_lists_append() {
        let edge = |from: &str, soname: &str| resolver::DepEdge {
            from: PathBuf::from(from),
            soname: soname.to_string(),
            ..Default::default()
        };
        let mut into = resolver::Resolution {
            edges: vec![edge("/bin/main", "libc.so.6")],
            hints: vec![line("our hint")],
            arch_warnings: vec![line("our warning")],
            elf_types: [(PathBuf::from("/lib/libshared.so.1"), 3)].into(),
            ..Default::default()
        };
        let theirs = resolver::Resolution {
            edges: vec![edge("/bin/added", "libz.so.1")],
            hints: vec![line("their hint")],
            arch_warnings: vec![line("their warning")],
            elf_types: [
                (PathBuf::from("/lib/libshared.so.1"), 2),
                (PathBuf::from("/lib/libz.so.1"), 3),
            ]
            .into(),
            ..Default::default()
        };
        into.merge(theirs);
        assert_eq!(
            into.elf_types,
            [
                (PathBuf::from("/lib/libshared.so.1"), 3),
                (PathBuf::from("/lib/libz.so.1"), 3),
            ]
            .into()
        );
        assert_eq!(
            into.edges,
            [
                edge("/bin/main", "libc.so.6"),
                edge("/bin/added", "libz.so.1")
            ]
        );
        assert_eq!(into.hints, ["our hint", "their hint"]);
        assert_eq!(into.arch_warnings, ["our warning", "their warning"]);
    }

    #[test]
    fn an_added_musl_programs_system_dirs_and_links_join_once() {
        let link = |at: &str, to: &str| (PathBuf::from(at), PathBuf::from(to));
        let search = |dirs: &[&str], links: Vec<(PathBuf, PathBuf)>| resolver::MuslSearch {
            path_file: PathBuf::from("/etc/ld-musl-x86_64.path"),
            system_dirs: dirs.iter().map(PathBuf::from).collect(),
            links,
            other_path_files: Vec::new(),
        };
        let shared = link("/usr/lib64/libz.so.1", "/usr/lib/libz.so.1");
        let mut into = resolver::Resolution {
            musl: Some(search(&["/usr/lib64"], vec![shared.clone()])),
            ..Default::default()
        };
        let theirs = resolver::Resolution {
            musl: Some(search(
                &["/usr/lib64", "/opt/sys"],
                vec![
                    shared.clone(),
                    link("/app/libs/libown.so.1", "/opt/other/libown.so.1.0"),
                ],
            )),
            ..Default::default()
        };
        into.merge(theirs);
        let musl = into.musl.unwrap();
        assert_eq!(
            musl.system_dirs,
            [PathBuf::from("/usr/lib64"), PathBuf::from("/opt/sys")]
        );
        assert_eq!(
            musl.links,
            [
                shared,
                link("/app/libs/libown.so.1", "/opt/other/libown.so.1.0")
            ]
        );
    }

    #[test]
    fn each_delivery_fills_only_its_own_report_fields() {
        let common = || Common {
            entrypoint: "/app".into(),
            interpreter: None,
            libc: None,
            size: SizeReport::default(),
            warnings: Vec::new(),
            sbom: None,
            scan: None,
            packages: Reported::default(),
            clock: Clock {
                started: Instant::now(),
                timings: Timings::default(),
            },
        };
        // (tag, archive, pushed, staged_dir, smoke_ok, signed) for each delivery.
        let fields = |r: PackReport| {
            (
                r.tag,
                r.archive,
                r.pushed,
                r.staged_dir,
                r.smoke_ok,
                r.signed,
            )
        };
        let s = |v: &str| Some(v.to_string());
        let rootfs = Delivered::Rootfs {
            staged_dir: "out".into(),
        };
        assert_eq!(
            fields(report(rootfs, common(), &Root::host(), None)),
            (None, None, None, s("out"), None, None)
        );
        for (smoked, smoke_ok) in [(false, None), (true, Some(true))] {
            let start_unproven = false;
            let engine = Delivered::EngineLoad {
                tag: "app:1".into(),
                smoked,
                start_unproven,
            };
            assert_eq!(
                fields(report(engine, common(), &Root::host(), None)),
                (s("app:1"), None, None, None, smoke_ok, None)
            );
        }
        let archive = Delivered::OciArchive {
            archive: "x.tar".into(),
        };
        assert_eq!(
            fields(report(archive, common(), &Root::host(), None)),
            (None, s("x.tar"), None, None, None, None)
        );
        let push = Delivered::Push {
            pushed: "r/x:1".into(),
            docker_sbom: None,
            signed: s("r/x@sha256:0"),
        };
        assert_eq!(
            fields(report(push, common(), &Root::host(), None)),
            (None, None, s("r/x:1"), None, None, s("r/x@sha256:0"))
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)] // one table, whole
    fn each_sink_refuses_what_it_cannot_honour_in_the_cli_order() {
        let rootfs = Sink::Rootfs("out".into());
        let archive = Sink::OciArchive("x.tar".into());
        let push = Sink::Push("localhost:5000/x:1".into());
        let smoke = PackOptions {
            smoke: true,
            ..Default::default()
        };
        let sign = PackOptions {
            sign: true,
            ..Default::default()
        };
        let both = PackOptions {
            smoke: true,
            sign: true,
            ..Default::default()
        };
        let untagged = PackOptions {
            push_untagged: true,
            ..Default::default()
        };
        let docker = PackOptions {
            push_docker_sbom: true,
            ..Default::default()
        };
        let docker_with_sbom = PackOptions {
            sbom: Some(SbomRequest {
                path: "sbom.json".into(),
                default_path: true,
                format: crate::supplychain::SbomFormat::CyclonedxJson,
            }),
            ..docker.clone()
        };
        let recorded = PackOptions {
            provenance: true,
            ..Default::default()
        };
        let none = PackOptions::default();
        let (no_push, no_sbom) = (
            Some(Conflict::DockerSbomWithoutPush),
            Some(Conflict::DockerSbomWithoutSbom),
        );
        let cases = [
            (&push, &docker_with_sbom, false, false, None),
            (&push, &docker, false, false, no_sbom),
            (&archive, &docker_with_sbom, false, false, no_push),
            (&rootfs, &docker_with_sbom, false, false, no_push),
            (&Sink::EngineLoad, &docker, false, false, no_push),
            (&push, &docker, true, false, no_sbom),
            (
                &push,
                &docker_with_sbom,
                true,
                false,
                Some(Conflict::WatchPush),
            ),
            (&push, &untagged, false, false, None),
            (
                &archive,
                &untagged,
                false,
                false,
                Some(Conflict::UntaggedWithoutPush),
            ),
            (&rootfs, &smoke, false, false, Some(Conflict::SmokeNoBuild)),
            (
                &archive,
                &smoke,
                false,
                false,
                Some(Conflict::SmokeOciArchive),
            ),
            (&push, &smoke, false, false, Some(Conflict::SmokePush)),
            (&Sink::EngineLoad, &smoke, false, false, None),
            (
                &Sink::EngineLoad,
                &sign,
                false,
                false,
                Some(Conflict::SignWithoutPush),
            ),
            (&push, &sign, false, false, None),
            (
                &push,
                &recorded,
                false,
                false,
                Some(Conflict::ProvenanceWithoutSign),
            ),
            (
                &Sink::EngineLoad,
                &recorded,
                true,
                true,
                Some(Conflict::ProvenanceWithoutSign),
            ),
            (&push, &none, true, false, Some(Conflict::WatchPush)),
            (&archive, &none, true, true, Some(Conflict::WatchJson)),
            (&archive, &none, false, true, None),
            // More than one rule broken: the first in the order the CLI always reported.
            (&rootfs, &both, true, true, Some(Conflict::SmokeNoBuild)),
            (&archive, &both, true, true, Some(Conflict::SignWithoutPush)),
            (&push, &smoke, true, true, Some(Conflict::WatchPush)),
            (&archive, &smoke, true, true, Some(Conflict::WatchJson)),
        ];
        for (i, (sink, opts, watch, json, want)) in cases.into_iter().enumerate() {
            assert_eq!(
                sink.conflict(opts, watch, json),
                want,
                "case {i}: watch {watch}, json {json}"
            );
        }
    }

    // TASK-424: only --upx with a scan gate is refused for a Go program. Either alone packs.
    #[test]
    fn only_upx_with_a_scan_gate_is_refused_for_a_go_program() {
        use goblin::elf::section_header::SHT_PROGBITS;
        let payload = crate::resolver::tests::go_payload(64, 16);
        let go = crate::resolver::tests::go_elf(&payload, 0x1000, 4, Some(SHT_PROGBITS));
        let gate = Some(crate::supplychain::ScanRequest {
            fail_on: Some(crate::supplychain::Severity::High),
            project_fail_on: None,
        });
        let upx_only = PackOptions {
            upx: true,
            ..PackOptions::default()
        };
        let gate_only = PackOptions {
            scan: gate,
            ..PackOptions::default()
        };
        let both = PackOptions {
            upx: true,
            scan: gate,
            ..PackOptions::default()
        };
        refuse_upx_scan_gate_on_go(&go, &upx_only).unwrap();
        refuse_upx_scan_gate_on_go(&go, &gate_only).unwrap();
        // The gate of a project's grype configuration packed with --upx through 2.7.1.
        let project = PackOptions {
            upx: true,
            scan: Some(crate::supplychain::ScanRequest {
                fail_on: None,
                project_fail_on: Some(crate::supplychain::Severity::Low),
            }),
            ..PackOptions::default()
        };
        refuse_upx_scan_gate_on_go(&go, &project).unwrap();
        assert!(upx_supplychain_deprecation(&project).is_some());
        let err = refuse_upx_scan_gate_on_go(&go, &both).unwrap_err();
        assert!(err.to_string().contains("for a Go program"), "{err}");
    }

    // decision-285. The child runs with a grype that finds nothing.
    #[test]
    fn a_gate_does_not_pass_a_tree_where_an_io_error_can_hide_a_nix_database() {
        use crate::supplychain::Severity::{High, Low};
        const CHILD: &str = "SCRATCHSMITH_TEST_NIX_UNREAD";
        if let Some(dir) = std::env::var_os(CHILD).map(PathBuf::from) {
            for (fail_on, project_fail_on) in [(Some(High), None), (None, Some(Low)), (None, None)]
            {
                let scan = Some(ScanRequest {
                    fail_on,
                    project_fail_on,
                });
                let opts = PackOptions {
                    scan,
                    ..PackOptions::default()
                };
                let databases = NixDatabases::of(&dir);
                let mut warnings = Vec::new();
                resolver::WALK_FAILS_AT.set(Some(dir.join("nix")));
                let readers = Readers::of(&opts);
                let found = maybe_scan(&dir, &databases, scan.as_ref(), readers, &mut warnings);
                resolver::WALK_FAILS_AT.set(None);
                let why = "/nix/var/nix/db/db.sqlite in the image cannot be read (Input/output error (os error \
                           5)), so the scan can miss the packages of a Nix database. The files of the image \
                           are in ";
                // Not the private directory of the tree.
                let place = dir.parent().and_then(Path::parent).unwrap();
                let place = format!("{}: check the disk", place.display());
                let why = format!("{why}{place}");
                if fail_on.or(project_fail_on).is_some() {
                    let err = found.unwrap_err().to_string();
                    let gate = format!("--scan-fail-on cannot pass this pack: {why}");
                    assert!(err.starts_with(&gate), "{err}");
                } else {
                    assert!(found.unwrap().is_some());
                    assert_eq!(warnings.len(), 1, "{warnings:?}");
                    assert!(warnings[0].starts_with(&why), "{warnings:?}");
                }
            }
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(tmp.path()).unwrap();
        let tree = dir.join("tree");
        std::fs::create_dir_all(tree.join("nix/var/nix/db")).unwrap();
        std::fs::write(tree.join("nix/var/nix/db/db.sqlite"), "x").unwrap();
        let test =
            "pack::tests::a_gate_does_not_pass_a_tree_where_an_io_error_can_hide_a_nix_database";
        // decision-294: a limit that grype reports as its own gets the notice of 3.0.
        for (limit, announced) in [(r#""high""#, 1), (r#""""#, 0), ("null", 0)] {
            let report = format!(
                r#"{{"matches":[],"descriptor":{{"configuration":{{"fail-on-severity":{limit}}}}}}}"#
            );
            let script = format!("#!/bin/sh\necho '{report}'\n");
            crate::test_support::write_program(&dir.join("grype"), script);
            let ran = crate::test_support::rerun(test, [(CHILD, &tree), ("PATH", &dir)])
                .unwrap_or_else(|out| panic!("{}", String::from_utf8_lossy(&out.stderr)));
            let said = String::from_utf8_lossy(&ran.stderr);
            let named: Vec<_> = said.lines().filter(|l| l.contains("3.0")).collect();
            assert_eq!(named.len(), announced, "{limit}: {said}");
            let start = "warning: grype's own configuration sets fail-on-severity, but the scan can \
                         miss a part of the image: /nix/var/nix/db/db.sqlite in the image cannot be read (";
            let notice = |l: &&str| l.starts_with(start) && l.ends_with(WILL_FAIL);
            assert!(named.iter().all(notice), "{limit}: {said}");
        }
    }

    #[test]
    fn a_token_warning_shows_once_a_path_that_add_file_takes() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("app/bin")).unwrap();
        let named = |name: &str, paths: &[&str], shown| TokenNeed {
            from: PathBuf::from("/app/bin/a\n"),
            name: name.to_string(),
            paths: paths.iter().map(PathBuf::from).collect(),
            shown,
        };
        let need = |at: &str| named("$ORIGIN/x\n.so", &[at], 1);
        let marked = |needs: &[TokenNeed]| token_warnings(needs, tmp.path(), None);
        let warn = |needs: &[TokenNeed]| -> Vec<_> {
            let (warnings, everywhere): (Vec<_>, Vec<_>) = marked(needs).into_iter().unzip();
            assert!(everywhere.iter().all(|e| *e), "{warnings:?}");
            warnings
        };
        let twice = [need("/app/bin/../x\n.so"), need("/app/bin/../x\n.so")];
        assert_eq!(
            warn(&twice),
            [
                r#"/app/bin/a\n needs `$ORIGIN/x\n.so`, which the loader opens as "/app/x\n.so", and the image has no such file, so it will not start. Add the library with --add-file SRC:DST, where DST is that path"#
            ]
        );
        // No directory to climb out of, so the path stays as it is, and the image needs that too.
        let gap = warn(&[need("/gap/../x.so")]);
        assert!(gap[0].contains(r#"opens as "/gap/../x.so""#), "{gap:?}");
        let dst = "DST is the path that this leads to, and the image also needs each folder before a `..`";
        assert!(gap[0].ends_with(dst), "{gap:?}");
        std::fs::write(tmp.path().join("app/x\n.so"), "").unwrap();
        assert_eq!(warn(&twice), Vec::<String>::new());

        // One of several paths of an `$ORIGIN` name is enough. The CPU picks one of the others, so
        // each must be there, and a missing one is no fault on every CPU.
        let paths = ["/app/x\n.so", "/app/y.so", "/app/z.so"];
        assert_eq!(warn(&[named("$ORIGIN/y.so", &paths, 1)]), [] as [&str; 0]);
        let warnings = marked(&[named("$PLATFORM/y.so", &paths, 3)]);
        assert_eq!(
            warnings,
            [(
                r#"/app/bin/a\n needs `$PLATFORM/y.so`, which the loader opens as "/app/y.so" or "/app/z.so" on some CPUs, and the image has no such file, so it will not start there. Add the library with --add-file SRC:DST, where DST is that path"#
                    .to_string(),
                false
            )]
        );
    }

    #[test]
    fn a_workdir_warning_escapes_the_names_it_shows() {
        let tmp = tempfile::tempdir().unwrap();
        let needs = [(PathBuf::from("/a\npp/x"), "lib/\x1b[2Jfoo.so".to_string())];
        let warnings: Vec<String> = workdir_warnings(&needs, tmp.path(), Some("w\n")).collect();
        let [warning] = &warnings[..] else {
            panic!("{warnings:?}");
        };
        assert!(!warning.contains(['\x1b', '\n']), "{warning}");
        assert!(
            warning.contains(r"needs `lib/\u{1b}[2Jfoo.so`"),
            "{warning}"
        );
        assert!(
            warning.contains(r"under /w\n. Set --workdir /a\npp"),
            "{warning}"
        );
    }

    #[test]
    fn a_symlinked_output_dir_is_refused_only_when_its_target_is_not_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let with_slash = PathBuf::from(format!("{}/", link.display()));
        for out in [&link, &with_slash] {
            Output::open(out).unwrap();
        }
        std::fs::write(real.join("old"), b"x").unwrap();
        for out in [&link, &with_slash] {
            let err = Output::open(out).err().unwrap().to_string();
            assert!(err.contains("is not empty"), "{}: {err}", out.display());
        }
    }

    // Before the work of the pack, not after it.
    #[test]
    fn an_unwritable_output_dir_is_refused_first() {
        use std::os::unix::fs::PermissionsExt;
        if rustix::process::geteuid().is_root() {
            return crate::test_support::skip_required("root ignores directory permissions");
        }
        let tmp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
        let err = format!("{:#}", Output::open(tmp.path()).err().unwrap());
        assert!(
            err.contains("cannot write to the output directory"),
            "{err}"
        );
        assert!(err.contains("Permission denied"), "{err}");
    }

    #[test]
    fn an_absent_output_dir_is_created_and_one_that_appears_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("a/b/rootfs");
        Output::open(&out).unwrap();
        assert!(out.is_dir(), "the check claims an absent directory");
        // What a racing writer leaves between the lookup and the claim.
        let err = output::claim(&out).unwrap_err().to_string();
        assert!(err.contains("Choose another directory"), "{err}");
    }

    #[test]
    fn an_output_path_you_typed_is_escaped_in_its_error() {
        // A name can hold a line break that would forge a line of output, and an honest
        // apostrophe shows escaped like every other quoted path.
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("John's\nout");
        std::fs::write(&out, b"x").unwrap();
        let err = Output::open(&out).err().unwrap().to_string();
        assert!(err.contains("John\\'s\\nout"), "{err}");
        assert!(!err.contains('\n'), "{err}");
    }

    fn resolution(sonames: &[&str]) -> resolver::Resolution {
        resolver::Resolution {
            interpreter: Some(resolver::ResolvedInterp {
                image_path: std::path::PathBuf::from("/lib64/ld-linux-x86-64.so.2"),
                source: std::path::PathBuf::from("/lib64/ld-linux-x86-64.so.2"),
            }),
            libs: sonames
                .iter()
                .map(|s| resolver::ResolvedLib {
                    soname: (*s).to_string(),
                    path: std::path::PathBuf::from(format!("/lib/{s}")),
                })
                .collect(),
            ..resolver::Resolution::default()
        }
    }

    #[test]
    fn lib_policy_passes_when_satisfied_and_when_empty() {
        let res = resolution(&["libc.so.6", "libm.so.6"]);
        // No policy: always ok.
        assert!(check_lib_policy(
            &res,
            &[],
            &[],
            LibPolicy {
                require: &[],
                deny: &[]
            }
        )
        .is_ok());
        // require present + deny absent: ok.
        assert!(check_lib_policy(
            &res,
            &[],
            &[],
            LibPolicy {
                require: &["libc.so.6".into()],
                deny: &["libssl.so.3".into()]
            }
        )
        .is_ok());
    }

    #[test]
    fn lib_policy_fails_on_denied_present_and_required_absent() {
        let res = resolution(&["libc.so.6", "libssl.so.3"]);
        let denied = check_lib_policy(
            &res,
            &[],
            &[],
            LibPolicy {
                require: &[],
                deny: &["libssl.so.3".into()],
            },
        )
        .unwrap_err();
        assert!(denied
            .to_string()
            .contains("denied library present: libssl.so.3"));
        let missing = check_lib_policy(
            &res,
            &[],
            &[],
            LibPolicy {
                require: &["libseccomp.so.2".into()],
                deny: &[],
            },
        )
        .unwrap_err();
        assert!(missing
            .to_string()
            .contains("required library missing: libseccomp.so.2"));
        // Both at once are reported together.
        let both = check_lib_policy(
            &res,
            &[],
            &[],
            LibPolicy {
                require: &["libx.so".into()],
                deny: &["libssl.so.3".into()],
            },
        )
        .unwrap_err();
        let msg = both.to_string();
        assert!(msg.contains("denied library present") && msg.contains("required library missing"));
    }

    #[test]
    fn a_lib_policy_name_cannot_forge_a_line() {
        // TASK-683. The denied name is one a crafted binary can hold, too.
        let name = "a\nerror: forged".to_string();
        let res = resolution(&[&name]);
        let absent = "b\nerror: forged".to_string();
        let err = check_lib_policy(
            &res,
            &[],
            &[],
            LibPolicy {
                require: &[absent],
                deny: &[name],
            },
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "library policy failed: denied library present: a\\nerror: forged and required \
             library missing: b\\nerror: forged"
        );
    }

    #[test]
    fn lib_policy_covers_loader_and_staged_nss_modules() {
        // The loader (interpreter) and NSS modules ship outside `resolution.libs`; the gate
        // must still see them. `staged_includes` mirrors what stage_default_includes reports.
        let res = resolution(&["libc.so.6"]);
        let staged = vec![
            std::path::PathBuf::from("/etc/nsswitch.conf"), // not a .so — ignored
            std::path::PathBuf::from("/usr/lib/x86_64-linux-gnu/libresolv.so.2"),
        ];
        // The loader is denyable by its file name.
        assert!(check_lib_policy(
            &res,
            &staged,
            &[],
            LibPolicy {
                require: &[],
                deny: &["ld-linux-x86-64.so.2".into()]
            }
        )
        .is_err());
        // A staged NSS module is denyable even though it is not a resolved dependency.
        assert!(check_lib_policy(
            &res,
            &staged,
            &[],
            LibPolicy {
                require: &[],
                deny: &["libresolv.so.2".into()]
            }
        )
        .is_err());
        // ...and requiring it is satisfied, since it does ship.
        assert!(check_lib_policy(
            &res,
            &staged,
            &[],
            LibPolicy {
                require: &["libresolv.so.2".into()],
                deny: &[]
            }
        )
        .is_ok());
        // A non-`.so` staged file is not a library target.
        assert!(check_lib_policy(
            &res,
            &staged,
            &[],
            LibPolicy {
                require: &["nsswitch.conf".into()],
                deny: &[]
            }
        )
        .is_err());
    }

    #[test]
    fn a_directory_named_like_a_library_does_not_make_its_files_libraries() {
        // TASK-496: only the file name decides, so `x.sources/` marks nothing inside it.
        let res = resolution(&["libc.so.6"]);
        let staged = vec![PathBuf::from("/x.sources/etc/passwd")];
        let err = check_lib_policy(
            &res,
            &staged,
            &[],
            LibPolicy {
                require: &["passwd".into()],
                deny: &[],
            },
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("required library missing"),
            "{err}"
        );
        let tree = StagedTree {
            root: PathBuf::from("/staged"),
            entrypoint: PathBuf::from("/app"),
            loader: None,
            machine: None,
            named: None,
            named_linked: false,
        };
        let files = bundled_files(Path::new("/app"), &tree, &res, &staged);
        assert!(
            !files.iter().any(|(host, _)| host == &staged[0]),
            "{files:?}"
        );
    }

    #[test]
    fn a_library_swapped_after_resolution_is_judged_by_the_bytes_the_resolver_read() {
        // TASK-455. The gates read each library again by path, so a file swapped in after the
        // walk chose what they judged. They now take what the resolver read.
        use crate::test_support::optional;
        // The program is scripted: it names libz by its development link, so only the DT_SONAME
        // of the file gives the name `libz.so.1`. Each library is read by the real reader.
        struct Program(PathBuf);
        impl resolver::LinkInfoSource for Program {
            fn read(&self, path: &Path) -> Result<Option<resolver::ElfInfo>> {
                resolver::GoblinSource.read(path)
            }
            fn read_in(&self, root: &Path, path: &Path) -> Result<Option<resolver::ElfInfo>> {
                if path != self.0 {
                    return resolver::GoblinSource.read_in(root, path);
                }
                Ok(Some(resolver::ElfInfo {
                    interpreter: None,
                    needed: vec!["libz.so".into()],
                    rpaths: vec![],
                    runpaths: vec!["$ORIGIN/lib".into()],
                    soname: None,
                    is_64: true,
                    machine: goblin::elf::header::EM_X86_64,
                    big_endian: false,
                    arm_float: 0,
                    uses_dlopen: false,
                    loader_name: None,
                    e_type: goblin::elf::header::ET_DYN,
                    pie: false,
                    no_open: false,
                    plain_loader: true,
                    loader_fault: None,
                    musl_fault: None,
                    libc: None,
                }))
            }
            fn read_object_in(
                &self,
                root: &Path,
                path: &Path,
                regular_only: bool,
            ) -> Result<resolver::ObjectRead> {
                resolver::GoblinSource.read_object_in(root, path, regular_only)
            }
        }
        let host = |lib: &str| std::fs::canonicalize(Path::new("/lib/x86_64-linux-gnu").join(lib));
        let libz = optional!(
            host("libz.so.1").ok(),
            "no host libz to read a DT_SONAME from"
        );
        let other = optional!(host("libm.so.6").ok(), "no host libm to swap in");
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let exe = root.join("app/exe");
        let lib = root.join("app/lib/libz.so");
        std::fs::create_dir_all(lib.parent().unwrap()).unwrap();
        std::fs::write(&exe, b"scripted").unwrap();
        std::fs::copy(&libz, &lib).unwrap();
        let sysroot = resolver::Sysroot::new(&root);
        let res = resolver::resolve_with(&exe, &sysroot, &[], &Program(exe.clone())).unwrap();
        assert_eq!(res.libs.len(), 1, "{res:?}");
        // Another library takes the path after the walk, as a rename does.
        let swap = root.join("app/lib/swap");
        std::fs::copy(other, &swap).unwrap();
        std::fs::rename(&swap, &lib).unwrap();
        let deny = |name: &str| {
            check_lib_policy(
                &res,
                &[],
                &[],
                LibPolicy {
                    require: &[],
                    deny: &[name.into()],
                },
            )
        };
        let err = deny("libz.so.1").expect_err("the library read is libz");
        assert!(format!("{err:#}").contains("libz.so.1"), "{err:#}");
        assert!(
            deny("libm.so.6").is_ok(),
            "the swapped-in file is not judged"
        );
    }

    // TASK-455: what the resolver read of a library, with no file at its path. A check that
    // read the library again would find nothing there and pass.
    pub(super) fn read_object(
        libc: Option<resolver::Libc>,
        needed: &[(&str, &str)],
        defined: &[&str],
    ) -> resolver::Object {
        let info = resolver::ElfInfo {
            interpreter: None,
            needed: vec![],
            rpaths: vec![],
            runpaths: vec![],
            soname: None,
            is_64: true,
            machine: goblin::elf::header::EM_X86_64,
            big_endian: false,
            arm_float: 0,
            uses_dlopen: false,
            loader_name: None,
            e_type: goblin::elf::header::ET_DYN,
            pie: false,
            no_open: false,
            plain_loader: true,
            loader_fault: None,
            musl_fault: None,
            libc,
        };
        let versions = resolver::SymbolVersions {
            needed: needed
                .iter()
                .map(|(file, version)| ((*file).into(), (*version).into()))
                .collect(),
            defined: defined.iter().map(|v| (*v).into()).collect(),
        };
        resolver::Object {
            info,
            versions,
            other_loads: resolver::OtherLoads::default(),
        }
    }

    pub(super) fn with_read_libs(
        dir: &Path,
        libs: Vec<(&str, resolver::Object)>,
    ) -> resolver::Resolution {
        let mut res = resolution(&[]);
        for (soname, object) in libs {
            let path = dir.join(soname);
            res.libs.push(resolver::ResolvedLib {
                soname: soname.into(),
                path: path.clone(),
            });
            res.objects.insert(path, object);
        }
        res
    }

    pub(super) fn program(interpreter: &str) -> resolver::ElfInfo {
        resolver::ElfInfo {
            interpreter: Some(interpreter.into()),
            ..read_object(None, &[], &[]).info
        }
    }

    #[test]
    fn an_added_programs_library_keeps_its_dt_soname_for_the_gate() {
        // An --add-binary walk's libraries join the packed one's with what their walk read, so
        // a library named by another link is still denied by its DT_SONAME.
        let mut ours = resolution(&[]);
        let lib = PathBuf::from("/opt/added/lib/libsecret.so.9.1");
        let mut theirs = resolver::Resolution::default();
        theirs.libs.push(resolver::ResolvedLib {
            soname: "libsecret-dev.so".into(),
            path: lib.clone(),
        });
        let info = resolver::ElfInfo {
            interpreter: None,
            needed: vec![],
            rpaths: vec![],
            runpaths: vec![],
            soname: Some("libsecret.so.9".into()),
            is_64: true,
            machine: goblin::elf::header::EM_X86_64,
            big_endian: false,
            arm_float: 0,
            uses_dlopen: false,
            loader_name: None,
            e_type: goblin::elf::header::ET_DYN,
            pie: false,
            no_open: false,
            plain_loader: true,
            loader_fault: None,
            musl_fault: None,
            libc: None,
        };
        // Their walk pins what it read, as a real walk does, so the record survives only when
        // the pins merge comes after the record loops.
        theirs
            .pins
            .insert(lib.clone(), Some(resolver::Pin::Digest([7; 32])));
        theirs.objects.insert(
            lib,
            resolver::Object {
                info,
                ..read_object(None, &[], &[])
            },
        );
        ours.merge(theirs);
        let denied = check_lib_policy(
            &ours,
            &[],
            &[],
            LibPolicy {
                require: &[],
                deny: &["libsecret.so.9".into()],
            },
        );
        assert!(
            denied.is_err(),
            "the added library's DT_SONAME was not seen"
        );
    }

    #[test]
    fn an_added_walks_record_of_a_path_whose_pin_is_ours_is_not_kept() {
        // The packed binary's walk holds the pin of a file it took as no ELF. A later added
        // walk that read an ELF there read other bytes: its record must not describe ours.
        let mut ours = resolution(&[]);
        let path = PathBuf::from("/opt/shared/data.bin");
        ours.pins
            .insert(path.clone(), Some(resolver::Pin::Digest([7; 32])));
        let mut theirs = resolver::Resolution::default();
        let info = resolver::ElfInfo {
            interpreter: None,
            needed: vec![],
            rpaths: vec![],
            runpaths: vec![],
            soname: Some("libother.so.1".into()),
            is_64: true,
            machine: goblin::elf::header::EM_X86_64,
            big_endian: false,
            arm_float: 0,
            uses_dlopen: false,
            loader_name: None,
            e_type: goblin::elf::header::ET_DYN,
            pie: false,
            no_open: false,
            plain_loader: true,
            loader_fault: None,
            musl_fault: None,
            libc: None,
        };
        theirs.objects.insert(
            path.clone(),
            resolver::Object {
                info,
                ..read_object(None, &[], &[])
            },
        );
        theirs
            .elf_types
            .insert(path.clone(), goblin::elf::header::ET_DYN);
        ours.merge(theirs);
        assert!(
            !ours.objects.contains_key(&path),
            "a record of other bytes than the pinned ones was kept"
        );
        // Its type goes with its record: an ELF type with no record trips `object_of`.
        assert!(!ours.elf_types.contains_key(&path), "{:?}", ours.elf_types);
        assert!(object_of(&ours, &path).is_none());
    }

    #[test]
    fn lib_policy_counts_every_name_a_library_has_in_the_image() {
        // TASK-336 (F23). A binary that names a library by a path, or by a link whose name is
        // not the library's DT_SONAME, ships it under the names the gate must see.
        // Any versioned libz: its real file name is not its DT_SONAME, `libz.so.1`.
        let Some(host) = std::fs::canonicalize("/lib/x86_64-linux-gnu/libz.so.1")
            .ok()
            .filter(|p| p.file_name().is_some_and(|n| n != "libz.so.1"))
        else {
            crate::test_support::skip_optional("no versioned host libz to read a DT_SONAME from");
            return;
        };
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join(host.file_name().unwrap());
        std::fs::copy(&host, &real).unwrap();
        let lib = |soname: &str| resolver::ResolvedLib {
            soname: soname.into(),
            path: real.clone(),
        };
        let deny = |res: &resolver::Resolution, name: &str| {
            check_lib_policy(
                res,
                &[],
                &[],
                LibPolicy {
                    require: &[],
                    deny: &[name.into()],
                },
            )
            .is_err()
        };
        // Named by a path that holds a slash: the link's own name ships.
        let mut res = resolution(&[]);
        // What the resolver read of the file, which the gate takes its DT_SONAME from.
        let info = resolver::parse_elf_info(&std::fs::read(&real).unwrap()).unwrap();
        let object = resolver::Object {
            info,
            ..read_object(None, &[], &[])
        };
        res.objects.insert(real.clone(), object);
        res.libs = vec![lib("/opt/app/libcompat.so.1")];
        assert!(deny(&res, "libcompat.so.1"));
        // Named by its development link: its DT_SONAME ships as the soname link.
        res.libs = vec![lib("libz.so")];
        assert!(deny(&res, "libz.so.1"));
        assert!(check_lib_policy(
            &res,
            &[],
            &[],
            LibPolicy {
                require: &["libz.so.1".into()],
                deny: &[]
            }
        )
        .is_ok());
        // A second object asks for the same file by another name: `libs` keeps one.
        res.libs = vec![lib("libz.so.1")];
        res.edges = vec![resolver::DepEdge {
            from: tmp.path().join("app"),
            soname: "libcompress.so.9".into(),
            to: Some(real.clone()),
            ..Default::default()
        }];
        assert!(deny(&res, "libcompress.so.9"));
        // An edge that did not resolve ships nothing.
        res.edges[0].to = None;
        assert!(!deny(&res, "libcompress.so.9"));
    }

    #[test]
    fn a_link_to_a_program_of_another_name_names_the_entrypoint_that_runs_it() {
        // TASK-564: `/usr/bin/id` to busybox. Copied, the image has no `/usr/bin/id`, so the
        // fix keeps the link as well.
        let (named, real) = (Path::new("/usr/bin/id"), Path::new("/bin/busybox"));
        let copied = linked_name_warning(named, real, KeepLink::Free, true).expect("a warning");
        assert!(
            copied.starts_with("/usr/bin/id is a link to /bin/busybox, and the image runs"),
            "{copied}"
        );
        assert!(
            copied.contains("add `--symlinks copy-unsafe --entrypoint /usr/bin/id`"),
            "{copied}"
        );
        let kept = linked_name_warning(named, real, KeepLink::Kept, true).expect("a warning");
        assert!(kept.contains("add `--entrypoint /usr/bin/id`"), "{kept}");
        // TASK-586: the 3.0 default is in every form of the warning.
        let next = " In 3.0, the default entrypoint becomes /usr/bin/id.";
        assert!(copied.ends_with(next) && kept.ends_with(next), "{kept}");
        // TASK-615: `--no-build` builds no image, so the warning names none it runs.
        let staged = linked_name_warning(named, real, KeepLink::Free, false).expect("a warning");
        assert!(
            staged.starts_with("/usr/bin/id is a link to /bin/busybox, and the staged entrypoint"),
            "{staged}"
        );
        let fix = "keep the link with `--symlinks copy-unsafe` and make /usr/bin/id the entrypoint";
        assert!(staged.contains(fix), "{staged}");
        assert!(!staged.contains("the image runs"), "{staged}");
        assert!(staged.ends_with(next), "{staged}");
        // A versioned name and the real path itself act the same under either name.
        for (link, to) in [
            ("python3", "python3.13"),
            ("python", "python3"),
            ("clang", "clang-18"),
        ] {
            let (link, to) = (
                Path::new("/usr/bin").join(link),
                Path::new("/usr/bin").join(to),
            );
            assert_eq!(
                linked_name_warning(&link, &to, KeepLink::Free, true),
                None,
                "{link:?}"
            );
        }
        assert_eq!(linked_name_warning(real, real, KeepLink::Free, true), None);
        // A name the real one only starts with is another program, such as ccache's `cc`.
        let cc = Path::new("/usr/lib/ccache/cc");
        assert!(
            linked_name_warning(cc, Path::new("/usr/bin/ccache"), KeepLink::Kept, true).is_some()
        );
        // A name from the file system is escaped, as every printed path is.
        let odd =
            linked_name_warning(Path::new("/bin/\x1b[2Jx"), real, KeepLink::Free, true).unwrap();
        assert!(!odd.contains('\x1b'), "{odd}");
        // TASK-587: the fix is one shell word, so a path with a space pastes.
        let spaced =
            linked_name_warning(Path::new("/my apps/id"), real, KeepLink::Kept, true).unwrap();
        assert!(
            spaced.contains("add `--entrypoint '/my apps/id'`"),
            "{spaced}"
        );
    }

    #[test]
    fn a_name_that_cannot_be_pasted_gets_the_fix_in_words_and_no_command() {
        // TASK-615 gate: `printable` leaves `;`, `$(` and spaces live, so a lossy or
        // line-breaking name in command form would run a command when pasted.
        use std::os::unix::ffi::OsStrExt;
        let real = Path::new("/bin/busybox");
        let lossy = Path::new(std::ffi::OsStr::from_bytes(b"/srv/x;touch PWNED;\xff/id"));
        let broken = Path::new("/srv/x;$(touch PWNED)\n/id");
        // fish reads `\'` inside single quotes as a quote, so POSIX quoting of a backslash
        // ends the word early there and runs the rest.
        let fish = Path::new(r"/srv/a\';touch /tmp/PWNED;#/id");
        // The name's own backticks would pair with the message's and forge a span.
        let ticked = Path::new("/srv/a`;touch PWNED;`/id");
        // PowerShell, nushell and elvish do not read `'\''` as POSIX does, and tcsh expands
        // `!!` inside single quotes.
        let quoted = Path::new("/srv/';touch /tmp/PWNED;'/id");
        let banged = Path::new("/srv/a!!b/id");
        let dquoted = Path::new("/srv/\"x\"/id");
        for named in [lossy, broken, fish, ticked, quoted, banged, dquoted] {
            for (keep, builds_image) in [
                (KeepLink::Free, true),
                (KeepLink::Taken("--add-file"), true),
                (KeepLink::Kept, true),
                (KeepLink::Free, false),
                (KeepLink::Kept, false),
            ] {
                let w = linked_name_warning(named, real, keep, builds_image).unwrap();
                // Backticks only ever hold a flag, never a path.
                let spans: Vec<&str> = w.split('`').skip(1).step_by(2).collect();
                assert!(spans.iter().all(|s| *s == "--symlinks copy-unsafe"), "{w}");
                assert!(!w.contains("--entrypoint /"), "{w}");
                assert!(!w.contains("--entrypoint '"), "{w}");
                let no_command = "characters that cannot be pasted safely, so no command is given";
                assert!(w.contains(no_command), "{w}");
                assert!(!w.contains('\n'), "{w}");
                // An entrypoint is text, so a path that is not UTF-8 must get a UTF-8 path first.
                assert_eq!(
                    w.contains("give the link a UTF-8 path"),
                    named == lossy,
                    "{w}"
                );
            }
        }
        // The whole message for one refused name, so no new span can slip in.
        assert_eq!(
            linked_name_warning(quoted, real, KeepLink::Free, false).unwrap(),
            "/srv/\\';touch /tmp/PWNED;\\'/id is a link to /bin/busybox, and the staged entrypoint \
             is /bin/busybox. A program that acts on the name it runs as, such as busybox, runs as \
             busybox when that is the entrypoint. To run it as id, keep the link with \
             `--symlinks copy-unsafe` and make the link the entrypoint of the image you build \
             from this tree. An --entrypoint flag stops this warning. The link's path holds \
             characters that cannot be pasted safely, so no command is given. In 3.0, the default \
             entrypoint becomes /srv/\\';touch /tmp/PWNED;\\'/id."
        );
        // The notice on standard error is escaped the same way, and holds no command.
        assert_eq!(
            linked_name_deprecation(ticked, Path::new("/bin/busy\nbox"), true),
            "the default entrypoint /bin/busy\\nbox for /srv/a\\u{60};touch PWNED;\\u{60}/id, a link \
             to it, is deprecated, and 3.0 will make /srv/a\\u{60};touch PWNED;\\u{60}/id the \
             default. To keep /bin/busy\\nbox, set --entrypoint to it"
        );
        // A backtick in the real path cannot forge a span either.
        let w = linked_name_warning(
            Path::new("/usr/bin/id"),
            Path::new("/opt/`x`/busybox"),
            KeepLink::Kept,
            true,
        )
        .unwrap();
        let spans: Vec<&str> = w.split('`').skip(1).step_by(2).collect();
        assert_eq!(spans, ["--entrypoint /usr/bin/id"], "{w}");
        // A name that pastes keeps its command, quoted so its space is part of the word.
        let w = linked_name_warning(Path::new("/my apps/id"), real, KeepLink::Kept, true).unwrap();
        assert!(w.contains("add `--entrypoint '/my apps/id'`."), "{w}");
        let w = linked_name_warning(Path::new("/my apps/id"), real, KeepLink::Kept, false).unwrap();
        // The entrypoint goes into an image config, not a shell, so the prose names the path
        // escaped, and only the command span holds the shell word.
        assert!(
            w.contains("make /my apps/id the entrypoint of the image"),
            "{w}"
        );
        assert!(
            w.contains("`--entrypoint '/my apps/id'` stops this warning."),
            "{w}"
        );
    }

    #[test]
    fn shell_word_gives_a_word_only_for_an_allowlisted_path() {
        use std::os::unix::ffi::OsStrExt;
        // TASK-615: a word only for ASCII letters, digits, space and `/ . _ + -`. Every other
        // character, of any shell's syntax or not ASCII, gives none, so the fix comes in words.
        for b in 0u8..128 {
            let c = char::from(b);
            let allowed = c.is_ascii_alphanumeric() || " /._+-".contains(c);
            let path = format!("/srv/a{c}b/id");
            assert_eq!(shell_word(Path::new(&path)).is_some(), allowed, "{path:?}");
        }
        let non_ascii = [
            "\u{2018}", "\u{2019}", "\u{201a}", "\u{201b}", "\u{201c}", "\u{201d}", "\u{201e}",
            "\u{fffd}", "é", "\u{202e}",
        ];
        for c in non_ascii {
            let path = format!("/srv/a{c}b/id");
            assert_eq!(shell_word(Path::new(&path)), None, "{path:?}");
        }
        let lossy = Path::new(std::ffi::OsStr::from_bytes(b"/a b\xffc"));
        assert_eq!(shell_word(lossy), None);
        // Plain stays bare; a space, a `+` or a `...` (nushell expands it) takes quotes.
        let word = |p: &str| shell_word(Path::new(p));
        assert_eq!(
            word("/usr/local/bin/id").as_deref(),
            Some("/usr/local/bin/id")
        );
        assert_eq!(word("/my apps/id").as_deref(), Some("'/my apps/id'"));
        assert_eq!(word("/srv/.../id").as_deref(), Some("'/srv/.../id'"));
        assert_eq!(word("/opt/g++/id").as_deref(), Some("'/opt/g++/id'"));
        assert_eq!(word("/a/../b-c_d.e").as_deref(), Some("/a/../b-c_d.e"));
    }

    #[test]
    fn shell_pair_is_one_word_or_none() {
        let pair = |src: &str, dst: &str| shell_pair(Path::new(src), Path::new(dst));
        assert_eq!(pair("/r/a.so", "/a.so").as_deref(), Some("/r/a.so:/a.so"));
        // The quotes go around both, as PowerShell reads `'/a b':/c` as two words.
        assert_eq!(pair("/r b/a", "/a").as_deref(), Some("'/r b/a:/a'"));
        assert_eq!(pair("/r/a", "/a+").as_deref(), Some("'/r/a:/a+'"));
        for bad in ["/a;b", "/$(b)", "/`b`", "/a'b", "/a:b", "/a\nb"] {
            assert_eq!(pair(bad, "/a"), None, "{bad}");
            assert_eq!(pair("/a", bad), None, "{bad}");
        }
    }

    #[test]
    fn init_wraps_the_entrypoint_with_tini() {
        assert_eq!(
            init_entrypoint("/tini", vec!["/app".into(), "--serve".into()]),
            vec!["/tini", "--", "/app", "--serve"]
        );
    }

    #[test]
    fn upx_with_an_sbom_or_a_scan_is_deprecated() {
        // TASK-387 (F301, decision-079): warned now, refused in 3.0.
        let sbom = || {
            Some(crate::supplychain::SbomRequest {
                path: "sbom.json".into(),
                default_path: true,
                format: crate::supplychain::SbomFormat::CyclonedxJson,
            })
        };
        let scan = || Some(crate::supplychain::ScanRequest::default());
        for (upx, sbom, scan, warned) in [
            (true, sbom(), None, true),
            (true, None, scan(), true),
            (true, None, None, false),
            (false, sbom(), scan(), false),
        ] {
            let opts = PackOptions {
                upx,
                sbom,
                scan,
                ..Default::default()
            };
            let line = super::upx_supplychain_deprecation(&opts);
            assert_eq!(line.is_some(), warned, "upx {upx}");
            assert!(line.is_none_or(|l| l.contains("3.0 will refuse it")));
        }
    }

    // Copy the host's loader and libraries for `bin` to the same paths in `root`.
    pub(super) fn mirror_libraries(bin: &Path, root: &Path) {
        let mirror = |path: &Path| {
            let at = root.join(path.strip_prefix("/").unwrap());
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::copy(path, &at).unwrap();
        };
        let resolution = resolver::resolve(bin, &Sysroot::new("/")).unwrap();
        let interp = resolution.interpreter.as_ref().expect("a dynamic program");
        mirror(Path::new(&interp.image_path));
        for lib in &resolution.libs {
            mirror(&lib.path);
            let soname = lib.path.with_file_name(&lib.soname);
            if soname != lib.path && soname.exists() {
                mirror(&soname);
            }
        }
    }

    pub(super) fn fetched_by(ecosystem: crate::fetch::Ecosystem) -> crate::fetch::PackedSource {
        crate::fetch::PackedSource {
            image_path: "/usr/local/bin/tool".into(),
            size: 2_200_001,
            platform: None,
            report: crate::fetch::SourceReport {
                ecosystem,
                spec: String::new(),
                name: String::new(),
                version: String::new(),
                asset: None,
                asset_member: None,
                digest: None,
                builder: String::new(),
                verified: vec![],
                signer: None,
                cgo: None,
                confinement: None,
            },
            fetch_ms: 0,
        }
    }

    // How a program finds `libfoo.so`: its linker flags, the name that it needs, and an
    // `--include` in place of a needed name.
    struct Finds {
        flags: &'static [&'static str],
        needed: &'static str,
        include: Option<&'static str>,
        musl_too: bool,
    }

    const FINDS: [Finds; 7] = [
        Finds {
            flags: &["-Wl,--enable-new-dtags,-rpath,$ORIGIN/../lib"],
            needed: "libfoo.so",
            include: None,
            musl_too: true,
        },
        Finds {
            flags: &["-Wl,--disable-new-dtags,-rpath,$ORIGIN/../lib"],
            needed: "libfoo.so",
            include: None,
            musl_too: true,
        },
        Finds {
            flags: &["-Wl,-rpath,$ORIGIN"],
            needed: "libfoo.so",
            include: None,
            musl_too: true,
        },
        // glibc's loader reads it from the working directory, and the resolver from the program's.
        Finds {
            flags: &["-Wl,-rpath,../lib"],
            needed: "libfoo.so",
            include: None,
            musl_too: false,
        },
        Finds {
            flags: &[],
            needed: "$ORIGIN/../lib/libfoo.so",
            include: None,
            musl_too: false,
        },
        Finds {
            flags: &[],
            needed: "../lib/libfoo.so",
            include: None,
            musl_too: true,
        },
        Finds {
            flags: &[],
            needed: "libfoo.so",
            include: Some("../lib/libfoo.so"),
            musl_too: true,
        },
    ];

    // `$ORIGIN/../lib` of a program in a directory under `$TMPDIR` is `$TMPDIR/lib`, which every
    // local user can write with the default `$TMPDIR`, `/tmp`. Each case first packs the same file
    // by its path, which finds the planted library, so the case can fail.
    #[test]
    fn a_fetched_program_finds_no_library_through_its_temporary_directory() {
        fetched_programs_with_planted_libraries("cc", false);
    }

    #[test]
    fn a_fetched_musl_program_finds_no_library_through_its_temporary_directory() {
        fetched_programs_with_planted_libraries("musl-gcc", true);
    }

    // Up to 2.6.5 `pack go` read a relative --include from the directory of the build, and 2.x still
    // does. Only the named file comes from there: a library that an ELF names is still looked for
    // from the program's place in the image.
    #[test]
    fn a_relative_include_of_a_go_program_is_read_beside_the_build() {
        relative_includes_of_a_go_program("cc");
    }

    #[test]
    fn a_relative_include_of_a_musl_go_program_is_read_beside_the_build() {
        relative_includes_of_a_go_program("musl-gcc");
    }

    // A program at its place in a `$TMPDIR` of `temp`, as `pack go` builds it, with libraries that
    // someone put beside its directory. Returns the roots to pack against.
    fn plant_libraries_to_include(compiler: &str, temp: &Path) -> [Root; 2] {
        let root = temp.with_file_name("root");
        for dir in ["scratchsmith-x/bin", "lib", "link"] {
            std::fs::create_dir_all(temp.join(dir)).unwrap();
        }
        let at = |name: &str| temp.join(name).to_str().unwrap().to_owned();
        let cc = |code: &str, args: &[&str], out: &str| {
            std::fs::write(at("m.c"), code).unwrap();
            let mut cc = std::process::Command::new(compiler);
            let built = cc.args([&at("m.c"), "-o", &at(out)]).args(args);
            let built = built.output().unwrap();
            assert!(built.status.success(), "{built:?}");
        };
        let shared = ["-shared", "-fPIC"];
        cc("int foo(void) { return 0; }", &shared, "lib/libfoo.so");
        cc("int bar(void) { return 0; }", &shared, "lib/libbar.so");
        std::os::unix::fs::symlink("lib", temp.join("liblink")).unwrap();
        // A DT_NEEDED without the directory.
        let bar = ["-L", &at("lib"), "-Wl,--no-as-needed", "-lbar"];
        let needs_bar = [&shared[..], &bar].concat();
        cc("int inherits;", &needs_bar, "lib/libinherits.so");
        let own = [&needs_bar[..], &["-Wl,-rpath,$ORIGIN"]].concat();
        cc("int own;", &own, "lib/libown.so");
        // A library that the program includes inherits its RPATH.
        let main = "int main(void) { return 0; }";
        let rpath = "-Wl,--disable-new-dtags,-rpath,$ORIGIN/../../lib";
        cc(main, &[rpath], "scratchsmith-x/bin/tool");
        let soname = [&shared[..], &["-Wl,-soname,../../lib/libfoo.so"]].concat();
        cc("int foo(void) { return 0; }", &soname, "link/libfoo.so");
        let needs_foo = ["-Wl,--no-as-needed", &at("link/libfoo.so")];
        cc(main, &needs_foo, "scratchsmith-x/bin/needs");

        mirror_libraries(&temp.join("scratchsmith-x/bin/tool"), &root);
        for dir in ["usr/local/bin", "usr/lib"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        // At the place in the image that `../../lib` leads to.
        let there = "../root/usr/lib/libthere.so";
        cc("int foo(void) { return 1; }", &shared, there);
        let host = root.join("usr/lib/libhost.so");
        std::os::unix::fs::symlink(temp.join("lib/libfoo.so"), host).unwrap();
        [Root::default(), Root::new(root)]
    }

    fn relative_includes_of_a_go_program(compiler: &str) {
        let version = std::process::Command::new(compiler)
            .arg("--version")
            .output();
        required!(version.ok(), "no cc or no musl-gcc");
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let temp = base.join("temp");
        let sysroots = plant_libraries_to_include(compiler, &temp);
        for (n, sysroot) in sysroots.into_iter().enumerate() {
            let packed = |program: &str, include: &str, source| {
                let opts = PackOptions {
                    sysroot: sysroot.clone(),
                    includes: vec![include.to_owned()],
                    source,
                    ..PackOptions::default()
                };
                let program = temp.join("scratchsmith-x/bin").join(program);
                let out = tempfile::tempdir_in(&base).unwrap();
                let result = pack(&program, &opts, Sink::Rootfs(out.path().into()));
                let staged = crate::walk(out.path()).into_iter().flatten();
                let mut staged: Vec<_> = staged
                    .filter(|e| !e.file_type().is_dir())
                    .filter_map(|e| {
                        let name = e.path().strip_prefix(out.path()).ok()?.to_owned();
                        let ours = Path::new("/").join(name);
                        let same = std::fs::read(&ours).ok()? == std::fs::read(e.path()).ok()?;
                        (same && ours.starts_with(&base)).then_some(ours)
                    })
                    .collect();
                staged.sort();
                result.map(|_| staged).map_err(|e| format!("{e:#}"))
            };
            let go = || Some(fetched_by(Ecosystem::Go));
            let lib = |name: &str| temp.join("lib").join(name);
            assert_eq!(
                packed("tool", "../../lib/libfoo.so", go()),
                Ok(vec![lib("libfoo.so")]),
                "{n}"
            );
            // The program can open the library by the path that names it, directory link included.
            let linked = temp.join("liblink/libfoo.so");
            assert_eq!(
                packed("tool", "../../liblink/libfoo.so", go()),
                Ok(vec![lib("libfoo.so"), linked]),
                "{n}"
            );
            // Its own search path is that of the same file by its absolute path.
            assert_eq!(
                packed("tool", "../../lib/libown.so", go()),
                Ok(vec![lib("libbar.so"), lib("libown.so")]),
                "{n}"
            );
            // The program itself ships in any case.
            for &ecosystem in Ecosystem::ALL {
                let source = Some(fetched_by(ecosystem));
                assert_eq!(packed("tool", "./tool", source), Ok(vec![]), "{n}");
            }
            let again = packed("tool", "../bin/../bin/tool", go());
            assert_eq!(again, Ok(vec![]), "{n}");
            // One path has one meaning. No file there is no file, also when the image's place has
            // one, as the host has `/usr/bin/env`.
            let err = packed("tool", "../../bin/env", go()).unwrap_err();
            assert!(err.contains("unresolved dependencies"), "{n}: {err}");
            let err = packed("tool", "../../lib/libthere.so", go()).unwrap_err();
            let read = format!("(read as \"{}\")", lib("libthere.so").display());
            assert!(err.contains(&read), "{n}: {err}");
            let opts = PackOptions {
                sysroot: sysroot.clone(),
                source: go(),
                ..PackOptions::default()
            };
            let program = temp.join("scratchsmith-x/bin/tool");
            let (start, _) = read_binary(&program, &program, &opts).unwrap();
            let there = ["../../lib/libthere.so".to_owned()];
            let walked = resolver::resolve_start(&start, &opts.sysroot(), &there).unwrap();
            let hint = walked
                .hints
                .iter()
                .map(|hint| &**hint)
                .collect::<Vec<_>>()
                .join(" ");
            assert!(hint.contains("Write an absolute path"), "{n}: {hint}");
            assert_eq!(hint.contains("in the --sysroot root"), n == 1, "{hint}");
            if n == 1 {
                let github = Some(fetched_by(Ecosystem::Github));
                packed("tool", "../../lib/libthere.so", github).unwrap();
                // From outside the root the path is a host path, also when it leads into the root. But a
                // link in the root takes it to no host file (TASK-955).
                let inside = |name: &str| base.join("root/usr/lib").join(name);
                assert_eq!(
                    packed("tool", "../../../root/usr/lib/libthere.so", go()),
                    Ok(vec![inside("libthere.so")])
                );
                let err = packed("tool", "../../../root/usr/lib/libhost.so", go()).unwrap_err();
                assert!(err.contains("it is not in the --sysroot root"), "{err}");
            }
            for (program, include, missing) in [
                ("tool", "../../lib/libinherits.so", "libbar.so"),
                ("needs", "../../lib/libfoo.so", "../../lib/libfoo.so"),
            ] {
                packed(program, include, None).expect("the plant does not work");
                let err = packed(program, include, go()).expect_err(include);
                assert!(err.contains("unresolved dependencies"), "{n}: {err}");
                assert!(err.contains(missing), "{n}: {err}");
            }
        }
    }

    fn fetched_programs_with_planted_libraries(compiler: &str, musl: bool) {
        let version = std::process::Command::new(compiler)
            .arg("--version")
            .output();
        required!(version.ok(), "no cc or no musl-gcc");
        let cc = |args: &[&str], out: &Path| {
            let mut cc = std::process::Command::new(compiler);
            let built = cc.args(args).arg("-o").arg(out).output().unwrap();
            assert!(built.status.success(), "{built:?}");
        };
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let (src, lib_src) = (base.join("m.c"), base.join("foo.c"));
        std::fs::write(&lib_src, "int foo(void) { return 0; }\n").unwrap();
        for (i, finds) in FINDS.iter().filter(|f| f.musl_too || !musl).enumerate() {
            let base = base.join(i.to_string());
            let program = base.join("scratchsmith-x/tool");
            let link = base.join("link/libfoo.so");
            for dir in ["scratchsmith-x", "link", "lib"] {
                std::fs::create_dir_all(base.join(dir)).unwrap();
            }
            let shared = |soname: &str, src: &Path, out: &Path| {
                let soname = format!("-Wl,-soname,{soname}");
                cc(&["-shared", "-fPIC", &soname, src.to_str().unwrap()], out);
            };
            shared(finds.needed, &lib_src, &link);
            let planted = base.join("lib/libfoo.so");
            shared("libfoo.so", &lib_src, &planted);
            std::fs::copy(&planted, program.with_file_name("libfoo.so")).unwrap();
            let (call, linked) = match finds.include {
                Some(_) => ("", None),
                None => ("int foo(void);\n#define CALL foo()\n", link.to_str()),
            };
            let main = format!(
                "{call}#ifndef CALL\n#define CALL 0\n#endif\nint main(void) {{ return CALL; }}\n"
            );
            std::fs::write(&src, main).unwrap();
            let args = [src.to_str().unwrap()].into_iter().chain(linked);
            let args: Vec<_> = args.chain(finds.flags.iter().copied()).collect();
            cc(&args, &program);

            let root = base.join("root");
            // With no library of its own, so the host has every library that it needs.
            let plain = base.join("plain");
            std::fs::write(&src, "int main(void) { return 0; }\n").unwrap();
            cc(&[src.to_str().unwrap()], &plain);
            mirror_libraries(&plain, &root);
            let sysroots = [Root::default(), Root::new(root.clone())];
            for (n, sysroot) in sysroots.into_iter().enumerate() {
                let opts = |source| PackOptions {
                    sysroot: sysroot.clone(),
                    includes: finds.include.iter().map(ToString::to_string).collect(),
                    source,
                    ..PackOptions::default()
                };
                let what = format!("{:?} {} {n}", finds.flags, finds.needed);
                let out = base.join(format!("by-path-{n}"));
                pack(&program, &opts(None), Sink::Rootfs(out))
                    .unwrap_or_else(|e| panic!("the plant does not work: {what}: {e:#}"));
                // `a_relative_include_of_a_go_program_is_read_beside_the_build` has the other case.
                let go_include = |e: &&_| finds.include.is_some() && **e == Ecosystem::Go;
                for &ecosystem in Ecosystem::ALL.iter().filter(|e| !go_include(e)) {
                    let out = base.join(format!("{n}-{ecosystem:?}"));
                    let opts = opts(Some(fetched_by(ecosystem)));
                    let result = pack(&program, &opts, Sink::Rootfs(out));
                    let err = format!("{:#}", result.expect_err(&what));
                    assert!(err.contains("unresolved dependencies"), "{what}: {err}");
                    assert!(err.contains("libfoo.so"), "{what}: {err}");
                    assert!(!err.contains("scratchsmith-x"), "{what}: {err}");
                }
            }

            // The library at the place that the image's loader reads: found, and not the planted one.
            let at = if finds.flags == ["-Wl,-rpath,$ORIGIN"] {
                "usr/local/bin/libfoo.so"
            } else {
                "usr/local/lib/libfoo.so"
            };
            std::fs::create_dir_all(root.join("usr/local/bin")).unwrap();
            std::fs::create_dir_all(root.join("usr/local/lib")).unwrap();
            let ours = b"int foo(void) { return 0; }\nint ours;\n";
            std::fs::write(&src, ours).unwrap();
            shared("libfoo.so", &src, &root.join(at));
            let opts = PackOptions {
                sysroot: Root::new(root.clone()),
                includes: finds.include.iter().map(ToString::to_string).collect(),
                source: Some(fetched_by(Ecosystem::Github)),
                ..PackOptions::default()
            };
            let out = base.join("found");
            pack(&program, &opts, Sink::Rootfs(out.clone())).unwrap();
            let read = |path: PathBuf| std::fs::read(path).unwrap();
            assert!(read(out.join(at)) == read(root.join(at)), "{at}");
            let staged: Vec<_> = crate::walk(&out).into_iter().flatten().collect();
            let planted = read(planted);
            for file in staged.iter().filter(|e| e.file_type().is_file()) {
                assert!(read(file.path().to_path_buf()) != planted, "{file:?}");
            }
        }
    }

    // TASK-563. A pack holds its `--sysroot` root: each `open_in` and `lstat_in` in the root
    // starts from that one fd, so none of them looks the root's path up again during the pack.
    #[test]
    fn a_sysroot_pack_opens_its_root_once() {
        let bin = required!(glibc_id(), NO_GLIBC_ID);
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let root = base.join("root");
        mirror_libraries(bin, &root);
        let opts = PackOptions {
            sysroot: Root::new(root.clone()),
            ..Default::default()
        };
        let opens = || crate::resolver::ROOT_OPENS.with(std::cell::Cell::get);
        let before = opens();
        pack(bin, &opts, Sink::Rootfs(base.join("out"))).unwrap();
        assert_eq!(opens(), before, "the root was opened again by its path");
    }

    // TASK-563. A `--sysroot` binary is read inside the root, also when its directory is
    // swapped for a host link after `locate` found it.
    #[test]
    fn a_sysroot_binary_dir_swapped_after_locate_reads_no_host_byte() {
        let id = required!(glibc_id(), NO_GLIBC_ID);
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let root = base.join("root");
        std::fs::create_dir_all(root.join("app")).unwrap();
        std::fs::copy(id, root.join("app/exe")).unwrap();
        std::fs::create_dir_all(base.join("host")).unwrap();
        std::fs::write(base.join("host/exe"), b"HOST SECRET").unwrap();
        let opts = PackOptions {
            sysroot: Root::new(root.clone()),
            ..Default::default()
        };
        let dest = base.join("dest");
        let result = swapped_after_locate(root.join("app"), base.join("host"), || {
            build_rootfs(&root.join("app/exe"), &dest, &opts, true).map(drop)
        });
        assert_not_found(&result.unwrap_err());
    }

    // A pack of a copy of `id` with another copy as an --add-binary file, where `change` runs on
    // each right after its read. Returns the result, the copies' directory and the rootfs. A
    // `<name>.new` that needs glibc 2.99 sits beside each, for `change` to put in its place.
    fn packed_with_change_after_read(
        id: &Path,
        base: &Path,
        opts: PackOptions,
        change: fn(&Path),
    ) -> (Result<PackReport>, PathBuf) {
        let newer = glibc::tests::id_needing_glibc_2_99(id);
        for name in ["app", "tool"] {
            std::fs::copy(id, base.join(name)).unwrap();
            let new = base.join(name).with_extension("new");
            std::fs::copy(id, &new).unwrap();
            std::fs::write(&new, &newer).unwrap();
        }
        let opts = PackOptions {
            add_binaries: vec![AddFile {
                src: base.join("tool"),
                dst: "/usr/local/bin/tool".into(),
                bare: false,
            }],
            ..opts
        };
        let out = base.join("out");
        AFTER_READ.with(|hook| hook.set(Some(change)));
        let result = pack(&base.join("app"), &opts, Sink::Rootfs(out.clone()));
        AFTER_READ.with(|hook| hook.set(None));
        (result, out)
    }

    fn replace_with_newer(path: &Path) {
        std::fs::rename(path.with_extension("new"), path).unwrap();
    }

    fn link_to_newer(path: &Path) {
        std::fs::remove_file(path).unwrap();
        std::os::unix::fs::symlink(path.with_extension("new"), path).unwrap();
    }

    // TASK-614. The binary and an --add-binary file are read once. A file or a link put at the
    // path after that read changes no check, no path in the image and no staged byte.
    #[test]
    fn a_binary_replaced_after_its_read_ships_as_read() {
        let id = required!(glibc_id(), NO_GLIBC_ID);
        let original = std::fs::read(id).unwrap();
        for change in [replace_with_newer, link_to_newer] {
            let tmp = tempfile::tempdir().unwrap();
            let base = std::fs::canonicalize(tmp.path()).unwrap();
            let (result, out) =
                packed_with_change_after_read(id, &base, PackOptions::default(), change);
            let report = result.unwrap();
            let app = base.join("app");
            assert!(std::fs::read(&app).unwrap() != original, "no change");
            assert_eq!(report.entrypoint, app.display().to_string());
            for image in [app.as_path(), Path::new("/usr/local/bin/tool")] {
                let staged = std::fs::read(out.join(image.strip_prefix("/").unwrap())).unwrap();
                assert!(
                    staged == original,
                    "{image:?} is not the file that was read"
                );
            }
            let newer = report.warnings.iter().find(|w| w.contains("GLIBC_2.99"));
            assert_eq!(newer, None, "the versions of another file were judged");
        }
    }

    fn remove(path: &Path) {
        std::fs::remove_file(path).unwrap();
    }

    // TASK-614. With nothing left at either path, the walk of each file's libraries, the checks
    // and the copy have only the one read to go by.
    #[test]
    fn a_binary_removed_after_its_read_ships_as_read() {
        let id = required!(glibc_id(), NO_GLIBC_ID);
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let (result, out) =
            packed_with_change_after_read(id, &base, PackOptions::default(), remove);
        result.unwrap();
        let original = std::fs::read(id).unwrap();
        for image in [base.join("app"), "/usr/local/bin/tool".into()] {
            let staged = std::fs::read(out.join(image.strip_prefix("/").unwrap())).unwrap();
            assert!(staged == original, "{image:?}");
        }
    }

    // A program from a source is walked at its place in the image, and its copy is still of the one
    // read of the temporary file: past the cap on held files, a replaced one is refused.
    #[test]
    fn a_fetched_binary_replaced_after_its_read_never_ships() {
        let id = required!(glibc_id(), NO_GLIBC_ID);
        for (cap, replaced) in [(None, true), (Some(0), true), (Some(0), false)] {
            let tmp = tempfile::tempdir().unwrap();
            let base = std::fs::canonicalize(tmp.path()).unwrap();
            let app = base.join("app");
            std::fs::copy(id, &app).unwrap();
            std::fs::copy("/bin/sh", base.join("app.new")).unwrap();
            let opts = PackOptions {
                source: Some(fetched_by(crate::fetch::Ecosystem::Github)),
                ..PackOptions::default()
            };
            let out = base.join("out");
            resolver::PIN_CAP.with(|c| c.set(cap));
            AFTER_READ.with(|hook| hook.set(replaced.then_some(replace_with_newer as fn(&Path))));
            let result = pack(&app, &opts, Sink::Rootfs(out.clone()));
            AFTER_READ.with(|hook| hook.set(None));
            resolver::PIN_CAP.with(|c| c.set(None));
            if cap.is_some() && replaced {
                let err = format!("{:#}", result.unwrap_err());
                assert!(err.contains("app changed while"), "{err}");
                continue;
            }
            result.unwrap();
            let staged = std::fs::read(out.join("usr/local/bin/tool")).unwrap();
            assert!(staged == std::fs::read(id).unwrap());
        }
    }

    #[test]
    fn a_missing_library_of_a_fetched_program_says_where_libraries_come_from() {
        use crate::fetch::Ecosystem;
        for (ecosystem, sysroot, said) in [
            (
                Ecosystem::Go,
                "/",
                "the Go build. Its libraries come from this host, where",
            ),
            (
                Ecosystem::Github,
                "/sr",
                "the release. Its libraries come from the --sysroot root, where",
            ),
        ] {
            let note = only_the_program(&fetched_by(ecosystem), &Root::new(sysroot));
            assert_eq!(
                note,
                format!(
                    "only the program comes from {said} its `$ORIGIN` is /usr/local/bin, its \
                     directory in the image"
                )
            );
        }
    }

    // TASK-694. An --add-binary file is held open from its read to its copy, and no longer.
    #[test]
    fn an_added_file_is_closed_once_it_is_copied() {
        fn is_open(path: &Path) -> bool {
            let fds = std::fs::read_dir("/proc/self/fd").unwrap();
            fds.flatten()
                .any(|fd| std::fs::read_link(fd.path()).is_ok_and(|to| to == path))
        }
        // The descriptors are those of every test thread, so the hook needs this test's own path.
        thread_local! {
            static TOOL: std::cell::RefCell<PathBuf> = const { std::cell::RefCell::new(PathBuf::new()) };
        }
        let id = required!(glibc_id(), NO_GLIBC_ID);
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        TOOL.with(|tool| *tool.borrow_mut() = base.join("tool"));
        AFTER_COPY.with(|hook| {
            hook.set(Some(|dest| {
                assert!(dest.join("usr/local/bin/tool").is_file(), "not copied yet");
                assert!(!TOOL.with(|tool| is_open(&tool.borrow())), "still open");
                std::fs::write(dest.join("checked"), "").unwrap();
            }));
        });
        let (result, out) =
            packed_with_change_after_read(id, &base, PackOptions::default(), |path| {
                assert!(is_open(path), "{path:?} is not held after its read");
            });
        AFTER_COPY.with(|hook| hook.set(None));
        result.unwrap();
        assert!(out.join("checked").is_file(), "the hook did not run");
    }

    // TASK-614. As above for an added library in a musl image, whose walk also takes the program.
    #[test]
    fn a_library_added_to_a_musl_image_ships_as_read_when_removed_after() {
        let musl_gcc = |args: &[&str], out: &Path, src: &Path| {
            let mut cc = std::process::Command::new("musl-gcc");
            cc.args(args).arg("-o").arg(out).arg(src).output()
        };
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let (app, lib) = (base.join("app"), base.join("libadded.so"));
        let src = base.join("m.c");
        std::fs::write(&src, "int main(void){return 0;}\n").unwrap();
        let built = required!(musl_gcc(&[], &app, &src).ok(), "musl-gcc is not installed");
        assert!(built.status.success(), "{built:?}");
        let built = musl_gcc(&["-shared", "-fPIC"], &lib, &src).unwrap();
        assert!(built.status.success(), "{built:?}");
        let originals = [&app, &lib].map(|path| std::fs::read(path).unwrap());
        let opts = PackOptions {
            add_binaries: vec![AddFile {
                src: lib.clone(),
                dst: "/opt/libadded.so".into(),
                bare: false,
            }],
            ..PackOptions::default()
        };
        let out = base.join("out");
        AFTER_READ.with(|hook| hook.set(Some(remove)));
        let result = pack(&app, &opts, Sink::Rootfs(out.clone()));
        AFTER_READ.with(|hook| hook.set(None));
        assert_eq!(result.unwrap().libc, Some(Libc::Musl));
        let images = [app.strip_prefix("/").unwrap(), Path::new("opt/libadded.so")];
        for (image, original) in images.into_iter().zip(originals) {
            let staged = std::fs::read(out.join(image)).unwrap();
            assert!(staged == original, "{image:?}");
        }
    }

    // TASK-614. A write in place reaches the held file, so its copy is refused.
    #[test]
    fn a_binary_written_in_place_after_its_read_is_refused() {
        fn append(path: &Path) {
            use std::io::Write;
            let file = std::fs::OpenOptions::new().append(true).open(path);
            file.unwrap().write_all(b"more").unwrap();
        }
        // The added file alone, so its own copy is what refuses.
        fn append_to_tool(path: &Path) {
            if path.ends_with("tool") {
                append(path);
            }
        }
        let id = required!(glibc_id(), NO_GLIBC_ID);
        for (change, name) in [(append as fn(&Path), "app"), (append_to_tool, "tool")] {
            let tmp = tempfile::tempdir().unwrap();
            let base = std::fs::canonicalize(tmp.path()).unwrap();
            let (result, _) =
                packed_with_change_after_read(id, &base, PackOptions::default(), change);
            let err = format!("{:#}", result.expect_err(name));
            let said = format!("{} changed in place", base.join(name).display());
            assert!(err.contains(&said), "{err}");
        }
    }

    // TASK-614. Past the cap on held files the copy opens the path again, and must match the
    // digest of the read. An unchanged file still ships.
    #[test]
    fn a_binary_past_the_pin_cap_that_was_replaced_is_refused() {
        fn replace_tool(path: &Path) {
            if path.ends_with("tool") {
                replace_with_newer(path);
            }
        }
        let id = required!(glibc_id(), NO_GLIBC_ID);
        let cases: [(fn(&Path), _); 3] = [
            (|_| {}, None),
            (replace_with_newer, Some("app")),
            (replace_tool, Some("tool")),
        ];
        for (change, refused) in cases {
            let tmp = tempfile::tempdir().unwrap();
            let base = std::fs::canonicalize(tmp.path()).unwrap();
            resolver::PIN_CAP.with(|cap| cap.set(Some(0)));
            let (result, out) =
                packed_with_change_after_read(id, &base, PackOptions::default(), change);
            resolver::PIN_CAP.with(|cap| cap.set(None));
            let Some(name) = refused else {
                result.unwrap();
                continue;
            };
            let err = format!("{:#}", result.expect_err(name));
            let said = format!("{} changed while", base.join(name).display());
            assert!(err.contains(&said), "{err}");
            let image = match name {
                "app" => base.join("app"),
                _ => "/usr/local/bin/tool".into(),
            };
            let staged = out.join(image.strip_prefix("/").unwrap());
            assert!(
                !staged.exists(),
                "the refused copy of {name} was left in the tree"
            );
        }
    }
}
