//! Orchestrate a pack: resolve → stage → default-includes → assemble → load.
//! This is the glue behind `scratchsmith pack`.

use crate::display;
use crate::image::{self, ImageConfig};
use crate::packages::{self, Owners, Package, PackagesSelection};
use crate::report::{PackReport, Timings};
use crate::resolver::{self, Libc, Root, Sysroot};
use crate::stager::{self, AddFile, NssSelection, RuntimeExtras, SizeReport, StagedTree};
use crate::supplychain::{self, SbomRequest, ScanRequest, ScanSummary};
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// How long to let a smoke-run's entrypoint run before treating it as "started".
const SMOKE_TIMEOUT_SECS: u32 = 15;

// Generate the SBOM of the staged rootfs if requested, returning its path.
fn maybe_sbom(
    rootfs: &Path,
    sbom: Option<&SbomRequest>,
    source: Option<&crate::fetch::PackedSource>,
) -> Result<Option<PathBuf>> {
    match sbom {
        Some(req) => {
            let named = source.map(|s| (s.report.name.as_str(), s.report.version.as_str()));
            supplychain::generate_sbom(rootfs, req.format, &req.path, named)?;
            Ok(Some(req.path.clone()))
        }
        None => Ok(None),
    }
}

// Vulnerability-scan the staged rootfs with grype when requested. It scans the files even when
// `--sbom` wrote an SBOM, so the Go findings count only code the program links (see
// `run_grype`). A `fail_on` gate turns a finding at or above that severity into a hard error,
// before anything is delivered.
fn maybe_scan(rootfs: &Path, scan: Option<&ScanRequest>) -> Result<Option<ScanSummary>> {
    let Some(req) = scan else { return Ok(None) };
    let summary = supplychain::run_grype(rootfs)?;
    if let Some(threshold) = req.fail_on {
        let n = summary.at_or_above(threshold);
        if n > 0 {
            bail!(
                "vulnerability scan failed: {n} finding(s) at or above {threshold:?} \
                 (critical={}, high={}, medium={}, low={}, negligible={})",
                summary.critical,
                summary.high,
                summary.medium,
                summary.low,
                summary.negligible
            );
        }
    }
    Ok(Some(summary))
}

// The `--require` and `--deny` lists. Named fields, so a swap of the two gates shows at the call.
#[derive(Clone, Copy)]
struct LibPolicy<'a> {
    require: &'a [String],
    deny: &'a [String],
}

// Enforce the library allow/deny policy (`--require` / `--deny`) against everything that
// actually ships as a shared object: the resolved libraries, the loader, the staged NSS
// modules (which are copied in outside the dependency graph), and the shared libraries added
// with `--add-binary`. A library counts by every name it has in the image (TASK-336): each
// DT_NEEDED name that reached it, and the last part of one that holds a slash, its own
// DT_SONAME, and its real file name. The soname links that staging makes carry those names. A
// denied library present, or a required one absent, fails the pack.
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
    let mut present: std::collections::HashSet<String> = added.iter().cloned().collect();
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
        // The loader reads its own DT_SONAME only for the cache, but the image holds a link by
        // that name, and a library named by another link or path is still that library.
        if let Some(own) = object_of(resolution, &lib.path).and_then(|o| o.info.soname.as_deref()) {
            name(own);
        }
    }
    // `libs` keeps one name per real file. An edge keeps the name each object asked for.
    for edge in resolution.edges.iter().filter(|e| e.to.is_some()) {
        name(&edge.soname);
    }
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
    let denied: Vec<&str> = deny
        .iter()
        .map(String::as_str)
        .filter(|d| present.contains(*d))
        .collect();
    let missing: Vec<&str> = require
        .iter()
        .map(String::as_str)
        .filter(|r| !present.contains(*r))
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
    /// The loader's image path (`PT_INTERP`), or `None` for a static binary.
    interpreter: Option<String>,
    /// The C library behind `interpreter`.
    libc: Option<Libc>,
    /// The files staged so far that a package can own, as `(host path, image path)`.
    bundled: Vec<(PathBuf, PathBuf)>,
    clock: Clock,
}

/// The pack's stopwatch: when it began, and the time per phase so far. Every sink starts
/// with `build_rootfs`, so that is where the clock starts.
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
    since.elapsed().as_millis() as u64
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
    // A binary under `--sysroot` is found as the root sees it: a link in the root must not
    // lead to a host file (TASK-339). Every read below takes this real path.
    let real = match opts.sysroot.is_host() {
        true => binary.to_path_buf(),
        false => resolver::locate(opts.sysroot.path(), binary)?,
    };
    // The name the user typed, spelled in the root when it lies there, for the stager's
    // link back to the binary.
    let named = (!opts.sysroot.is_host()).then(|| {
        resolver::named_in(opts.sysroot.path(), binary).unwrap_or_else(|| binary.to_path_buf())
    });
    let binary = real.as_path();
    let root = opts.sysroot.path();
    #[cfg(test)]
    if let Some(swap) = tests::AFTER_LOCATE.with(std::cell::Cell::get) {
        swap(binary);
    }
    let info = resolver::read_elf_info_in(root, binary)?;
    if info.is_musl() {
        refuse_glibc_only_options(binary, opts)?;
    }
    refuse_upx_scan_gate_on_go(binary, opts)?;

    let mut warnings = opts.notes.clone();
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
    // TASK-387 (F301, decision-079): the SBOM and the scan read the compressed program, and
    // syft and grype may not see a Go program's modules in it. Deprecated; 3.0 refuses it.
    if let Some(line) = upx_supplychain_deprecation(opts) {
        eprintln!("warning: {line}");
    }

    if !opts.sysroot.is_host() {
        refuse_for_sysroot(binary, &info, opts.sysroot.path())?;
    }
    let strip = match opts.strip {
        true => Some(strip_program(
            binary,
            &info,
            !opts.sysroot.is_host(),
            tool_runs,
        )?),
        false => None,
    };
    let sysroot = opts.sysroot();
    let mut resolution = resolver::resolve_with_includes(binary, &sysroot, &opts.includes)?;
    let added_libs = add_binary_libs(binary, &info, &mut resolution, &opts.add_binaries, &sysroot)?;
    resolution.print_notes();
    if !resolution.missing.is_empty() {
        resolution.print_hints();
        bail!(
            "cannot pack: unresolved dependencies: {}",
            resolver::missing_for_display(&resolution.missing)
        );
    }
    // musl has no `GLIBC_` symbol versions, so there is nothing to compare.
    let will_not_start = match resolution.musl {
        None => glibc_version_warnings(binary, &opts.add_binaries, &resolution),
        Some(_) => Vec::new(),
    };
    warnings.extend(will_not_start.iter().cloned());
    clock.timings.resolve_ms = millis(clock.started);
    let staging = Instant::now();
    let (mut tree, default_includes) = stager::stage_with_includes(
        binary,
        &resolution,
        dest,
        stager::StageOptions {
            place: stager::Placement {
                symlinks: opts.symlinks,
                at: opts.source.as_ref().map(|s| s.image_path.as_path()),
                named: named.as_deref(),
            },
            nss: &opts.nss,
        },
    )?;
    tree.machine = Some(info.machine);
    if builds_image {
        warnings.extend(workdir_warnings(&resolution, dest, opts));
    }
    warnings.extend(default_includes.warnings);
    // TASK-564 (decision-104): the default entrypoint is the binary's real path, after links.
    // `--cmd` does not silence it: busybox, toybox and the uutils coreutils take an applet as
    // the first argument, GNU coreutils built as one binary does not, and pack cannot tell
    // which one it packed.
    if let (true, Some(named)) = (opts.image.entrypoint.is_empty(), &tree.named) {
        let fix = linked_name_warning(named, &tree.entrypoint, tree.named_linked, builds_image);
        warnings.extend(fix);
    }
    // Gate on the library policy over everything staged (resolved libs, the loader, the NSS
    // modules and the `--add-binary` libraries), so a denied library cannot slip in via the
    // default-includes or an added binary.
    check_lib_policy(
        &resolution,
        &default_includes.staged,
        &added_libs,
        LibPolicy {
            require: &opts.require,
            deny: &opts.deny,
        },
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
    let interpreter = resolution.interpreter_path();
    let libc = resolution.libc();
    let bundled = bundled_files(binary, &tree, &resolution, &default_includes.staged);
    clock.timings.stage_ms = millis(staging);
    Ok(StagedRootfs {
        tree,
        size: sizes,
        warnings,
        will_not_start,
        interpreter,
        libc,
        bundled,
        clock,
    })
}

// A DT_NEEDED name such as `lib/libx.so`: the resolver reads it from the object's directory, and
// the loader opens it from the working directory. Warn when the image has no file there. An
// `--include` name is left out, as the program can open that library by another path.
fn workdir_warnings(
    resolution: &resolver::Resolution,
    dest: &Path,
    opts: &PackOptions,
) -> Vec<String> {
    let workdir = Path::new("/").join(opts.image.workdir.as_deref().unwrap_or("/"));
    let added = |at: &Path| {
        let mut files = opts.add_files.iter().chain(&opts.add_binaries);
        files.any(|f| f.dst == at)
    };
    resolution
        .named_by_path()
        .map(|(edge, ..)| edge)
        .filter(|e| Path::new(&e.soname).is_relative() && !opts.includes.contains(&e.soname))
        .filter(|e| {
            let at = workdir.join(&e.soname);
            !stager::is_staged(dest, &at) && !added(&at)
        })
        .map(|e| {
            let from = resolution.image_path(&e.from);
            format!(
                "{} needs `{}`, a path that the loader opens from the working directory, and \
                 the image has no such file under {}. Set --workdir {}",
                display::printable(&from),
                display::escape_for_display(&e.soname),
                display::printable(&workdir),
                display::printable(from.parent().unwrap_or(Path::new("/"))),
            )
        })
        .collect()
}

// `--add-binary`: each added ELF is resolved on its own, a program by its own loader's rules and
// a library by the packed binary's libc (musl's `dlopen` rules in a musl image), with `$ORIGIN`
// naming the added file's own directory. Its libraries join the resolution. So a library both
// need stages once, and everything that reads the resolution
// covers the added ones too: ld.so.cache, `--deny`/`--require`, `--strip` and the package
// records. One image has one loader, so an ELF for another loader or machine is refused.
// Returns the names of each added shared library, for `--deny`/`--require`: the resolver keeps
// the added file itself out of `libs`, so the policy would not see it (TASK-385).
fn add_binary_libs(
    binary: &Path,
    main: &resolver::ElfInfo,
    resolution: &mut resolver::Resolution,
    added: &[AddFile],
    sysroot: &Sysroot,
) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for add in added {
        let shown = display::printable(&add.src);
        // Found as the root sees it, like the packed binary (TASK-331).
        let src = match sysroot.root().is_host() {
            true => add.src.clone(),
            false => resolver::locate(sysroot.root().path(), &add.src)
                .with_context(|| format!("--add-binary {shown}"))?,
        };
        #[cfg(test)]
        if let Some(swap) = tests::AFTER_LOCATE.with(std::cell::Cell::get) {
            swap(&src);
        }
        let info = resolver::read_elf_info_in(sysroot.root().path(), &src).map_err(|e| {
            // The hint only fits a file that was read and is not an ELF at all: a missing
            // path or a damaged ELF has its own fix.
            if is_readable_non_elf(sysroot.root().path(), &src) {
                e.context(format!(
                    "--add-binary {shown} is not an ELF file: add it with --add-file"
                ))
            } else {
                e.context(format!("--add-binary {shown}"))
            }
        })?;
        added_binary_fits(binary, main, &info, &shown)?;
        // Its real path, for `$ORIGIN`: `src` already is one under `--sysroot`.
        let real = match sysroot.root().is_host() {
            true => std::fs::canonicalize(&add.src)
                .with_context(|| format!("--add-binary {shown}: resolving its real path"))?,
            false => src.clone(),
        };
        origin_fits(&info, add, &real, &shown)?;
        // A library names no loader, so it loads through the packed binary's: in a musl image
        // its dependencies follow musl's rules, as the program that dlopen's it sees them
        // (decision-045, Option A). Anything else resolves by its own PT_INTERP.
        let theirs = if main.is_musl() && info.interpreter.is_none() {
            resolver::resolve_musl_library(&src, binary, sysroot)
        } else {
            resolver::resolve(&src, sysroot)
        }
        .with_context(|| format!("--add-binary {shown}"))?;
        added_libs_fit(binary, main, &src, &theirs, &shown)?;
        resolution.merge(theirs);
        // A shared library by its DT_SONAME or by a `.so` name, as the NSS modules count.
        let files = [add.dst.file_name(), real.file_name()];
        let files: Vec<String> = files
            .into_iter()
            .flatten()
            .map(|f| f.to_string_lossy().into_owned())
            .collect();
        if info.soname.is_some()
            || files
                .iter()
                .any(|f| stager::is_shared_object_name(Path::new(f)))
        {
            names.extend(files);
            names.extend(info.soname.clone());
        }
    }
    Ok(names)
}

// A library or static ELF names no loader, so `added_binary_fits` cannot see its libc. It
// shows in what the added file loads: a glibc `libc.so.6` beside a musl loader, or musl's libc
// in a glibc image, sits in the image and never loads (D9).
// musl's walk takes `libc.so.6` for its own libc, so a glibc build shows only in the
// `GLIBC_*` symbol versions that the added file or a library it loads needs.
fn added_libs_fit(
    binary: &Path,
    main: &resolver::ElfInfo,
    added: &Path,
    theirs: &resolver::Resolution,
    shown: &str,
) -> Result<()> {
    let Some(ours) = main.uses_libc() else {
        return Ok(());
    };
    if ours == resolver::Libc::Musl {
        // The added file itself is no library the resolver kept, so it is read here.
        let own = resolver::read_in_root(theirs.root(), added)
            .ok()
            .and_then(|bytes| resolver::symbol_versions(&bytes).ok())
            .unwrap_or_default();
        let none = resolver::SymbolVersions::default();
        let libs = theirs.libs.iter().map(|lib| {
            let versions = object_of(theirs, &lib.path).map_or(&none, |o| &o.versions);
            (lib.path.as_path(), versions)
        });
        for (object, versions) in std::iter::once((added, &own)).chain(libs) {
            let Some((file, version)) = versions
                .needed
                .iter()
                .find(|(_, v)| v.starts_with("GLIBC_"))
            else {
                continue;
            };
            let through = if object == added {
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

fn added_binary_fits(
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

// The resolver expands `$ORIGIN` against the added file's real host directory, and its
// libraries stage at their host paths. ld.so expands it against the directory the program
// sits in inside the image. So an ELF that searches through `$ORIGIN` must land in its real
// directory, or the libraries found at pack time are not the ones ld.so looks for at run time.
fn origin_fits(info: &resolver::ElfInfo, add: &AddFile, real: &Path, shown: &str) -> Result<()> {
    let uses_origin = info
        .rpaths
        .iter()
        .chain(&info.runpaths)
        .chain(&info.needed)
        .any(|p| p.contains("$ORIGIN") || p.contains("${ORIGIN}"));
    if !uses_origin {
        return Ok(());
    }
    if add.dst.parent() != real.parent() {
        bail!(
            "--add-binary {shown} finds libraries through `$ORIGIN`, which ld.so reads from \
             the program's own directory in the image. Stage it in its real directory, as \
             `--add-binary {shown}:{}`, so the libraries found for it are the ones it loads",
            display::printable(real)
        );
    }
    Ok(())
}

// TASK-401 (F301, decision-084): UPX hides a Go program's module list from syft and grype, so
// a vulnerability gate on it can pass code it never counted. Only a program with Go build info
// is refused: a C or Rust gate still counts the uncompressed libraries, so it warns (below)
// until 3.0, and refusing it in a minor would break a working gate.
fn refuse_upx_scan_gate_on_go(binary: &Path, opts: &PackOptions) -> Result<()> {
    if !(opts.upx && opts.scan.as_ref().is_some_and(|s| s.fail_on.is_some())) {
        return Ok(());
    }
    let bytes = resolver::read_in_root(opts.sysroot.path(), binary)?;
    if resolver::has_go_build_info(&bytes) {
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
         the compressed program, and may not list what it was built from. Write the SBOM and \
         scan without --upx",
    )
}

// What `--sysroot` does not cover yet, refused before anything is read under the root. Its
// cause is named, so each refusal goes away with the step that lifts it.
fn refuse_for_sysroot(binary: &Path, info: &resolver::ElfInfo, root: &Path) -> Result<()> {
    let bin = display::printable(binary);
    let root = display::printable(root);
    if info.is_musl() {
        bail!(crate::error::UsageError(format!(
            "--sysroot {root} reads glibc libraries, and {bin} uses musl. Pack a musl binary \
             without --sysroot"
        )));
    }
    // A foreign-arch image needs a loader cache in that machine's format, written here for
    // the two machines an image can be stamped with.
    let supported = [
        goblin::elf::header::EM_X86_64,
        goblin::elf::header::EM_AARCH64,
    ];
    if info.interpreter.is_some()
        && info.machine != resolver::host_machine()
        && !supported.contains(&info.machine)
    {
        bail!(crate::error::UsageError(format!(
            "{bin} is built for {}, and --sysroot packs another architecture only for x86_64 \
             and aarch64. Pack it on a host of its own architecture",
            goblin::elf::header::machine_to_str(info.machine),
        )));
    }
    Ok(())
}

// The strip that reads the binary's machine. This host's `strip` reads only its own, so a
// foreign-arch ELF takes the target's binutils strip, then `llvm-strip`, which reads every
// machine. Asked before anything is staged. The refusal is a usage error (exit 2) only with
// `--sysroot`, which is new: without it, a static foreign-arch `--strip` already failed with
// exit 1, and still does.
fn strip_program(
    binary: &Path,
    info: &resolver::ElfInfo,
    sysroot: bool,
    runs: impl Fn(&str) -> bool,
) -> Result<String> {
    use goblin::elf::header::{machine_to_str, EM_AARCH64, EM_X86_64};
    if info.machine == resolver::host_machine() {
        return Ok("strip".to_string());
    }
    let triplet = match info.machine {
        EM_X86_64 => Some("x86_64-linux-gnu"),
        EM_AARCH64 => Some("aarch64-linux-gnu"),
        _ => None,
    };
    let candidates: Vec<String> = triplet
        .map(|t| format!("{t}-strip"))
        .into_iter()
        .chain(["llvm-strip".to_string()])
        .collect();
    if let Some(found) = candidates.iter().find(|c| runs(c)) {
        return Ok(found.clone());
    }
    let msg = format!(
        "--strip: {} is built for {}, and this host's strip reads only {}. Install {}, or drop \
         --strip",
        display::printable(binary),
        machine_to_str(info.machine),
        machine_to_str(resolver::host_machine()),
        candidates.join(" or "),
    );
    if sysroot {
        bail!(crate::error::UsageError(msg));
    }
    bail!(msg)
}

// The program starts and answers `--version`.
fn tool_runs(program: &str) -> bool {
    std::process::Command::new(program)
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

// musl has no NSS and reads no compiled glibc locale, so `--nss` and `--locale` would do
// nothing for a musl binary. Refuse an explicit value rather than drop it without a word. The
// set-in places come from the raw values, before `--nss` falls back to `files,dns`.
fn refuse_glibc_only_options(binary: &Path, opts: &PackOptions) -> Result<()> {
    let bin = display::printable(binary);
    let drop = |flag: &str, key: &str, set_in: &str| {
        if set_in == "the command line" {
            format!("Drop {flag}.")
        } else {
            format!("The `{key}` key is set in {set_in}: remove it there.")
        }
    };
    if let Some(set_in) = &opts.nss_set_in {
        bail!(crate::error::UsageError(format!(
            "--nss selects glibc NSS modules, and {bin} uses musl, which has no NSS. {}",
            drop("--nss", "nss", set_in)
        )));
    }
    if let Some(set_in) = &opts.locale_set_in {
        bail!(crate::error::UsageError(format!(
            "--locale compiles glibc locales, and {bin} uses musl, which does not read them. \
             musl has a built-in C.UTF-8. {}",
            drop("--locale", "locale", set_in)
        )));
    }
    Ok(())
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

// Resolution matches sonames, not symbol versions, so a binary built against a newer glibc
// than this host's resolves, stages and packs, and then ld.so refuses to start it ("version
// `GLIBC_2.38' not found"). Read the `GLIBC_` versions that the binary and each staged library
// need, and warn for each one the staged object it names does not define. A warning, not a
// failure: failing would change the exit code, which the v2 line keeps.
fn glibc_version_warnings(
    binary: &Path,
    added: &[AddFile],
    resolution: &resolver::Resolution,
) -> Vec<String> {
    // The binary and an added file are read here. An object that cannot be read here was read
    // by the resolver a moment ago, so this is rare, and the pack does not depend on it: say
    // nothing rather than fail. A library and the loader are not read again: their versions
    // are the ones the resolver read (TASK-455).
    let root = resolution.root();
    let none = resolver::SymbolVersions::default();
    let kept = |path: &Path| object_of(resolution, path).map_or(&none, |o| &o.versions);
    let read = |path: &Path| {
        resolver::read_in_root(root, path)
            .ok()
            .and_then(|bytes| resolver::symbol_versions(&bytes).ok())
            .unwrap_or_default()
    };
    let own = read(binary);
    // An added file is read where `--add-binary` found it, in the root under `--sysroot`.
    let added_own: Vec<_> = added
        .iter()
        .map(|a| {
            let versions = resolver::locate_in(root, &a.src).map(|src| read(&src));
            versions.unwrap_or_default()
        })
        .collect();
    let mut objects = vec![(binary, &own)];
    objects.extend(added.iter().map(|a| a.src.as_path()).zip(&added_own));
    let mut provided = HashMap::new();
    for lib in &resolution.libs {
        let versions = kept(&lib.path);
        provided.insert(lib.soname.clone(), versions.defined.as_slice());
        objects.push((&lib.path, versions));
    }
    // The loader is a DT_NEEDED entry too (`__tls_get_addr` is in GLIBC_2.3 of
    // ld-linux-x86-64.so.2), named by the file name that PT_INTERP gives it.
    if let Some(interp) = &resolution.interpreter {
        if let Some(name) = interp.image_path.file_name() {
            let name = name.to_string_lossy().into_owned();
            provided.insert(name, kept(&interp.source).defined.as_slice());
        }
    }
    glibc_gaps(&objects, &provided)
}

// One warning for each object that needs a `GLIBC_` version its named object does not
// define, naming the highest such version. An object it names that is not staged is skipped:
// the resolver already failed the pack on it, or it is a loader this pack did not resolve. So
// is one that defines no versions (no DT_VERDEF, or none in what the resolver read): ld.so
// accepts any version from it.
fn glibc_gaps(
    objects: &[(&Path, &resolver::SymbolVersions)],
    provided: &HashMap<String, &[String]>,
) -> Vec<String> {
    let staged = provided.get("libc.so.6").and_then(|defined| {
        defined
            .iter()
            .filter_map(|v| resolver::glibc_release(v))
            .max()
    });
    let dotted = |release: &[u32]| {
        release
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(".")
    };
    let mut warnings = Vec::new();
    for (path, versions) in objects {
        let missing = versions.needed.iter().filter(|(file, version)| {
            version.starts_with("GLIBC_")
                && provided
                    .get(file)
                    .is_some_and(|defined| !defined.is_empty() && !defined.contains(version))
        });
        // The highest numbered version names the glibc to pack on. A name with no number
        // (`GLIBC_ABI_DT_RELR`) is reported only when it is the only one missing.
        let Some((file, version)) =
            missing.max_by_key(|(_, version)| resolver::glibc_release(version))
        else {
            continue;
        };
        let staged_note = staged
            .as_ref()
            .map(|r| {
                format!(
                    " (the newest version the staged libc.so.6 defines is GLIBC_{})",
                    dotted(r)
                )
            })
            .unwrap_or_default();
        let fix = match resolver::glibc_release(version) {
            Some(r) => format!("Pack on a host whose glibc is {} or newer", dotted(&r)),
            None => "Pack on a host with a newer glibc".to_string(),
        };
        warnings.push(format!(
            "{} needs {version} from {file}, which the staged {file} does not define{staged_note}, \
             so it will not start. {fix}",
            display::printable(path),
            version = display::escape_for_display(version),
            file = display::escape_for_display(file),
        ));
    }
    warnings
}

// The files whose owner is worth asking for, as `(host path, image path)`: the binary, the
// resolved libraries, the loader and the NSS modules. The two paths are the same for all
// but two. The loader is read from its real file and staged at the path PT_INTERP names,
// and the binary is asked about by its real path and named by its entrypoint.
fn bundled_files(
    binary: &Path,
    tree: &StagedTree,
    resolution: &resolver::Resolution,
    staged_includes: &[PathBuf],
) -> Vec<(PathBuf, PathBuf)> {
    let host_binary = std::fs::canonicalize(binary).unwrap_or_else(|_| binary.to_path_buf());
    let mut files = vec![(host_binary, tree.entrypoint.clone())];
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

// On an Alpine host the database is apk's, which `--packages` cannot read yet. Saying so
// beats "this host has neither", which reads as a host with no package manager.
fn no_records_error(asked: &str, apk: bool, whose: &str) -> String {
    let needs = needs_database(asked);
    if apk {
        format!(
            "{needs} {whose} uses apk, which `--packages` does not read yet. Remove {asked} from \
             --packages to pack without it"
        )
    } else {
        format!("{needs} {whose} has neither. Remove {asked} from --packages to pack without it")
    }
}

// The opening clause of every error for a selection that needs records it cannot get.
fn needs_database(asked: &str) -> String {
    format!("--packages {asked} needs a dpkg or rpm database to name the packages, and")
}

// The database is there, but the tool that reads it is not.
fn missing_tool_error(asked: &str, why: &str, tool: &str) -> String {
    format!(
        "{} {why}. Install {tool} on this host, or remove {asked} from --packages to pack \
         without it",
        needs_database(asked)
    )
}

// The root whose package database names the owners: `--sysroot` in the canonical form the
// resolver's host paths start with, or the host's `/`.
fn database_root(opts: &PackOptions) -> Result<PathBuf> {
    match opts.sysroot.is_host() {
        true => Ok(PathBuf::from("/")),
        false => std::fs::canonicalize(opts.sysroot.path()).with_context(|| {
            format!(
                "reading --sysroot {}",
                display::printable(opts.sysroot.path())
            )
        }),
    }
}

// Who the database belongs to, in the messages: this host, or the `--sysroot` root.
fn database_owner(root: &Path) -> String {
    if resolver::is_host(root) {
        "this host".to_string()
    } else {
        format!("--sysroot {}", display::printable(root))
    }
}

fn no_database_warning(apk: bool, whose: &str) -> String {
    if apk {
        format!(
            "--packages: {whose} uses apk, which `--packages` does not read yet, so the report \
             names no packages"
        )
    } else {
        format!("--packages: {whose} has no dpkg or rpm database, so the report names no packages")
    }
}

// Ask the host which package owns each bundled file. `None` means "not known": the lookup
// is off, the host has no package database, or the lookup failed.
//
// How a host that cannot answer is treated depends on what was asked:
// - the default selection stays quiet. It is on for every pack with a JSON report, `--sbom` or
//   `--scan`, so it must not turn a pack that worked into one that fails, or nag on a host with
//   neither dpkg nor rpm;
// - an explicit `report` gets a warning, and the report says `null`;
// - an explicit `sbom` or `image` FAILS. The user asked for an SBOM or an image that
//   carries the package data, and shipping one without it would look the same from outside;
// - a default `sbom` whose records fail (rpm 4.11 has no `rpmdb --exportdb`) is turned off,
//   and the owners that lookup found are kept, so the report still names them. Only
//   rpm 4.11 goes quietly; any other cause warns, since the SBOM and the scan see no packages.
//   Records that then cannot be made (an `--add-file` on their path, no host os-release, an
//   rpm database rpm cannot build) are left out with a warning in `finish_staging`, for the
//   same reason. A write error in the output tree still fails the pack.
//
// `root` is where the database is read: the host's `/`, or the `--sysroot` root.
//
// `manager` is a parameter so each of those is testable on any host. It is a function, so
// `--packages none` probes nothing: "looks nothing up" includes the probe.
//
// Returns the selection the rest of the pack goes by, beside the owners: a failed lookup of the
// default `sbom` above can turn it off, and the records staged later must follow that.
fn lookup_owners(
    files: &[(PathBuf, PathBuf)],
    conventions: &[(&str, PathBuf)],
    selection: PackagesSelection,
    root: &Path,
    manager: impl FnOnce() -> Option<packages::Manager>,
    // (--sbom, --scan): whether each reader of the records is on.
    readers: (bool, bool),
    warnings: &mut Vec<String>,
) -> Result<(PackagesSelection, Option<Owners>)> {
    if !selection.any() {
        return Ok((selection, None));
    }
    let asked = selection.records_label();
    let Some(manager) = manager() else {
        let apk = resolver::canonical_in(root, &root.join("lib/apk/db/installed"))
            .is_some_and(|db| db.exists());
        let whose = database_owner(root);
        let unread = (!apk).then(|| packages::unread_database_in(root)).flatten();
        if let Some((db, tool)) = unread {
            let why =
                format!("{whose} has a {db} database, but this host has no `{tool}` to read it");
            if selection.requires_records() {
                bail!("{}", missing_tool_error(asked, &why, tool));
            }
            if selection.explicit {
                warnings.push(format!(
                    "--packages: {why}, so the report names no packages. Install {tool} on this \
                     host"
                ));
            }
            return Ok((selection, None));
        }
        if selection.requires_records() {
            bail!("{}", no_records_error(asked, apk, &whose));
        }
        if selection.explicit {
            warnings.push(no_database_warning(apk, &whose));
        }
        return Ok((selection, None));
    };
    let owners = |records| packages::owners_in(manager, root, files, conventions, records);
    let found = owners(selection.needs_records());
    // Only an explicit selection has `image`, so this is the default `sbom`. Any failure drops
    // the records, also when the text report has no `report`. When only the records failed
    // (rpm 4.11), the owners are kept and the pack stays quiet. Records that failed for another
    // cause keep the owners too, with a warning. Any other failure retries once
    // without the records (dpkg's failed `-s` then succeeds quietly). A failure that repeats
    // warns below.
    let (selection, found) = match found {
        Err(err) if selection.sbom && !selection.explicit => {
            let without = PackagesSelection {
                sbom: false,
                ..selection
            };
            // Only the records failed: the owners are known, so the database is not asked again.
            let found = match err.downcast::<packages::RecordsFailed>() {
                Ok(failed) => {
                    let cause = failed.cause();
                    if cause.downcast_ref::<crate::rpm::NoExportdb>().is_none() {
                        let missed = match readers {
                            (true, true) => {
                                "the SBOM has no package records, and the scan did not see the \
                                 packages"
                            }
                            (false, true) => "the scan did not see the packages",
                            _ => "the SBOM has no package records",
                        };
                        // One line: the text report escapes a whole warning that holds a break.
                        warnings.push(format!(
                            "--packages: the package records failed, so {missed}: {}",
                            lookup_cause(cause, " | ")
                        ));
                    }
                    Ok(failed.owners)
                }
                Err(_) => owners(false),
            };
            (without, found)
        }
        found => (selection, found),
    };
    let owners = match found {
        Ok(owners) => {
            // Not asked is not the same as not owned, and the two look alike in the list.
            if !owners.unasked.is_empty() {
                warnings.push(format!(
                    "--packages: dpkg reads `*`, `?`, `[` and `\\` in a path as a pattern, so \
                     these files were not looked up and name no package: {}",
                    // A path can hold a newline or a terminal escape, and the text
                    // report prints warnings as they are.
                    owners
                        .unasked
                        .iter()
                        .map(|p| display::escape_for_display(p))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            Some(owners)
        }
        Err(err) if selection.requires_records() => {
            bail!(
                "--packages {asked}: the package lookup failed: {}",
                lookup_cause(&err, "\n  | ")
            );
        }
        Err(err) => {
            // One line: the text report escapes a whole warning that holds a line break.
            warnings.push(format!(
                "package lookup failed: {}",
                lookup_cause(&err, " | ")
            ));
            None
        }
    };
    Ok((selection, owners))
}

/// A failed package lookup's cause, with `sep` in place of the `\n  | ` that starts each
/// line of a tool quote. The package manager's words can quote a path or a database string
/// back. A tool quote is escaped already, so each piece is escaped only when it still breaks a
/// line: a `\u{1b}` does not become `\\u{1b}`, and a raw line break anywhere else is escaped.
fn lookup_cause(err: &anyhow::Error, sep: &str) -> String {
    let text = format!("{err:#}");
    let pieces: Vec<_> = text
        .split("\n  | ")
        .map(display::escape_if_line_breaking)
        .collect();
    pieces.join(sep)
}

// `--packages sbom` has two readers, syft (`--sbom`) and grype (`--scan`). With neither on,
// nothing reads the records, so the output is turned off. An explicit `sbom` says so: asking
// for something and getting nothing must not be quiet. The default `sbom` was not asked for,
// so it goes quietly. With `sbom` alone that also skips the lookup, whose answer would go
// nowhere. Not an error: a configuration file can set the output once, for packs that pass
// `--sbom` only some of the time.
//
// Only `sbom` is ever cleared here. The report reads `report` alone, so `report_packages`
// gives the same answer for this selection and for `opts.packages`.
fn drop_unread_sbom(
    selection: PackagesSelection,
    reads_tree: bool,
    warnings: &mut Vec<String>,
) -> PackagesSelection {
    if !selection.sbom || reads_tree {
        return selection;
    }
    if selection.explicit {
        warnings.push(
            "--packages sbom: neither --sbom nor --scan is on, so nothing reads the package \
             records and this output does nothing. Add --sbom or --scan, or remove sbom from \
             --packages"
                .to_string(),
        );
    }
    PackagesSelection {
        sbom: false,
        ..selection
    }
}

// The report's `packages` field. `None` (JSON `null`) is "not reported": the output is off,
// or the host could not answer. An empty list is a real answer: dpkg was asked, and no
// package owns any bundled file. A gate must be able to tell the two apart.
fn report_packages(selection: &PackagesSelection, owners: Option<Owners>) -> Option<Vec<Package>> {
    owners.filter(|_| selection.report).map(|o| o.packages)
}

// Sum the sizes of the staged rootfs's regular files — the uncompressed image content,
// including the NSS default-includes, the regenerated ld.so.cache, and the runtime extras
// (`--ca-certs`/`--tz`/`--init`), `--add-file` copies and `--locale` data that land after
// `build_rootfs`.
// Symlinks add ~0.
fn staged_size(dir: &Path) -> Result<u64> {
    let mut total = 0u64;
    for entry in crate::walk(dir) {
        let md = entry?.metadata()?;
        if md.is_file() {
            total += md.len();
        }
    }
    Ok(total)
}

// glibc reads LC_ALL first, then each per-category LC_*, then LANG, so any of the three
// selects a locale.
fn locale_selectors(env: &[String]) -> Vec<&str> {
    env.iter()
        .filter_map(|e| e.split_once('='))
        .filter(|(key, _)| *key == "LANG" || key.starts_with("LC_"))
        .map(|(_, value)| value)
        .filter(|value| !value.is_empty())
        .collect()
}

// glibc resolves these without any data on disk, so selecting one is never a mismatch.
const BUILTIN_LOCALES: &[&str] = &["C", "POSIX", "C.UTF-8"];

// `LANG=en_US.utf8` and `--locale en_US.UTF-8` name one locale to glibc. Compare names with
// the case folded and the codeset punctuation dropped, keeping any modifier.
fn normalize_locale(name: &str) -> String {
    let (base, modifier) = name.split_once('@').unwrap_or((name, ""));
    let (lang, codeset) = base.split_once('.').unwrap_or((base, ""));
    let codeset: String = codeset
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect();
    format!(
        "{}.{}@{}",
        lang.to_ascii_lowercase(),
        codeset.to_ascii_lowercase(),
        modifier.to_ascii_lowercase()
    )
}

// A staged locale that nothing selects is dead weight, and a selector naming a locale the
// pack did not stage is worse: glibc falls back to the C locale, and a program that ignores
// the setlocale return value never says so. The selection lives in the image environment,
// not in the locale data, so both cases are named rather than shipped silently.
fn locale_env_warning(locales: &[String], env: &[String]) -> Option<String> {
    let first = locales.first()?;
    let selectors = locale_selectors(env);
    if selectors.is_empty() {
        return Some(format!(
            "staged {} locale(s), but the image sets no LANG, LC_ALL or LC_* entry, so the \
             binary runs in the C locale. Add --env LANG={first}",
            locales.len()
        ));
    }
    let staged: Vec<String> = locales.iter().map(|l| normalize_locale(l)).collect();
    let missing: Vec<&str> = selectors
        .iter()
        .filter(|s| {
            let norm = normalize_locale(s);
            !staged.contains(&norm) && !BUILTIN_LOCALES.iter().any(|b| normalize_locale(b) == norm)
        })
        .copied()
        .collect();
    (!missing.is_empty()).then(|| {
        format!(
            "the image selects {}, which the pack did not stage, so glibc falls back to the C \
             locale there. Staged: {}",
            missing.join(", "),
            locales.join(", ")
        )
    })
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
pub struct PackOptions {
    pub smoke: bool,
    pub strip: bool,
    /// Compress the packed binary with UPX (the executable only — not the loader/libs).
    pub upx: bool,
    pub sbom: Option<SbomRequest>,
    /// Vulnerability-scan the packed rootfs with grype; a `fail_on` gate aborts the pack.
    pub scan: Option<ScanRequest>,
    pub extras: RuntimeExtras,
    /// Host files to copy into the image (`--add-file SRC[:DST]`), beyond the fixed paths
    /// `--ca-certs` / `--tz` stage.
    pub add_files: Vec<AddFile>,
    /// ELF files to copy into the image with their shared libraries (`--add-binary
    /// SRC[:DST]`). Each is resolved like the packed binary, and copied like an `--add-file`.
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
    /// Push the manifest by its digest only, creating or moving no tag. `--push` only.
    pub push_untagged: bool,
    /// Fail the pack if the fully-staged rootfs exceeds this many bytes (`--max-size`).
    pub max_size: Option<u64>,
    /// Container engine (docker, podman or nerdctl) for the default sink and `--smoke` run
    /// (`--runtime`). Ignored by the daemonless sinks (`--oci-archive`, `--push`), which never
    /// invoke a runtime.
    pub runtime: crate::image::Runtime,
    /// Where the owning-package data for the bundled files goes (`--packages`).
    pub packages: PackagesSelection,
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
    /// Where a fetched binary came from (`pack go`): its image path, and the report's `source`.
    pub source: Option<crate::fetch::PackedSource>,
}

impl PackOptions {
    // The root to resolve under: `--sysroot`, or the host's.
    fn sysroot(&self) -> Sysroot {
        Sysroot::new(self.sysroot.path())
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
            Self::WatchPush => "--watch cannot push: it packs again on every change. Pass --oci-archive, remove `push` from the config/profile, or drop --watch",
            Self::WatchJson => "--watch prints a text report for each pack; it cannot be used with --format json",
        })
    }
}

impl Sink {
    /// The first rule that `opts`, `--watch` and its JSON output break for this sink. Every
    /// sink-versus-option rule lives here, in the order the CLI has always reported them, so a
    /// caller that runs this before staging refuses every one of them before any work.
    pub fn conflict(&self, opts: &PackOptions, watch: bool, json: bool) -> Option<Conflict> {
        let push = matches!(self, Self::Push(_));
        if opts.smoke && matches!(self, Self::Rootfs(_)) {
            Some(Conflict::SmokeNoBuild)
        } else if opts.sign && !push {
            Some(Conflict::SignWithoutPush)
        } else if opts.push_untagged && !push {
            Some(Conflict::UntaggedWithoutPush)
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
pub fn pack(binary: &Path, opts: &PackOptions, sink: Sink) -> Result<PackReport> {
    // The CLI has refused these already, worded for where each option was set; this is the
    // check for any other caller, and it runs before any staging.
    if let Some(conflict) = sink.conflict(opts, false, false) {
        bail!(crate::error::UsageError(conflict.to_string()));
    }
    // Each `open_in` and `lstat_in` in the `--sysroot` root starts from this one fd (TASK-563).
    let _root = (!opts.sysroot.is_host()).then(|| resolver::hold_root(opts.sysroot.path()));
    let (delivered, common) = match sink {
        Sink::Rootfs(dir) => to_rootfs(binary, &dir, opts),
        Sink::EngineLoad => to_engine(binary, opts),
        Sink::OciArchive(out) => to_oci_archive(binary, opts, &out),
        Sink::Push(reference) => to_push(binary, opts, &reference),
    }?;
    Ok(report(
        delivered,
        common,
        &opts.sysroot,
        opts.source.as_ref(),
    ))
}

/// What a sink delivered, with only the fields that sink sets. The report's four delivery
/// fields hold exactly one value, and `signed` and `smoke_ok` only on the sink that can set
/// them, because no other shape of this enum exists.
enum Delivered {
    Rootfs {
        staged_dir: String,
    },
    /// `smoked` is true when the smoke-run started the binary. A failed smoke-run is an error,
    /// so the report's `smoke_ok` is never `Some(false)`.
    EngineLoad {
        tag: String,
        smoked: bool,
    },
    OciArchive {
        archive: String,
    },
    Push {
        pushed: String,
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
    packages: Option<Vec<Package>>,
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
    let (mut smoke_ok, mut signed) = (None, None);
    match delivered {
        Delivered::Rootfs { staged_dir: dir } => staged_dir = Some(dir),
        Delivered::EngineLoad { tag: t, smoked } => {
            tag = Some(t);
            smoke_ok = smoked.then_some(true);
        }
        Delivered::OciArchive { archive: a } => archive = Some(a),
        Delivered::Push {
            pushed: p,
            signed: s,
        } => {
            pushed = Some(p);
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
        size: c.size,
        warnings: c.warnings,
        smoke_ok,
        sbom: c.sbom,
        scan: c.scan,
        signed,
        timings: {
            let mut timings = c.clock.finish();
            // The fetch ran before the pack's clock started, and the total counts it.
            if let Some(source) = source {
                timings.fetch_ms = Some(source.fetch_ms);
                timings.total_ms += source.fetch_ms;
            }
            timings
        },
        packages: c.packages,
        source: source.map(|s| s.report.clone()),
    }
}

/// What `finish_staging` produced. `extras` matters only to the image sinks (tini wrapping);
/// `to_rootfs` ignores it.
struct Finished {
    extras: stager::RuntimeResult,
    /// The packages that own the bundled files, when a lookup ran and the host could answer.
    owners: Option<Owners>,
    sbom: Option<String>,
    scan: Option<ScanSummary>,
}

// Everything BOTH sinks do after `build_rootfs`, in an order that matters: runtime extras,
// added files, locales, the locale warning, the package lookup, the `--packages image`
// records, the max-size gate, then the SBOM and the scan --
// those two last because they read the staged tree, which is temporary for an image sink.
//
// Extracted because keeping two copies in step is a PROVEN hazard rather than a theoretical
// one: `--locale` and `--symlinks` each had to be added to both, and a third addition that
// reached only one would silently apply to one sink and not the other.
fn finish_staging(
    dest: &Path,
    opts: &PackOptions,
    warnings: &mut Vec<String>,
    timings: &mut Timings,
    mut bundled: Vec<(PathBuf, PathBuf)>,
    machine: Option<u16>,
) -> Result<Finished> {
    let staging = Instant::now();
    let db_root = database_root(opts)?;
    let from = stager::ExtrasFrom {
        root: &db_root,
        machine,
    };
    let mut extras = stager::stage_runtime_extras_in(dest, &opts.extras, from)?;
    warnings.append(&mut extras.warnings);
    let sysroot = opts.sysroot();
    let root = sysroot.root().path();
    warnings.extend(stager::stage_added_files_in(
        dest,
        &opts.add_files,
        opts.symlinks,
        "--add-file",
        root,
    )?);
    // The program is always copied as a file, whatever `--symlinks` says: a link left in its
    // place could dangle or be skipped, and the libraries resolved for its target would then
    // ship without the program they serve.
    warnings.extend(stager::stage_added_files_in(
        dest,
        &opts.add_binaries,
        stager::SymlinkMode::CopyAll,
        "--add-binary",
        root,
    )?);
    if opts.extras.ca_certs {
        stager::stage_ca_bundle_link(dest)?;
    }
    warnings.extend(stager::stage_locales_in(dest, &opts.locales, &db_root)?);
    warnings.extend(locale_env_warning(&opts.locales, &opts.image.env));
    // Everything a package can own is in the tree now, so this is where the owners are
    // asked for: the files the flags above copied in, on top of the binary and its libraries.
    // Read inside the image: a link this pack staged (an `--add-file` link) must not answer
    // from the host.
    let staged_meta = |image: &Path| {
        stager::staged_path(dest, image, false)
            .ok()
            .and_then(|p| p.symlink_metadata().ok())
    };
    bundled.extend(extras.copied.iter().cloned());
    // An `--add-file` entry is credited only when its BYTES are in the image: a regular file
    // at the destination. A symlink mode can skip the entry, or stage a link in its place,
    // and a link carries none of the package's content, so naming the package for it would
    // put something in the SBOM that the image does not hold.
    bundled.extend(
        opts.add_files
            .iter()
            .chain(&opts.add_binaries)
            .filter(|f| staged_meta(&f.dst).is_some_and(|m| m.is_file()))
            .map(|f| {
                let host = resolver::locate_in(opts.sysroot().root().path(), &f.src)
                    .unwrap_or_else(|| f.src.clone());
                (host, f.dst.clone())
            }),
    );
    // Nothing is named that is not in the tree.
    bundled.retain(|(_, image)| staged_meta(image).is_some());
    // The CA bundle is generated on the host by `update-ca-certificates`, so no package owns
    // its path. It is built from the `ca-certificates` package, and that is the name a
    // reader of the SBOM needs, so it is credited by convention and the docs say so.
    // Under --sysroot the convention holds only for a bundle read from the root: the host's
    // was built from the host's package.
    let ca_bundle = PathBuf::from(stager::CA_BUNDLE);
    let ca_from_db = extras
        .ca_source
        .as_ref()
        .is_some_and(|src| src.starts_with(&db_root));
    let conventions: Vec<(&str, PathBuf)> = if opts.extras.ca_certs
        && ca_from_db
        && staged_meta(&ca_bundle).is_some_and(|m| m.is_file())
    {
        vec![("ca-certificates", ca_bundle)]
    } else {
        Vec::new()
    };
    let reads_tree = opts.sbom.is_some() || opts.scan.is_some();
    let selection = drop_unread_sbom(opts.packages, reads_tree, warnings);
    let (selection, found) = lookup_owners(
        &bundled,
        &conventions,
        selection,
        &db_root,
        || packages::manager_in(&db_root),
        (opts.sbom.is_some(), opts.scan.is_some()),
        warnings,
    )?;
    // A record must never land on a file the user added in this pack.
    let added: Vec<PathBuf> = opts
        .add_files
        .iter()
        .chain(&opts.add_binaries)
        .map(|f| f.dst.clone())
        .collect();
    // `--packages image`: the records are image content, so they land before the size gate.
    let owners = found.as_ref().filter(|o| !o.packages.is_empty());
    if let (true, Some(owners)) = (selection.image, owners) {
        let records = packages::stage_records_in(dest, owners, &added, &db_root)
            .map_err(|err| records_refused(err, selection.records_label()))?;
        if records.berkeley_db() {
            warnings.push(
                "--packages image: this host's rpm database is a Berkeley DB, and rpm writes \
                 different bytes each time it builds one, so this image is not reproducible. \
                 Remove image from --packages to keep a stable digest"
                    .to_string(),
            );
        }
        records.keep();
    }
    enforce_max_size(dest, opts.max_size)?;
    timings.stage_ms += millis(staging);
    // `--packages sbom` without `image`: syft and grype must see the records and the image
    // must not carry them, so they are in the tree only while those two run. The guard
    // removes them on every path out of this function, a failed SBOM included.
    // `drop_unread_sbom` turned `sbom` off already when neither of the two runs.
    let _records = match owners {
        Some(owners) if selection.sbom && !selection.image => {
            match packages::stage_records_in(dest, owners, &added, &db_root) {
                Ok(records) => Some(records),
                // 1.9 never staged records for the default, so records it cannot make do not
                // fail the pack. A file the user added wins over a record they did not ask
                // for. A write error in the tree still fails: the rest of the pack writes there.
                Err(err)
                    if !selection.explicit
                        && err.downcast_ref::<packages::RecordsSkipped>().is_some() =>
                {
                    let cause = format!("{err:#}");
                    warnings.push(format!(
                        "--packages: the SBOM and the scan see no package records. {}. Set \
                         --packages report to pack without them and without this warning",
                        display::escape_for_display(&cause)
                    ));
                    None
                }
                Err(err) => return Err(records_refused(err, selection.records_label())),
            }
        }
        _ => None,
    };
    let (sbom, ms) = timed(|| maybe_sbom(dest, opts.sbom.as_ref(), opts.source.as_ref()))?;
    timings.sbom_ms = opts.sbom.is_some().then_some(ms);
    let (scan, ms) = timed(|| maybe_scan(dest, opts.scan.as_ref()))?;
    timings.scan_ms = opts.scan.is_some().then_some(ms);
    Ok(Finished {
        extras,
        owners: found,
        // The report's field is text, so only it is lossy. The tools got the path itself.
        sbom: sbom.map(|p| p.display().to_string()),
        scan,
    })
}

// An explicit `sbom` or `image` whose records cannot be made fails the pack. Name the way
// out, as the default's warning does. A write error in the tree is not that, and stays as is.
fn records_refused(err: anyhow::Error, asked: &str) -> anyhow::Error {
    if err.downcast_ref::<packages::RecordsSkipped>().is_none() {
        return err;
    }
    anyhow::anyhow!("{err:#}. Remove {asked} from --packages to pack without the records")
}

/// Refuse a `--no-build` output directory that is not new or empty, before anything is staged.
/// Staging merges into what is there, so a file from an earlier pack would stay in the tree.
/// A symlink is followed, as 1.x did, so a link to an empty directory packs. A path that
/// exists but is not a directory is refused too. An absent directory is created here, so
/// the pack owns it before any file is staged.
fn check_output_dir(out_dir: &Path) -> Result<()> {
    let shown = display::printable(out_dir);
    let meta = match std::fs::metadata(out_dir) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return claim_output_dir(out_dir),
        Err(e) => bail!("cannot inspect the output directory {shown}: {e}"),
    };
    if !meta.is_dir() {
        bail!("the output path {shown} exists and is not a directory. Choose another path");
    }
    let mut entries = out_dir
        .read_dir()
        .map_err(|e| anyhow::anyhow!("cannot read the output directory {shown}: {e}"))?;
    if entries.next().is_some() {
        bail!("the output directory {shown} is not empty. Empty or remove it, or choose another directory");
    }
    Ok(())
}

/// Create the absent output directory. `create_dir` on the last name fails when something
/// made it after the check, or when it is a dangling link, so neither slips a used tree in.
fn claim_output_dir(out_dir: &Path) -> Result<()> {
    let shown = display::printable(out_dir);
    if let Some(parent) = out_dir.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| anyhow::anyhow!("cannot create the parent of {shown}: {e}"))?;
    }
    match std::fs::create_dir(out_dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            bail!("the output path {shown} already exists. Choose another directory")
        }
        Err(e) => bail!("cannot create the output directory {shown}: {e}"),
    }
}

/// Stage `binary`'s rootfs into `out_dir` and stop — no image is built (`-n -o`).
pub fn stage_only(binary: &Path, out_dir: &Path, opts: &PackOptions) -> Result<PackReport> {
    pack(binary, opts, Sink::Rootfs(out_dir.to_path_buf()))
}

fn to_rootfs(binary: &Path, out_dir: &Path, opts: &PackOptions) -> Result<(Delivered, Common)> {
    check_output_dir(out_dir)?;
    let StagedRootfs {
        tree,
        size,
        mut warnings,
        interpreter,
        libc,
        bundled,
        mut clock,
        ..
    } = build_rootfs(binary, out_dir, opts, false)?;
    // `extras` is unused here: no image is built, so there is no config to wrap with tini.
    let Finished {
        owners, sbom, scan, ..
    } = finish_staging(
        out_dir,
        opts,
        &mut warnings,
        &mut clock.timings,
        bundled,
        tree.machine,
    )?;
    let delivered = Delivered::Rootfs {
        staged_dir: tree.root.display().to_string(),
    };
    let common = Common {
        entrypoint: tree.entrypoint.display().to_string(),
        interpreter,
        libc,
        size,
        warnings,
        sbom,
        scan,
        packages: report_packages(&opts.packages, owners),
        clock,
    };
    Ok((delivered, common))
}

// The shared prep for every image sink: resolve → stage → runtime extras → SBOM →
// effective image config (tini wrap, root warning) → tag. The temp dir is held in the
// return value so the staged rootfs outlives the delivery step.
struct StagedImage {
    _work: tempfile::TempDir,
    tree: StagedTree,
    cfg: ImageConfig,
    tag: String,
    size: SizeReport,
    warnings: Vec<String>,
    /// `StagedRootfs::will_not_start`, for the smoke-run.
    will_not_start: Vec<String>,
    sbom: Option<String>,
    scan: Option<ScanSummary>,
    /// The loader's image path, carried through to every image sink's report.
    interpreter: Option<String>,
    libc: Option<Libc>,
    /// The report's `packages` field, ready to move into it.
    packages: Option<Vec<Package>>,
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

fn stage_for_image(binary: &Path, opts: &PackOptions) -> Result<StagedImage> {
    let work = crate::tempdir::private_tempdir(".tmp")
        .context("creating a directory to stage the image in")?;
    let dest = work.path().join("rootfs");
    let StagedRootfs {
        tree,
        size,
        mut warnings,
        will_not_start,
        interpreter,
        libc,
        bundled,
        mut clock,
    } = build_rootfs(binary, &dest, opts, true)?;
    // finish_staging generates the SBOM and scan while the staged rootfs still exists (dest is
    // temporary), which is why this call sits here rather than after the image config.
    let Finished {
        extras,
        owners,
        sbom,
        scan,
    } = finish_staging(
        &dest,
        opts,
        &mut warnings,
        &mut clock.timings,
        bundled,
        tree.machine,
    )?;

    // Effective image config: if --init staged tini, wrap the entrypoint so tini is
    // pid 1 and reaps/forwards for the real binary.
    let mut cfg = opts.image.clone();
    if let Some(tini) = &extras.tini_image_path {
        let base = if cfg.entrypoint.is_empty() {
            vec![tree.entrypoint.display().to_string()]
        } else {
            cfg.entrypoint.clone()
        };
        cfg.entrypoint = init_entrypoint(tini, base);
    }

    if let Some(user) = &cfg.user {
        match user.split(':').next() {
            Some("") => eprintln!("warning: {EMPTY_UID_DEPRECATION}"),
            Some(uid) if uid.trim().is_empty() => eprintln!("warning: {BLANK_UID_DEPRECATION}"),
            _ => {}
        }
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
        sbom,
        scan,
        interpreter,
        libc,
        packages: report_packages(&opts.packages, owners),
        clock,
    })
}

/// Pack `binary` into a scratch image loaded in the local container engine. With
/// `opts.smoke`, run the image once afterwards and fail if the dynamic loader could
/// not start it — the guard against a silently broken image.
pub fn run(binary: &Path, opts: &PackOptions) -> Result<PackReport> {
    pack(binary, opts, Sink::EngineLoad)
}

fn to_engine(binary: &Path, opts: &PackOptions) -> Result<(Delivered, Common)> {
    let mut s = stage_for_image(binary, opts)?;
    let ((), ms) = timed(|| image::load_into_engine(&s.tree, &s.tag, &s.cfg, opts.runtime))?;
    s.clock.timings.deliver_ms = Some(ms);

    let mut smoked = false;
    if opts.smoke {
        let platform = image::smoke_platform(s.tree.machine);
        let (outcome, ms) = timed(|| {
            image::smoke_run(
                opts.runtime,
                &s.tag,
                platform.as_deref(),
                &[],
                SMOKE_TIMEOUT_SECS,
            )
        })?;
        s.clock.timings.smoke_ms = Some(ms);
        let deprecated = smoke_verdict(
            &outcome,
            platform.as_deref(),
            &s.will_not_start,
            opts.runtime,
        )?;
        for line in deprecated {
            eprintln!("warning: {line}");
        }
        smoked = true;
    }
    let tag = s.tag.clone();
    Ok((Delivered::EngineLoad { tag, smoked }, s.into_common()))
}

// Whether a smoke-run passed: the runtime ran the image and the loader started the binary. A
// pass may come with deprecation lines for standard error: an exit code 125, or a version gap
// the pack already warned of, fails the pack only in 3.0 (decision with TASK-346 F27). The
// code alone cannot tell the engine's 125 from the program's own, and a gap in an
// --add-binary file the program never runs leaves a working image, so failing either in a
// minor would break a pack that works.
fn smoke_verdict(
    outcome: &image::SmokeOutcome,
    platform: Option<&str>,
    will_not_start: &[String],
    runtime: image::Runtime,
) -> Result<Vec<String>> {
    // A host fact, not a usage error, so exit 1 (R6): the image may be fine.
    if let (Some(platform), true) = (platform, outcome.exec_format_failed()) {
        bail!(
            "smoke-run failed: {} cannot run a {platform} image on this host: it has no \
             emulator registered for that architecture. Register a static qemu-user \
             emulator for it with binfmt_misc, such as the qemu-user-static package \
             installs, or drop --smoke. Its messages:{}",
            runtime.binary(),
            crate::proc::quote_output(outcome.stderr.as_bytes(), crate::proc::QUOTED_LINES)
        );
    }
    if outcome.loader_failed() {
        bail!(
            "smoke-run failed: the image could not start the binary. Its messages:{}",
            crate::proc::quote_output(outcome.stderr.as_bytes(), crate::proc::QUOTED_LINES)
        );
    }
    let mut deprecated = Vec::new();
    if outcome.runtime_failed() {
        deprecated.push(format!(
            "the smoke-run exited 125, which {} uses when it cannot run the image, unless the \
             program itself exited 125. --smoke passing such a run is deprecated, and 3.0 will \
             fail the pack. Its messages:{}",
            runtime.binary(),
            crate::proc::quote_output(outcome.stderr.as_bytes(), crate::proc::QUOTED_LINES)
        ));
    }
    // The pack already warned that the binary, an added binary or a staged library needs a
    // version the staged libraries lack. The loader refuses that in the binary and the
    // libraries it loads, which the check above caught, so what is left is an object the
    // program did not load.
    if !will_not_start.is_empty() {
        deprecated.push(format!(
            "--smoke passing a pack that warned of a library version the image lacks is \
             deprecated, and 3.0 will fail the pack. The program started, but this will not: {}",
            will_not_start.join("; ")
        ));
    }
    Ok(deprecated)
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
    if opts.sign {
        supplychain::check_cosign()?;
    }
    // The push returns the pushed image's digest when the registry reports one; a plain push
    // never fails on a missing or mismatched digest — only signing, which needs it, does.
    let (outcome, ms) = timed(|| {
        crate::registry::push_to_registry(&s.tree, reference, &s.cfg, opts.push_untagged)
    })?;
    let crate::registry::Pushed {
        digest: digest_ref,
        by_digest,
    } = outcome;
    s.clock.timings.deliver_ms = Some(ms);
    // An untagged push has no reference but its digest, so that is what the report names, and
    // what a signing failure names as the image to sign by hand.
    let pushed = if opts.push_untagged {
        by_digest
    } else {
        reference.to_string()
    };
    let signed = if opts.sign {
        let (signed, ms) = timed(|| sign_pushed(&pushed, digest_ref, opts))?;
        s.clock.timings.sign_ms = Some(ms);
        Some(signed)
    } else {
        // Nothing reads the digest without --sign, but a registry that names a manifest other
        // than the one just pushed must not pass in silence.
        if let crate::registry::PushedDigest::Mismatch(e) = &digest_ref {
            s.warnings.push(format!("{e:#}"));
        }
        None
    };
    Ok((Delivered::Push { pushed, signed }, s.into_common()))
}

// cosign-sign the pushed image by digest, and — if an SBOM was generated — attach it as a
// signed attestation. Signing by digest (not tag) pins the exact image just pushed. Returns
// the signed digest reference for the report. The image is public by now, so each failure says
// how far signing got.
fn sign_pushed(
    reference: &str,
    digest: crate::registry::PushedDigest,
    opts: &PackOptions,
) -> Result<String> {
    let not_signed = || format!("{reference} was pushed, but it is not signed");
    let digest_ref = digest.for_signing().with_context(not_signed)?;
    supplychain::cosign_sign(&digest_ref).with_context(not_signed)?;
    if let Some(req) = &opts.sbom {
        supplychain::cosign_attest(&digest_ref, &req.path, req.format.cosign_predicate_type())
            .with_context(|| {
                format!("{reference} was pushed and signed, but its SBOM attestation failed")
            })?;
    }
    Ok(digest_ref)
}

// A binary named by a link to a file of another name, such as `/usr/bin/id` to busybox. The
// default entrypoint is the real path, so a program that acts on the name it runs as (busybox,
// toybox, a single-binary coreutils) runs as itself there. A versioned name, such as `python3` for
// `python3.13` or `clang` for `clang-18`, is the real name up to a digit, `.` or `-`, and is
// no such program. `cc` for `ccache` is. `keeps_link` says the tree keeps the named path (a
// link, or what was staged there), which `--entrypoint` can then name. With no image built
// (`--no-build`), `--entrypoint` sets nothing, so the fix is for the image built from the tree.
fn linked_name_warning(
    named: &Path,
    entrypoint: &Path,
    keeps_link: bool,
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
            let flag = match keeps_link {
                true => "",
                false => "--symlinks copy-unsafe ",
            };
            format!("add `{flag}--entrypoint {word}`.")
        }
        // The entrypoint goes into an image config, not a shell, so the prose names the path
        // escaped, and only the command holds the shell word.
        (Some(word), false) => format!(
            "{}make {shown} the entrypoint of the image you build from this tree. \
             `--entrypoint {word}` stops this warning.",
            keep_the_link(keeps_link)
        ),
        (None, _) => {
            // An entrypoint is text, so a path that is not UTF-8 must get a UTF-8 path first.
            let rename = match named.to_str() {
                Some(_) => "",
                None => "give the link a UTF-8 path, as an entrypoint is text, then ",
            };
            let keep = keep_the_link(keeps_link);
            match builds_image {
                true => format!("{rename}{keep}make the link the entrypoint.{NO_COMMAND}"),
                false => format!(
                    "{rename}{keep}make the link the entrypoint of the image you build from \
                     this tree. An --entrypoint flag stops this warning.{NO_COMMAND}"
                ),
            }
        }
    };
    Some(match builds_image {
        true => format!(
            "{shown} is a link to {real}, and the image runs {real}. A program that acts on \
             the name it runs as, such as busybox, runs as {real_name} there. To run it as \
             {name}, {fix}"
        ),
        false => format!(
            "{shown} is a link to {real}, and the staged entrypoint is {real}. A program that \
             acts on the name it runs as, such as busybox, runs as {real_name} when that is the \
             entrypoint. To run it as {name}, {fix}"
        ),
    })
}

const NO_COMMAND: &str =
    " The link's path holds characters that cannot be pasted safely, so no command is given.";

fn keep_the_link(keeps_link: bool) -> &'static str {
    match keeps_link {
        true => "",
        false => "keep the link with `--symlinks copy-unsafe` and ",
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

// Wrap the entrypoint so tini is pid 1: [tini, --, <original entrypoint...>].
fn init_entrypoint(tini: &str, base: Vec<String>) -> Vec<String> {
    [tini.to_string(), "--".to_string()]
        .into_iter()
        .chain(base)
        .collect()
}

// A valid, lowercase Docker tag derived from the binary name.
fn image_tag(binary: &Path) -> String {
    let name = binary
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    format!("scratchsmith/{}:packed", path_component(&name))
}

// `name` as one reference path component, `[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*`. Each other
// character becomes `-`, a run of separators the grammar does not allow becomes one `-`, and a
// leading or trailing separator is dropped. A name that is already valid is kept as it is.
fn path_component(name: &str) -> String {
    let mapped: String = name
        .chars()
        .map(|c| match c {
            'a'..='z' | '0'..='9' | '.' | '_' | '-' => c,
            _ => '-',
        })
        .collect();
    let mut out = String::new();
    let mut sep = String::new();
    for c in mapped.chars() {
        if c.is_ascii_alphanumeric() {
            if !out.is_empty() && !sep.is_empty() {
                let allowed =
                    matches!(sep.as_str(), "." | "_" | "__") || sep.bytes().all(|b| b == b'-');
                out.push_str(if allowed { &sep } else { "-" });
            }
            sep.clear();
            out.push(c);
        } else {
            sep.push(c);
        }
    }
    if out.is_empty() {
        "image".into()
    } else {
        out
    }
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use crate::resolver::tests::{assert_not_found, swap_once, SWAP};
    use crate::test_support::required;

    const NO_GLIBC_ID: &str = "no dynamic glibc /usr/bin/id";

    #[test]
    fn apply_fetched_hands_the_build_to_the_pack_and_keeps_the_users_labels() {
        let source = crate::fetch::PackedSource {
            image_path: "/usr/local/bin/hello".into(),
            report: crate::fetch::SourceReport {
                ecosystem: crate::fetch::Ecosystem::Go,
                spec: "example.com/hello@v1.0.0".into(),
                name: "example.com/hello".into(),
                version: "v1.0.0".into(),
                digest: None,
                builder: "host:go1.24.7".into(),
                verified: vec![],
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
            tempfile::tempdir().unwrap(),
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

    // This host's `/usr/bin/id`, when it is a dynamic glibc ELF: the tests that pack or patch
    // a real glibc program read only this.
    fn glibc_id() -> Option<&'static Path> {
        let id = Path::new("/usr/bin/id");
        let info = resolver::read_elf_info(id).ok()?;
        (info.uses_libc() == Some(Libc::Glibc)).then_some(id)
    }

    // A dynamic glibc program for this host's machine, built in code.
    fn glibc_program() -> resolver::ElfInfo {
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

    // Runs between a `--sysroot` binary's or `--add-binary` file's `locate` and its read
    // (TASK-563).
    thread_local! {
        pub(super) static AFTER_LOCATE: std::cell::Cell<Option<fn(&Path)>> =
            const { std::cell::Cell::new(None) };
    }

    // `f`, with `dir` swapped for a link to `link` after the `locate` it runs.
    fn swapped_after_locate<T>(dir: PathBuf, link: PathBuf, f: impl FnOnce() -> T) -> T {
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
        let mut into = resolver::resolve(bin, &resolver::Sysroot::new(Path::new("/"))).unwrap();
        let libc = into.libs.iter().find(|l| l.soname == "libc.so.6").unwrap();
        let loader = into.interpreter.as_ref().unwrap().source.clone();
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
        into.merge(theirs);
        assert!(
            into.pins.get(&lib).is_some(),
            "the added library is not held"
        );
        // Another shared object of the same type at its path, so only the bytes tell.
        let original = std::fs::read(&lib).unwrap();
        std::fs::remove_file(&lib).unwrap();
        std::fs::copy(&loader, &lib).unwrap();
        let out = base.join("out");
        crate::stager::stage(bin, &into, &out, Default::default()).unwrap();
        let staged = out.join(into.image_path(&lib).strip_prefix("/").unwrap());
        assert!(
            std::fs::read(&staged).unwrap() == original,
            "the added library was not staged from what the resolver read"
        );
    }

    #[test]
    fn a_lookup_cause_escapes_a_raw_line_once_and_keeps_a_quoted_one() {
        // A tool quote is escaped already; a raw cause above it is not.
        let quoted = crate::proc::quote_output(b"locked \x1b[2J\nagain", 20);
        let err = anyhow::anyhow!("dpkg-query -S failed:{quoted}").context("owner of /x\ny");
        let one = lookup_cause(&err, " | ");
        assert!(!one.chars().any(display::breaks_a_line), "{one}");
        assert!(one.contains("owner of /x\\ny"), "{one}");
        assert!(one.contains("failed: | locked \\u{1b}[2J | again"), "{one}");
        assert!(!one.contains("\\\\u{1b}"), "{one}");
        let many = lookup_cause(&err, "\n  | ");
        assert!(
            many.contains("failed:\n  | locked \\u{1b}[2J\n  | again"),
            "{many}"
        );
        assert_eq!(many.lines().count(), 3, "{many}");
    }

    #[test]
    fn a_smoke_run_fails_on_a_version_error_and_warns_on_125_or_a_known_gap() {
        // TASK-346 (F27): 125 and a known gap warn until 3.0.
        let ran = |code, stderr: &str| image::SmokeOutcome {
            code,
            stdout: String::new(),
            stderr: stderr.into(),
        };
        let runtime = image::Runtime::Docker;
        let verdict = |outcome, gaps: &[String]| {
            smoke_verdict(&outcome, None, gaps, runtime).map_err(|e| format!("{e:#}"))
        };
        // The binary ran and chose to exit non-zero: a pass, with no deprecation.
        assert_eq!(verdict(ran(Some(2), "usage: app"), &[]), Ok(Vec::new()));
        // The runtime may not have run the image at all: a pass, with a deprecation line that
        // quotes its messages.
        let lines = verdict(ran(Some(125), "Error response from daemon"), &[]).unwrap();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("exited 125"), "{lines:?}");
        assert!(lines[0].contains("3.0 will fail the pack"), "{lines:?}");
        assert!(lines[0].contains("Error response from daemon"), "{lines:?}");
        // ld.so refused a version the staged libc lacks, with exit 1.
        let line = "/app: /lib/libc.so.6: version `GLIBC_2.38' not found (required by /app)";
        let err = verdict(ran(Some(1), line), &[]).unwrap_err();
        assert!(err.contains("could not start the binary"), "{err}");
        // The pack already warned of a version gap in an object the program did not load: a
        // pass, with a deprecation line.
        let gap = "/opt/tool needs GLIBC_2.38 from libc.so.6, ... so it will not start".to_string();
        let lines = verdict(ran(Some(0), ""), std::slice::from_ref(&gap)).unwrap();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("3.0 will fail the pack"), "{lines:?}");
        assert!(lines[0].contains("/opt/tool needs GLIBC_2.38"), "{lines:?}");
        // Both at once give both lines.
        let both = verdict(ran(Some(125), ""), std::slice::from_ref(&gap)).unwrap();
        assert_eq!(both.len(), 2, "{both:?}");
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

    #[test]
    fn a_glibc_version_the_staged_object_lacks_warns_once_per_object() {
        let versions = |needed: &[(&str, &str)]| resolver::SymbolVersions {
            needed: needed
                .iter()
                .map(|(f, v)| (f.to_string(), v.to_string()))
                .collect(),
            defined: Vec::new(),
        };
        let defines = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        let provided = HashMap::from([
            (
                "libc.so.6".to_string(),
                defines(&["libc.so.6", "GLIBC_2.2.5", "GLIBC_2.34", "GLIBC_2.35"]),
            ),
            ("ld-linux-x86-64.so.2".to_string(), defines(&["GLIBC_2.3"])),
            ("libplain.so.1".to_string(), Vec::new()),
        ]);
        let objects = [
            // Needs two versions libc lacks: named once, by the higher one.
            (
                PathBuf::from("/app/new"),
                versions(&[
                    ("libc.so.6", "GLIBC_2.34"),
                    ("libc.so.6", "GLIBC_2.38"),
                    ("libc.so.6", "GLIBC_2.36"),
                ]),
            ),
            // Everything it needs is there, from libc and from the loader.
            (
                PathBuf::from("/app/old"),
                versions(&[
                    ("libc.so.6", "GLIBC_2.2.5"),
                    ("ld-linux-x86-64.so.2", "GLIBC_2.3"),
                ]),
            ),
            // Not glibc's, and from a file this pack did not stage: neither is checked here.
            (
                PathBuf::from("/app/cxx"),
                versions(&[
                    ("libstdc++.so.6", "GLIBCXX_3.4.30"),
                    ("libgone.so.1", "GLIBC_2.99"),
                ]),
            ),
            // ld.so accepts any version from an object that defines none.
            (
                PathBuf::from("/app/plain"),
                versions(&[("libplain.so.1", "GLIBC_2.99")]),
            ),
            // A version with no number still breaks the start.
            (
                PathBuf::from("/app/relr"),
                versions(&[("libc.so.6", "GLIBC_ABI_DT_RELR")]),
            ),
        ];
        let objects: Vec<_> = objects.iter().map(|(p, v)| (p.as_path(), v)).collect();
        let provided = provided
            .iter()
            .map(|(name, defined)| (name.clone(), defined.as_slice()))
            .collect();
        let warnings = glibc_gaps(&objects, &provided);
        assert_eq!(
            warnings,
            [
                "/app/new needs GLIBC_2.38 from libc.so.6, which the staged libc.so.6 does not \
                 define (the newest version the staged libc.so.6 defines is GLIBC_2.35), so it \
                 will not start. Pack on a host whose glibc is 2.38 or newer",
                "/app/relr needs GLIBC_ABI_DT_RELR from libc.so.6, which the staged libc.so.6 \
                 does not define (the newest version the staged libc.so.6 defines is \
                 GLIBC_2.35), so it will not start. Pack on a host with a newer glibc",
            ]
        );
        // A path is escaped: the text report prints warnings as they are.
        let odd_versions = versions(&[("libc.so.6", "GLIBC_2.99")]);
        let odd = vec![(Path::new("/app/a\nb"), &odd_versions)];
        let warnings = glibc_gaps(&odd, &provided);
        assert!(warnings[0].starts_with("/app/a\\nb needs"), "{warnings:?}");
    }

    // Under `--sysroot` the database is the root's: a root with none is named as the one
    // that has none, never this host.
    #[test]
    fn a_sysroot_with_no_database_is_named_in_the_warning_and_the_error() {
        use crate::packages::PackagesOutput::{Image, Report};
        let root = Path::new("/srv/root");
        let mut warnings = Vec::new();
        let report = PackagesSelection::from_outputs(&[Report]).unwrap();
        lookup_owners(
            &[],
            &[],
            report,
            root,
            || None,
            (false, false),
            &mut warnings,
        )
        .unwrap();
        assert_eq!(
            warnings,
            [
                "--packages: --sysroot /srv/root has no dpkg or rpm database, so the report names \
              no packages"
            ]
        );
        let image = PackagesSelection::from_outputs(&[Image]).unwrap();
        let err = lookup_owners(
            &[],
            &[],
            image,
            root,
            || None,
            (false, false),
            &mut warnings,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("and --sysroot /srv/root has neither"),
            "{err}"
        );
    }

    #[test]
    fn a_foreign_strip_takes_the_target_strip_then_llvm_strip_then_refuses() {
        use goblin::elf::header::{EM_AARCH64, EM_X86_64};
        let main = glibc_program();
        let app = Path::new("/app");
        let host = strip_program(app, &main, true, |_| false).unwrap();
        assert_eq!(host, "strip");
        let (other, triplet) = if main.machine == EM_AARCH64 {
            (EM_X86_64, "x86_64-linux-gnu")
        } else {
            (EM_AARCH64, "aarch64-linux-gnu")
        };
        let foreign = resolver::ElfInfo {
            machine: other,
            ..main.clone()
        };
        let both = strip_program(app, &foreign, true, |_| true).unwrap();
        assert_eq!(both, format!("{triplet}-strip"));
        let llvm = strip_program(app, &foreign, true, |p| p == "llvm-strip").unwrap();
        assert_eq!(llvm, "llvm-strip");
        let err = strip_program(app, &foreign, true, |_| false).unwrap_err();
        assert!(crate::error::is_usage(&err));
        let shown = format!("{err:#}");
        assert!(
            shown.contains(&format!("{triplet}-strip or llvm-strip")),
            "{shown}"
        );
        // Without --sysroot the combination already failed, with exit 1, and still does.
        let err = strip_program(app, &foreign, false, |_| false).unwrap_err();
        assert!(!crate::error::is_usage(&err));
    }

    // `--sysroot` refuses what it does not cover, as a usage error that names the cause.
    #[test]
    fn a_sysroot_pack_refuses_musl_and_an_unsupported_architecture() {
        let main = glibc_program();
        let root = Path::new("/srv/root");
        let refuse = |info: &resolver::ElfInfo| refuse_for_sysroot(Path::new("/app"), info, root);
        assert!(refuse(&main).is_ok());
        let musl = resolver::ElfInfo {
            interpreter: Some("/lib/ld-musl-x86_64.so.1".to_string()),
            ..main.clone()
        };
        let err = refuse(&musl).unwrap_err();
        assert!(crate::error::is_usage(&err));
        assert!(format!("{err:#}").contains("/app uses musl"), "{err:#}");
        let other = resolver::ElfInfo {
            machine: if main.machine == goblin::elf::header::EM_AARCH64 {
                goblin::elf::header::EM_X86_64
            } else {
                goblin::elf::header::EM_AARCH64
            },
            ..main.clone()
        };
        // The other of the two supported machines packs; any other machine is refused.
        assert!(refuse(&other).is_ok());
        let riscv = resolver::ElfInfo {
            machine: goblin::elf::header::EM_RISCV,
            ..main.clone()
        };
        let err = refuse(&riscv).unwrap_err();
        assert!(crate::error::is_usage(&err));
        assert!(format!("{err:#}").contains("only for x86_64"), "{err:#}");
        // A static ELF of another machine loads nothing from the root, so it packs.
        let riscv_static = resolver::ElfInfo {
            interpreter: None,
            ..riscv
        };
        assert!(refuse(&riscv_static).is_ok());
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
        };
        let plain = glibc_program();
        let moved = add(Path::new("/usr/local/bin/tool"));
        // No `$ORIGIN`: any destination works.
        assert!(origin_fits(&plain, &moved, &src, "t").is_ok());
        for origin in ["$ORIGIN/../lib", "${ORIGIN}/../lib"] {
            let info = resolver::ElfInfo {
                runpaths: vec![origin.to_string()],
                ..plain.clone()
            };
            let err = origin_fits(&info, &moved, &src, "t")
                .unwrap_err()
                .to_string();
            assert!(
                err.contains(&format!("`--add-binary t:{}`", src.display())),
                "{err}"
            );
            // Its real directory, under another name, is fine.
            assert!(origin_fits(&info, &add(&dir.join("tool2")), &src, "t").is_ok());
        }
        let rpath = resolver::ElfInfo {
            rpaths: vec!["$ORIGIN".to_string()],
            ..plain.clone()
        };
        assert!(origin_fits(&rpath, &moved, &src, "t").is_err());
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
            notes: vec!["a note".to_string()],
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
            to: None,
        };
        let mut into = resolver::Resolution {
            edges: vec![edge("/bin/main", "libc.so.6")],
            hints: vec!["our hint".to_string()],
            arch_warnings: vec!["our warning".to_string()],
            elf_types: [(PathBuf::from("/lib/libshared.so.1"), 3)].into(),
            ..Default::default()
        };
        let theirs = resolver::Resolution {
            edges: vec![edge("/bin/added", "libz.so.1")],
            hints: vec!["their hint".to_string()],
            arch_warnings: vec!["their warning".to_string()],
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
    fn a_binary_built_for_this_hosts_glibc_packs_with_no_version_warning() {
        let id = required!(glibc_id(), NO_GLIBC_ID);
        let resolution = resolver::resolve(id, &Sysroot::new("/")).unwrap();
        assert_eq!(
            glibc_version_warnings(id, &[], &resolution),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_binary_that_needs_a_newer_glibc_than_the_staged_one_is_named() {
        // /usr/bin/id with one needed `GLIBC_2.x` name rewritten to `GLIBC_2.99`, in place
        // and at the same length, so only the version it needs changes.
        let id = required!(glibc_id(), NO_GLIBC_ID);
        let bytes = id_needing_glibc_2_99(id);
        let dir = tempfile::tempdir().unwrap();
        let binary = dir.path().join("id");
        std::fs::write(&binary, &bytes).unwrap();
        let resolution = resolver::resolve(id, &Sysroot::new("/")).unwrap();
        let warnings = glibc_version_warnings(&binary, &[], &resolution);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        // From libc.so.6 on most hosts, but the loader is the other glibc object it can name.
        let expected = format!("{} needs GLIBC_2.99 from ", binary.display());
        assert!(warnings[0].starts_with(&expected), "{warnings:?}");
        assert!(
            warnings[0].ends_with("glibc is 2.99 or newer"),
            "{warnings:?}"
        );
    }

    #[test]
    fn an_apk_host_is_named_when_packages_cannot_be_read() {
        let apk = no_records_error("sbom", true, "this host");
        assert!(
            apk.contains("this host uses apk, which `--packages` does not read yet"),
            "{apk}"
        );
        assert!(
            apk.ends_with("Remove sbom from --packages to pack without it"),
            "{apk}"
        );
        assert!(no_records_error("sbom", false, "this host").contains("this host has neither"));
        assert!(no_database_warning(true, "this host").contains("uses apk"));
        assert!(no_database_warning(false, "this host").contains("no dpkg or rpm database"));
        assert_eq!(database_owner(Path::new("/")), "this host");
        assert_eq!(database_owner(Path::new("/srv/r")), "--sysroot /srv/r");
    }

    #[test]
    fn the_no_database_errors_keep_their_full_text() {
        assert_eq!(
            no_records_error("sbom", true, "this host"),
            "--packages sbom needs a dpkg or rpm database to name the packages, and this host \
             uses apk, which `--packages` does not read yet. Remove sbom from --packages to pack \
             without it"
        );
        assert_eq!(
            no_records_error("image", false, "--sysroot /srv/r"),
            "--packages image needs a dpkg or rpm database to name the packages, and --sysroot \
             /srv/r has neither. Remove image from --packages to pack without it"
        );
        assert_eq!(
            missing_tool_error(
                "sbom",
                "this host has a rpm database, but this host has no `rpm` to read it",
                "rpm"
            ),
            "--packages sbom needs a dpkg or rpm database to name the packages, and this host has \
             a rpm database, but this host has no `rpm` to read it. Install rpm on this host, or \
             remove sbom from --packages to pack without it"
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
            packages: None,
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
            let engine = Delivered::EngineLoad {
                tag: "app:1".into(),
                smoked,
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
            signed: s("r/x@sha256:0"),
        };
        assert_eq!(
            fields(report(push, common(), &Root::host(), None)),
            (None, None, s("r/x:1"), None, None, s("r/x@sha256:0"))
        );
    }

    #[test]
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
        let none = PackOptions::default();
        let cases = [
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
        let tmp = tempfile::tempdir().unwrap();
        let go = tmp.path().join("go-program");
        let payload = crate::resolver::tests::go_payload(64, 16);
        std::fs::write(
            &go,
            crate::resolver::tests::go_elf(&payload, 0x1000, 4, Some(SHT_PROGBITS)),
        )
        .unwrap();
        let gate = Some(crate::supplychain::ScanRequest {
            fail_on: Some(crate::supplychain::Severity::High),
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
        let err = refuse_upx_scan_gate_on_go(&go, &both).unwrap_err();
        assert!(err.to_string().contains("for a Go program"), "{err}");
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
            check_output_dir(out).unwrap();
        }
        std::fs::write(real.join("old"), b"x").unwrap();
        for out in [&link, &with_slash] {
            let err = check_output_dir(out).unwrap_err().to_string();
            assert!(err.contains("is not empty"), "{}: {err}", out.display());
        }
    }

    #[test]
    fn an_absent_output_dir_is_created_and_one_that_appears_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("a/b/rootfs");
        check_output_dir(&out).unwrap();
        assert!(out.is_dir(), "the check claims an absent directory");
        // What a racing writer leaves between the lookup and the claim.
        let err = claim_output_dir(&out).unwrap_err().to_string();
        assert!(err.contains("Choose another directory"), "{err}");
    }

    #[test]
    fn an_output_path_you_typed_is_escaped_in_its_error() {
        // A name can hold a line break that would forge a line of output, and an honest
        // apostrophe shows escaped like every other quoted path.
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("John's\nout");
        std::fs::write(&out, b"x").unwrap();
        let err = check_output_dir(&out).unwrap_err().to_string();
        assert!(err.contains("John\\'s\\nout"), "{err}");
        assert!(!err.contains('\n'), "{err}");
    }

    #[test]
    fn a_host_that_cannot_name_packages_fails_only_what_asked_for_records() {
        use crate::packages::PackagesOutput::{Image, None as Off, Report, Sbom};
        let select = |outputs: &[_]| PackagesSelection::from_outputs(outputs).unwrap();
        // No dpkg and no rpm on this "host", whatever the real one has.
        let lookup = |selection: &PackagesSelection| {
            let mut warnings = Vec::new();
            let result = lookup_owners(
                &[],
                &[],
                *selection,
                Path::new("/"),
                || None,
                (false, false),
                &mut warnings,
            );
            (result.map(|(_, owners)| owners), warnings)
        };

        // The default is on for every pack with a JSON report, `--sbom` or `--scan`: it must
        // not fail one, or say anything. Its `sbom` output included, on either report.
        let default = PackagesSelection::default();
        assert!(default.sbom, "the default must include sbom");
        for selection in [default, default.for_text_report()] {
            let (result, warnings) = lookup(&selection);
            assert!(
                matches!(result, Ok(None)) && warnings.is_empty(),
                "{warnings:?}"
            );
        }
        // Off is off, down to the probe: `none` must not even ask whether dpkg is there.
        let mut warnings = Vec::new();
        let probe = || -> Option<packages::Manager> { panic!("--packages none probed the host") };
        let result = lookup_owners(
            &[],
            &[],
            select(&[Off]),
            Path::new("/"),
            probe,
            (false, false),
            &mut warnings,
        );
        assert!(matches!(result, Ok((_, None))) && warnings.is_empty());
        // An explicit report cannot be filled, and says so, and the pack goes on.
        let (result, warnings) = lookup(&select(&[Report]));
        assert!(matches!(result, Ok(None)));
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        // An SBOM or an image that was asked to carry the data must not ship without it.
        for (outputs, named) in [
            (&[Sbom][..], "--packages sbom "),
            (&[Image][..], "--packages image "),
            (&[Report, Sbom, Image][..], "--packages sbom,image "),
        ] {
            let (result, _) = lookup(&select(outputs));
            let err = format!("{:#}", result.expect_err("records were asked for"));
            assert!(err.contains(named) && err.contains("dpkg or rpm"), "{err}");
        }

        // "Not known" and "known to be none" must stay apart in the report.
        let on = PackagesSelection::default();
        assert_eq!(report_packages(&on, None), None);
        assert_eq!(report_packages(&on, Some(Owners::default())), Some(vec![]));
        assert_eq!(
            report_packages(&select(&[Image]), Some(Owners::default())),
            None
        );
    }

    #[test]
    fn an_sbom_output_with_no_reader_is_dropped_with_a_warning() {
        use crate::packages::PackagesOutput::{Image, Report, Sbom};
        let select = |outputs: &[_]| PackagesSelection::from_outputs(outputs).unwrap();
        let drop = |selection, reads_tree| {
            let mut warnings = Vec::new();
            (
                drop_unread_sbom(selection, reads_tree, &mut warnings),
                warnings,
            )
        };

        // Neither syft nor grype runs: `sbom` goes, and with it the only reason to look up.
        let (kept, warnings) = drop(select(&[Sbom]), false);
        assert!(!kept.any() && !kept.needs_records());
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("--packages sbom") && warnings[0].contains("--scan"));
        // The other outputs are kept as they were.
        let (kept, warnings) = drop(select(&[Report, Sbom, Image]), false);
        assert!(kept.report && kept.image && !kept.sbom);
        assert_eq!(warnings.len(), 1);

        // A reader is on, or `sbom` was not asked for: nothing changes and nothing is said.
        for (selection, reads_tree) in [
            (select(&[Report, Sbom]), true),
            (select(&[Report, Image]), false),
            (PackagesSelection::default(), true),
        ] {
            let (kept, warnings) = drop(selection, reads_tree);
            assert_eq!(kept, selection);
            assert!(warnings.is_empty(), "{warnings:?}");
        }

        // The default `sbom` with no reader goes too, but quietly: the user did not ask for it.
        let default = PackagesSelection::default();
        assert!(default.sbom, "the default must include sbom");
        let (kept, warnings) = drop(default, false);
        assert!(kept.report && !kept.sbom && !kept.explicit);
        assert!(warnings.is_empty(), "{warnings:?}");
        // With the text report too, so a default text pack looks nothing up.
        let (kept, warnings) = drop(default.for_text_report(), false);
        assert!(!kept.any() && warnings.is_empty(), "{warnings:?}");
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
        let host = |lib: &str| std::fs::canonicalize(Path::new("/lib/x86_64-linux-gnu").join(lib));
        let libz = optional!(
            host("libz.so.1").ok(),
            "no host libz to read a DT_SONAME from"
        );
        let libm = optional!(host("libm.so.6").ok(), "no host libm to swap in");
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
                    uses_dlopen: false,
                    e_type: goblin::elf::header::ET_DYN,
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
        std::fs::copy(libm, &swap).unwrap();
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
    fn read_object(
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
            uses_dlopen: false,
            e_type: goblin::elf::header::ET_DYN,
            libc,
        };
        let versions = resolver::SymbolVersions {
            needed: needed
                .iter()
                .map(|(file, version)| ((*file).into(), (*version).into()))
                .collect(),
            defined: defined.iter().map(|v| (*v).into()).collect(),
        };
        resolver::Object { info, versions }
    }

    fn with_read_libs(dir: &Path, libs: Vec<(&str, resolver::Object)>) -> resolver::Resolution {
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

    fn program(interpreter: &str) -> resolver::ElfInfo {
        resolver::ElfInfo {
            interpreter: Some(interpreter.into()),
            ..read_object(None, &[], &[]).info
        }
    }

    #[test]
    fn the_glibc_check_judges_what_the_resolver_read_of_each_library() {
        let dir = tempfile::tempdir().unwrap();
        let libc = read_object(None, &[], &["libc.so.6", "GLIBC_2.2.5", "GLIBC_2.17"]);
        let lib = read_object(None, &[("libc.so.6", "GLIBC_2.99")], &[]);
        let res = with_read_libs(dir.path(), vec![("libc.so.6", libc), ("libx.so.1", lib)]);
        let warnings = glibc_version_warnings(&dir.path().join("exe"), &[], &res);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("GLIBC_2.99"), "{warnings:?}");
    }

    #[test]
    fn an_added_programs_glibc_library_in_a_musl_image_is_judged_by_what_was_read() {
        let dir = tempfile::tempdir().unwrap();
        let lib = read_object(None, &[("libc.so.6", "GLIBC_2.17")], &[]);
        let theirs = with_read_libs(dir.path(), vec![("libx.so.1", lib)]);
        let main = program("/lib/ld-musl-x86_64.so.1");
        let added = dir.path().join("added");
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
        let added = dir.path().join("added");
        let err = added_libs_fit(Path::new("/app"), &main, &added, &theirs, "added")
            .expect_err("the library read is musl's");
        assert!(format!("{err:#}").contains("loads musl through"), "{err:#}");
    }

    #[test]
    fn an_added_programs_library_keeps_its_dt_soname_for_the_gate() {
        // An --add-binary walk's libraries join the packed one's with what their walk read, so
        // a library named by another link is still denied by its DT_SONAME.
        let mut into = resolution(&[]);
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
            uses_dlopen: false,
            e_type: goblin::elf::header::ET_DYN,
            libc: None,
        };
        let versions = Default::default();
        // Their walk pins what it read, as a real walk does, so the record survives only when
        // the pins merge comes after the record loops.
        theirs
            .pins
            .insert(lib.clone(), Some(resolver::Pin::Digest([7; 32])));
        theirs
            .objects
            .insert(lib, resolver::Object { info, versions });
        into.merge(theirs);
        let denied = check_lib_policy(
            &into,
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
        let mut into = resolution(&[]);
        let path = PathBuf::from("/opt/shared/data.bin");
        into.pins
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
            uses_dlopen: false,
            e_type: goblin::elf::header::ET_DYN,
            libc: None,
        };
        let versions = Default::default();
        theirs
            .objects
            .insert(path.clone(), resolver::Object { info, versions });
        theirs
            .elf_types
            .insert(path.clone(), goblin::elf::header::ET_DYN);
        into.merge(theirs);
        assert!(
            !into.objects.contains_key(&path),
            "a record of other bytes than the pinned ones was kept"
        );
        // Its type goes with its record: an ELF type with no record trips `object_of`.
        assert!(!into.elf_types.contains_key(&path), "{:?}", into.elf_types);
        assert!(object_of(&into, &path).is_none());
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
        let versions = Default::default();
        let object = resolver::Object { info, versions };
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
        }];
        assert!(deny(&res, "libcompress.so.9"));
        // An edge that did not resolve ships nothing.
        res.edges[0].to = None;
        assert!(!deny(&res, "libcompress.so.9"));
    }

    #[test]
    fn tag_is_lowercase_and_namespaced() {
        assert_eq!(
            image_tag(Path::new("/usr/bin/MyApp")),
            "scratchsmith/myapp:packed"
        );
    }

    #[test]
    fn the_default_tag_is_a_valid_reference_for_any_name() {
        // TASK-210. Each of these gave an invalid reference before.
        for (name, want) in [
            ("c++filt", "c--filt"),
            ("my app", "my-app"),
            (".hidden", "hidden"),
            ("naïve", "na-ve"),
            ("Ünïcode-tool", "n-code-tool"),
            ("a._b", "a-b"),
            ("a___b", "a-b"),
            ("+++", "image"),
            ("x86_64-linux-gnu-g++", "x86_64-linux-gnu-g"),
        ] {
            let tag = image_tag(&Path::new("/usr/bin").join(name));
            assert_eq!(tag, format!("scratchsmith/{want}:packed"), "{name}");
            tag.parse::<oci_client::Reference>()
                .unwrap_or_else(|e| panic!("{name}: {tag}: {e}"));
        }
    }

    #[test]
    fn a_tag_that_is_valid_today_is_unchanged() {
        for name in [
            "myapp",
            "my-app",
            "my--app",
            "my_app",
            "my__app",
            "ld.so",
            "python3.12",
        ] {
            assert_eq!(
                image_tag(&Path::new("/usr/bin").join(name)),
                format!("scratchsmith/{name}:packed")
            );
        }
    }

    #[test]
    fn a_link_to_a_program_of_another_name_names_the_entrypoint_that_runs_it() {
        // TASK-564: `/usr/bin/id` to busybox. Copied, the image has no `/usr/bin/id`, so the
        // fix keeps the link as well.
        let (named, real) = (Path::new("/usr/bin/id"), Path::new("/bin/busybox"));
        let copied = linked_name_warning(named, real, false, true).expect("a warning");
        assert!(
            copied.starts_with("/usr/bin/id is a link to /bin/busybox, and the image runs"),
            "{copied}"
        );
        assert!(
            copied.contains("add `--symlinks copy-unsafe --entrypoint /usr/bin/id`"),
            "{copied}"
        );
        let kept = linked_name_warning(named, real, true, true).expect("a warning");
        assert!(kept.contains("add `--entrypoint /usr/bin/id`"), "{kept}");
        // TASK-615: `--no-build` builds no image, so the warning names none it runs.
        let staged = linked_name_warning(named, real, false, false).expect("a warning");
        assert!(
            staged.starts_with("/usr/bin/id is a link to /bin/busybox, and the staged entrypoint"),
            "{staged}"
        );
        let fix = "keep the link with `--symlinks copy-unsafe` and make /usr/bin/id the entrypoint";
        assert!(staged.contains(fix), "{staged}");
        assert!(!staged.contains("the image runs"), "{staged}");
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
                linked_name_warning(&link, &to, false, true),
                None,
                "{link:?}"
            );
        }
        assert_eq!(linked_name_warning(real, real, false, true), None);
        // A name the real one only starts with is another program, such as ccache's `cc`.
        let cc = Path::new("/usr/lib/ccache/cc");
        assert!(linked_name_warning(cc, Path::new("/usr/bin/ccache"), true, true).is_some());
        // A name from the file system is escaped, as every printed path is.
        let odd = linked_name_warning(Path::new("/bin/\x1b[2Jx"), real, false, true).unwrap();
        assert!(!odd.contains('\x1b'), "{odd}");
        // TASK-587: the fix is one shell word, so a path with a space pastes.
        let spaced = linked_name_warning(Path::new("/my apps/id"), real, true, true).unwrap();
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
            for (keeps_link, builds_image) in
                [(false, true), (true, true), (false, false), (true, false)]
            {
                let w = linked_name_warning(named, real, keeps_link, builds_image).unwrap();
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
            linked_name_warning(quoted, real, false, false).unwrap(),
            "/srv/\\';touch /tmp/PWNED;\\'/id is a link to /bin/busybox, and the staged entrypoint \
             is /bin/busybox. A program that acts on the name it runs as, such as busybox, runs as \
             busybox when that is the entrypoint. To run it as id, keep the link with \
             `--symlinks copy-unsafe` and make the link the entrypoint of the image you build \
             from this tree. An --entrypoint flag stops this warning. The link's path holds \
             characters that cannot be pasted safely, so no command is given."
        );
        // A backtick in the real path cannot forge a span either.
        let w = linked_name_warning(
            Path::new("/usr/bin/id"),
            Path::new("/opt/`x`/busybox"),
            true,
            true,
        )
        .unwrap();
        let spans: Vec<&str> = w.split('`').skip(1).step_by(2).collect();
        assert_eq!(spans, ["--entrypoint /usr/bin/id"], "{w}");
        // A name that pastes keeps its command, quoted so its space is part of the word.
        let w = linked_name_warning(Path::new("/my apps/id"), real, true, true).unwrap();
        assert!(w.contains("add `--entrypoint '/my apps/id'`."), "{w}");
        let w = linked_name_warning(Path::new("/my apps/id"), real, true, false).unwrap();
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
        use std::os::unix::ffi::OsStrExt;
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
    fn init_wraps_the_entrypoint_with_tini() {
        assert_eq!(
            init_entrypoint("/tini", vec!["/app".into(), "--serve".into()]),
            vec!["/tini", "--", "/app", "--serve"]
        );
    }

    // Shorthand for the warning over one staged locale and one env entry.
    fn locale_warning(env: &[&str]) -> Option<String> {
        let locales = vec!["en_US.UTF-8".to_string()];
        let env: Vec<String> = env.iter().map(|e| (*e).to_string()).collect();
        locale_env_warning(&locales, &env)
    }

    #[test]
    fn staged_locale_without_any_selector_warns() {
        let warning = locale_warning(&[]).expect("a staged locale needs a selector");
        assert!(warning.contains("LANG=en_US.UTF-8"), "{warning}");
        // No locale staged means nothing to select, so there is nothing to say.
        assert!(locale_env_warning(&[], &[]).is_none());
    }

    #[test]
    fn a_selector_naming_the_staged_locale_is_quiet() {
        assert!(locale_warning(&["LANG=en_US.UTF-8"]).is_none());
        assert!(locale_warning(&["LC_ALL=en_US.UTF-8"]).is_none());
        // glibc reads each per-category LC_* as well, so one of those selects it too.
        assert!(locale_warning(&["LC_TIME=en_US.UTF-8"]).is_none());
        // glibc treats en_US.utf8 and en_US.UTF-8 as one locale, so the codeset punctuation
        // and the case must not decide this.
        assert!(locale_warning(&["LANG=en_us.utf8"]).is_none());
        // An empty value selects nothing, so it reads as no selector at all.
        assert!(locale_warning(&["LANG="]).is_some());
    }

    #[test]
    fn a_selector_naming_an_unstaged_locale_warns() {
        // The invisible failure this feature exists to prevent: the image selects a locale
        // whose data it does not carry, so glibc silently falls back to C.
        let warning = locale_warning(&["LANG=fr_FR.UTF-8"]).expect("mismatch must warn");
        assert!(warning.contains("fr_FR.UTF-8"), "{warning}");
        assert!(warning.contains("en_US.UTF-8"), "{warning}");
        // A per-category selector naming an unstaged locale fails for that category alone,
        // which is just as invisible.
        assert!(locale_warning(&["LANG=en_US.UTF-8", "LC_TIME=fr_FR.UTF-8"]).is_some());
        // C and POSIX need no data on disk, so selecting one is never a mismatch.
        assert!(locale_warning(&["LANG=C"]).is_none());
        assert!(locale_warning(&["LC_ALL=POSIX"]).is_none());
        assert!(locale_warning(&["LANG=C.UTF-8"]).is_none());
    }

    #[test]
    fn locale_names_normalize_down_to_what_glibc_sees() {
        assert_eq!(
            normalize_locale("en_US.UTF-8"),
            normalize_locale("en_us.utf8")
        );
        // A modifier is part of the identity, and a missing codeset is not the same locale.
        assert_ne!(normalize_locale("de_DE.UTF-8"), normalize_locale("de_DE"));
        assert_ne!(
            normalize_locale("de_DE.UTF-8@euro"),
            normalize_locale("de_DE.UTF-8")
        );
    }

    #[test]
    fn upx_with_an_sbom_or_a_scan_is_deprecated() {
        // TASK-387 (F301, decision-079): warned now, refused in 3.0.
        let sbom = || {
            Some(crate::supplychain::SbomRequest {
                path: "sbom.json".into(),
                format: crate::supplychain::SbomFormat::CyclonedxJson,
            })
        };
        let scan = || Some(crate::supplychain::ScanRequest { fail_on: None });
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

    // TASK-563. A pack holds its `--sysroot` root: each `open_in` and `lstat_in` in the root
    // starts from that one fd, so none of them looks the root's path up again during the pack.
    #[test]
    fn a_sysroot_pack_opens_its_root_once() {
        let bin = required!(glibc_id(), NO_GLIBC_ID);
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let root = base.join("root");
        // The host's files for `id`, copied to the same paths in the root.
        let mirror = |path: &Path| {
            let at = root.join(path.strip_prefix("/").unwrap());
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::copy(path, &at).unwrap();
        };
        let resolution = resolver::resolve(bin, &Sysroot::new("/")).unwrap();
        let interp = resolution.interpreter.as_ref().expect("a dynamic id");
        mirror(Path::new(&interp.image_path));
        for lib in &resolution.libs {
            mirror(&lib.path);
            let soname = lib.path.with_file_name(&lib.soname);
            if soname != lib.path && soname.exists() {
                mirror(&soname);
            }
        }
        let opts = PackOptions {
            sysroot: Root::new(root.clone()),
            ..Default::default()
        };
        let opens = || crate::resolver::ROOT_OPENS.with(std::cell::Cell::get);
        let before = opens();
        pack(bin, &opts, Sink::Rootfs(base.join("out"))).unwrap();
        assert_eq!(opens(), before, "the root was opened again by its path");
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

    // TASK-563. The --upx scan-gate check reads the binary inside the root.
    #[test]
    fn the_upx_scan_gate_check_reads_the_binary_in_the_root() {
        use goblin::elf::section_header::SHT_PROGBITS;
        let (_tmp, root, host) = crate::resolver::tests::climbing_root();
        let payload = crate::resolver::tests::go_payload(64, 16);
        let go = crate::resolver::tests::go_elf(&payload, 0x1000, 4, Some(SHT_PROGBITS));
        std::fs::write(host.join("go"), &go).unwrap();
        std::fs::create_dir_all(root.join("in")).unwrap();
        std::fs::write(root.join("in/go"), &go).unwrap();
        let opts = PackOptions {
            upx: true,
            scan: Some(crate::supplychain::ScanRequest {
                fail_on: Some(crate::supplychain::Severity::High),
            }),
            sysroot: Root::new(root.clone()),
            ..PackOptions::default()
        };
        let err = refuse_upx_scan_gate_on_go(&root.join("in/go"), &opts).unwrap_err();
        assert!(err.is::<crate::error::UsageError>(), "{err:#}");
        let err = refuse_upx_scan_gate_on_go(&root.join("d/go"), &opts).unwrap_err();
        assert_not_found(&err);
    }

    // `id`, needing GLIBC_2.99 in place of one two-digit GLIBC_2.x version.
    fn id_needing_glibc_2_99(id: &Path) -> Vec<u8> {
        let mut bytes = std::fs::read(id).unwrap();
        let at = bytes
            .windows(11)
            .position(|w| {
                w.starts_with(b"GLIBC_2.") && w[8..10].iter().all(u8::is_ascii_digit) && w[10] == 0
            })
            .expect("id needs a two-digit GLIBC_2.x version");
        bytes[at + 8..at + 10].copy_from_slice(b"99");
        bytes
    }

    // TASK-563. The glibc version check reads the binary inside the root.
    #[test]
    fn the_glibc_version_check_reads_the_binary_in_the_root() {
        let bin = required!(glibc_id(), NO_GLIBC_ID);
        let (_tmp, root, host) = crate::resolver::tests::climbing_root();
        let id = id_needing_glibc_2_99(bin);
        std::fs::write(host.join("id"), &id).unwrap();
        std::fs::create_dir_all(root.join("in")).unwrap();
        std::fs::write(root.join("in/id"), &id).unwrap();
        let mut resolution = resolver::resolve(bin, &Sysroot::new("/")).unwrap();
        resolution.sysroot = Root::new(root.clone());
        let warnings = glibc_version_warnings(&root.join("in/id"), &[], &resolution);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        let warnings = glibc_version_warnings(&root.join("d/id"), &[], &resolution);
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    // TASK-563. The musl check of an --add-binary file reads it inside the root.
    #[test]
    fn the_added_file_libc_check_reads_it_in_the_root() {
        let bin = required!(glibc_id(), NO_GLIBC_ID);
        let (_tmp, root, host) = crate::resolver::tests::climbing_root();
        let id = std::fs::read(bin).unwrap();
        std::fs::write(host.join("lib.so"), &id).unwrap();
        std::fs::create_dir_all(root.join("in")).unwrap();
        std::fs::write(root.join("in/lib.so"), &id).unwrap();
        let mut main = resolver::read_elf_info(bin).unwrap();
        main.interpreter = Some("/lib/ld-musl-x86_64.so.1".into());
        let theirs = resolver::Resolution {
            sysroot: Root::new(root.clone()),
            ..Default::default()
        };
        let bin = Path::new("/app");
        let fits = |added: &Path| added_libs_fit(bin, &main, added, &theirs, "x");
        let err = fits(&root.join("in/lib.so")).unwrap_err();
        assert!(err.to_string().contains("loads glibc"), "{err:#}");
        fits(&root.join("d/lib.so")).unwrap();
    }

    // TASK-563. An apk database is looked for inside the root.
    #[test]
    fn the_apk_database_is_looked_for_in_the_root() {
        use crate::packages::PackagesOutput::Report;
        let (_tmp, root, host) = crate::resolver::tests::climbing_root();
        let db = host.join("apk/db/installed");
        std::fs::create_dir_all(db.parent().unwrap()).unwrap();
        std::fs::write(&db, b"").unwrap();
        std::fs::create_dir_all(root.join("lib")).unwrap();
        std::os::unix::fs::symlink("../d/apk", root.join("lib/apk")).unwrap();
        let mut warnings = Vec::new();
        let report = PackagesSelection::from_outputs(&[Report]).unwrap();
        lookup_owners(
            &[],
            &[],
            report,
            &root,
            || None,
            (false, false),
            &mut warnings,
        )
        .unwrap();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("no dpkg or rpm database"),
            "{warnings:?}"
        );
        // The control: the same database really in the root is found.
        std::fs::remove_file(root.join("lib/apk")).unwrap();
        std::fs::create_dir_all(root.join("lib/apk/db")).unwrap();
        std::fs::write(root.join("lib/apk/db/installed"), b"").unwrap();
        let mut warnings = Vec::new();
        lookup_owners(
            &[],
            &[],
            report,
            &root,
            || None,
            (false, false),
            &mut warnings,
        )
        .unwrap();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("uses apk"), "{warnings:?}");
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
        let main = resolver::read_elf_info(id).unwrap();
        let added = [AddFile {
            src: root.join("app/tool"),
            dst: PathBuf::from("/tool"),
        }];
        let mut resolution = resolver::Resolution::default();
        let result = swapped_after_locate(root.join("app"), base.join("host"), || {
            add_binary_libs(
                Path::new("/app"),
                &main,
                &mut resolution,
                &added,
                &Sysroot::new(&root),
            )
        });
        let err = result.unwrap_err();
        assert_not_found(&err);
        assert!(
            !format!("{err:#}").contains("add it with --add-file"),
            "{err:#}"
        );
    }

    // TASK-563. The glibc version check finds an added file inside the root.
    #[test]
    fn the_glibc_version_check_finds_an_added_file_in_the_root() {
        let bin = required!(glibc_id(), NO_GLIBC_ID);
        let (_tmp, root, host) = crate::resolver::tests::climbing_root();
        let id = id_needing_glibc_2_99(bin);
        std::fs::write(host.join("id"), &id).unwrap();
        std::fs::create_dir_all(root.join("in")).unwrap();
        std::fs::write(root.join("in/id"), &id).unwrap();
        std::fs::copy(bin, root.join("in/plain")).unwrap();
        let mut resolution = resolver::resolve(bin, &Sysroot::new("/")).unwrap();
        resolution.sysroot = Root::new(root.clone());
        let warn = |added: &str| {
            let added = [AddFile {
                src: root.join(added),
                dst: PathBuf::from("/x"),
            }];
            glibc_version_warnings(&root.join("in/plain"), &added, &resolution)
        };
        assert_eq!(warn("in/id").len(), 1);
        assert_eq!(warn("d/id"), Vec::<String>::new());
    }
}
