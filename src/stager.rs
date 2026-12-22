//! Stage a resolved binary into a rootfs: place the loader, libraries, and binary
//! at the paths the runtime expects, recreate soname symlinks, and regenerate the
//! loader cache. Consumes the [`Resolution`] produced by [`crate::resolver`].

use crate::display::printable;
use crate::resolver::{MuslSearch, Pin, Resolution, ResolvedLib, StartFile, MUSL_DEFAULT_DIRS};
use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// A staged rootfs ready to become an image layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedTree {
    /// The staging root on disk.
    pub root: PathBuf,
    /// The binary's path *inside* the image — the default entrypoint.
    pub entrypoint: PathBuf,
    /// Where the loader was placed *inside* the image: `PT_INTERP` resolved inside it, which can
    /// differ from the `PT_INTERP` string. `None` when the binary has no `PT_INTERP`.
    pub loader: Option<PathBuf>,
    /// The packed binary's ELF machine (`e_machine`), which names the image's architecture.
    /// `None` when it could not be read; the image then takes the host's.
    pub machine: Option<u16>,
    /// The path the user named, in the image, when it is not `entrypoint`: a link to the
    /// binary on the host. `None` for a binary placed at a fixed path (`pack go`).
    pub named: Option<PathBuf>,
    /// `named` is in the image (any `--symlinks` but `copy-all`): a link to the entrypoint,
    /// unless something is staged at `named` already. Then no link is made, and that stays.
    pub named_linked: bool,
}

/// Optional runtime files a user can inject. Unlike the always-on NSS includes, these
/// are opt-in, and an explicit request that can't be satisfied is an error (the user
/// asked for it), not a warning.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // each is one flag, and they combine freely
pub struct RuntimeExtras {
    /// TLS CA bundle at /etc/ssl/certs/ca-certificates.crt, linked from /etc/ssl/cert.pem.
    pub ca_certs: bool,
    /// The resolved local timezone at /etc/localtime.
    pub tz: bool,
    /// A minimal init (`tini`) at /tini, to reap zombies / forward signals.
    pub init: bool,
    /// An empty, world-writable /tmp (mode 1777), which many programs need to start.
    pub tmp: bool,
}

/// Result of staging runtime extras — notably where `tini` landed, so the caller can
/// wrap the entrypoint with it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuntimeResult {
    pub tini_image_path: Option<String>,
    /// Best-effort notes for the pack report, such as a dynamically linked tini.
    pub warnings: Vec<String>,
    /// The host files that were copied in, as `(host path, image path)`, for the package
    /// lookup. The CA bundle is not here: on Debian it is generated and no package owns it, so
    /// `ca-certificates` is named for it by convention.
    pub copied: Vec<(PathBuf, PathBuf)>,
    /// Where the CA bundle was read: under `--sysroot`, or the host's.
    pub ca_source: Option<PathBuf>,
}

/// Where [`stage_runtime_extras_in`] reads: the host's `/` or a `--sysroot` root, and the
/// image's machine, which a host tini may not match.
#[derive(Debug, Clone, Copy)]
pub struct ExtrasFrom<'a> {
    pub root: &'a Path,
    pub machine: Option<u16>,
}

impl ExtrasFrom<'_> {
    fn sysroot(&self) -> bool {
        !crate::resolver::is_host(self.root)
    }

    // A regular file at `image` under a `--sysroot` root, read inside the root.
    fn file(&self, image: &str, after_walk: &mut impl FnMut(&Path)) -> Option<PathBuf> {
        if !self.sysroot() {
            return None;
        }
        let at = self.root.join(image.trim_start_matches('/'));
        let real = crate::resolver::canonical_in(self.root, &at)?;
        let file = real.metadata().is_ok_and(|m| m.is_file());
        if file {
            after_walk(&real);
        }
        file.then_some(real)
    }

    // Under `--sysroot`, the line that says a file came from this host instead.
    fn host_note(&self, flag: &str, image: &str) -> Option<String> {
        self.sysroot().then(|| {
            format!(
                "{flag}: --sysroot {} has no {image}, so this host's is staged",
                printable(self.root)
            )
        })
    }

    // The image is for another machine than this host's.
    fn foreign(&self) -> Option<u16> {
        self.machine
            .filter(|&m| m != crate::resolver::host_machine())
    }
}

/// Where `--ca-certs` stages the CA bundle, and the first path it is read from.
pub const CA_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";

// Where `--ca-certs` looks for the bundle, in order: the Debian path, then the RHEL family's.
const CA_BUNDLE_SOURCES: [&str; 3] = [
    CA_BUNDLE,
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/certs/ca-bundle.crt",
];

/// Where Alpine's OpenSSL and curl look for the CA bundle. `--ca-certs` links it to
/// [`CA_BUNDLE`], the way Alpine's own `ca-certificates-bundle` package does.
pub const CA_BUNDLE_LINK: &str = "/etc/ssl/cert.pem";

/// Link [`CA_BUNDLE_LINK`] to the staged bundle, with the relative value Alpine uses.
///
/// Run after `--add-file` and `--add-binary`, so a file the user put at that path is kept and
/// no link is made. That combination worked before the link existed, and still does.
///
/// # Errors
///
/// Fails when the link or its directory cannot be made.
pub fn stage_ca_bundle_link(dest: &Path) -> Result<()> {
    let link = Path::new(CA_BUNDLE_LINK);
    if is_staged(dest, link) {
        return Ok(());
    }
    let dir = link.parent().context("the CA link has no directory")?;
    place_symlink(dest, link, &relative_link_value(dir, Path::new(CA_BUNDLE)))
}

/// Inject the requested runtime extras into the staged rootfs, from the host.
///
/// # Errors
///
/// Fails when a requested file is not found or cannot be copied, and when `/tmp` in `dest` cannot
/// be made or is not a directory.
pub fn stage_runtime_extras(dest: &Path, extras: &RuntimeExtras) -> Result<RuntimeResult> {
    let host = ExtrasFrom {
        root: Path::new("/"),
        machine: None,
    };
    stage_runtime_extras_in(dest, extras, host)
}

/// [`stage_runtime_extras`], reading under a `--sysroot` root first. The CA bundle and the
/// zone file are data any machine reads, so the host's serve when the root has none. tini is
/// a program: a foreign-arch image takes the root's or none.
///
/// # Errors
///
/// As [`stage_runtime_extras`]. Also a usage error when the root has no tini for an `init` in an
/// image of another machine.
pub fn stage_runtime_extras_in(
    dest: &Path,
    extras: &RuntimeExtras,
    from: ExtrasFrom,
) -> Result<RuntimeResult> {
    stage_runtime_extras_with(dest, *extras, from, &mut |_: &Path| {})
}

// `after_walk` runs where the race tests swap an extra found in the root (TASK-563). Every
// non-test caller passes a no-op.
fn stage_runtime_extras_with(
    dest: &Path,
    extras: RuntimeExtras,
    from: ExtrasFrom,
    after_walk: &mut impl FnMut(&Path),
) -> Result<RuntimeResult> {
    let mut result = RuntimeResult::default();

    if extras.ca_certs {
        let (src, warning) = find_ca_bundle(from, Path::new("/"), after_walk)?;
        result.warnings.extend(warning);
        copy_into(&src, from.root, dest, Path::new(CA_BUNDLE))?;
        result.ca_source = Some(src);
    }

    if extras.tz {
        // /etc/localtime is usually a symlink into the zoneinfo DB; copy the resolved
        // zone file so the container's local time is correct without the whole DB.
        let localtime = Path::new("/etc/localtime");
        let real = if let Some(real) = from.file("/etc/localtime", after_walk) {
            real
        } else {
            result
                .warnings
                .extend(from.host_note("--tz", "/etc/localtime"));
            std::fs::canonicalize(localtime).context("resolving /etc/localtime")?
        };
        copy_into(&real, from.root, dest, localtime)?;
        result.copied.push((real, localtime.to_path_buf()));
    }

    if extras.init {
        let (tini, warning) = find_tini_in(from, after_walk)?;
        result.warnings.extend(warning);
        copy_into(&tini, from.root, dest, Path::new("/tini"))?;
        result.tini_image_path = Some("/tini".to_string());
        result.copied.push((tini, PathBuf::from("/tini")));
    }

    if extras.tmp {
        stage_tmp(dest)?;
    }

    Ok(result)
}

// The CA bundle to stage: the `--sysroot` root's first, then the host's with a warning. With no
// root, the host's and no warning. The host root is a parameter so a test can stand in a fake one.
fn find_ca_bundle(
    from: ExtrasFrom,
    host: &Path,
    after_walk: &mut impl FnMut(&Path),
) -> Result<(PathBuf, Option<String>)> {
    let mut sources = CA_BUNDLE_SOURCES.iter();
    if let Some(src) = sources.find_map(|image| from.file(image, after_walk)) {
        return Ok((src, None));
    }
    let on_host = CA_BUNDLE_SOURCES.map(|image| under(host, Path::new(image)));
    let Some(src) = on_host.into_iter().find(|src| src.is_file()) else {
        let [first, second, third] = CA_BUNDLE_SOURCES;
        let tried = if from.sysroot() {
            format!(", in --sysroot {} or on this host", printable(from.root))
        } else {
            String::new()
        };
        bail!(
            "--ca-certs: CA bundle not found at {first}, {second} or {third}{tried}. Install \
             ca-certificates, or drop --ca-certs and use --add-file BUNDLE:{CA_BUNDLE}"
        );
    };
    Ok((src, from.host_note("--ca-certs", "CA bundle")))
}

/// The mode `--tmp` gives /tmp: world-writable with the sticky bit, as on any Linux host.
/// The layer keeps it because the tar maps a sticky directory to exactly this mode.
pub const TMP_MODE: u32 = 0o1777;

// The mode is set explicitly, not through `create_dir`'s umask, so the rootfs a `--no-build`
// pack writes holds the same /tmp as the image layer. A library staged from an RPATH under
// /tmp already made it a directory, and only its mode changes. A link or file there is
// refused rather than followed out of the tree. The mode goes on through the descriptor
// opened with O_NOFOLLOW, so a link swapped in after the check cannot carry 1777 to a host
// directory, as a chmod by path would.
fn stage_tmp(dest: &Path) -> Result<()> {
    use rustix::fs::{Mode, OFlags};
    let tmp = dest.join("tmp");
    let not_a_dir =
        || anyhow::anyhow!("--tmp: the staged rootfs already has /tmp, and it is not a directory");
    match std::fs::create_dir(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e).with_context(|| format!("creating {}", printable(&tmp))),
    }
    let fd = match rustix::fs::open(
        &tmp,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => return Err(not_a_dir()),
        Err(e) => return Err(e).with_context(|| format!("opening {}", printable(&tmp))),
    };
    rustix::fs::fchmod(&fd, Mode::from_raw_mode(TMP_MODE))
        .with_context(|| format!("setting the mode of {}", printable(&tmp)))
}

// Where `--init` looks for tini. The static builds come first so that, between two
// static candidates, the one packaged as static wins; the ELF check below decides the rest.
const TINI_CANDIDATES: &[&str] = &[
    "/usr/bin/tini-static",
    "/sbin/tini-static",
    "/usr/bin/tini",
    "/sbin/tini",
    "/bin/tini",
];

/// The tini `--init` would stage, and its warning when it is dynamic. `doctor` asks this too,
/// so the two never disagree about which tini a pack gets.
pub(crate) fn find_tini() -> Result<(PathBuf, Option<String>)> {
    pick_tini(Path::new("/"), TINI_CANDIDATES.iter().map(PathBuf::from))
}

// The tini for an image read `from` a root. A `--sysroot` root's tini comes first. A
// foreign-arch image cannot run this host's tini, so with `--sysroot` it takes the root's or
// is refused; without one, the host's is staged as it always was, with a warning.
fn find_tini_in(
    from: ExtrasFrom,
    after_walk: &mut impl FnMut(&Path),
) -> Result<(PathBuf, Option<String>)> {
    let not_found = "--init: tini not found; install tini";
    if from.sysroot() {
        let in_root = TINI_CANDIDATES
            .iter()
            .filter_map(|c| from.file(c, after_walk));
        if let Ok(found) = pick_tini(from.root, in_root) {
            return Ok(found);
        }
        if let Some(machine) = from.foreign() {
            bail!(crate::error::UsageError(format!(
                "--init: --sysroot {} has no tini, and this host's tini is built for {}, not \
                 {}. Install tini in the root, or drop --init",
                printable(from.root),
                goblin::elf::header::machine_to_str(crate::resolver::host_machine()),
                goblin::elf::header::machine_to_str(machine),
            )));
        }
    }
    let (tini, warning) = find_tini().context(not_found)?;
    let host = from.host_note("--init", "tini");
    let foreign = from.foreign().and_then(|machine| {
        let theirs = crate::resolver::read_elf_info(&tini).ok()?.machine;
        (theirs != machine).then(|| {
            format!(
                "--init: {} is built for {}, and the image is {}, so /tini will not start. Pack \
                 with --sysroot and a root that has tini",
                printable(&tini),
                goblin::elf::header::machine_to_str(theirs),
                goblin::elf::header::machine_to_str(machine),
            )
        })
    });
    Ok((
        tini,
        host.into_iter()
            .chain(warning)
            .chain(foreign)
            .reduce(|a, b| a + "; " + &b),
    ))
}

// Pick a tini to stage: the first static one, else the first one found, with a warning.
// A static tini needs nothing from the image. A dynamic one starts only if the image
// happens to hold its loader and libraries, and nothing stages them for it. Each candidate is
// read inside `root`.
fn pick_tini(
    root: &Path,
    candidates: impl IntoIterator<Item = PathBuf>,
) -> Result<(PathBuf, Option<String>)> {
    let mut dynamic = None;
    // A regular file only: reading a FIFO at a candidate path would block the pack.
    for path in candidates
        .into_iter()
        .filter(|p| p.metadata().is_ok_and(|m| m.is_file()))
    {
        if is_static_elf(root, &path) {
            return Ok((path, None));
        }
        dynamic.get_or_insert(path);
    }
    let Some(path) = dynamic else {
        bail!("no tini binary found")
    };
    let warning = format!(
        "--init: {} is not a static binary, so it starts only if the image holds its loader \
         and libraries; install tini-static for an init that needs nothing from the image",
        printable(&path)
    );
    Ok((path, Some(warning)))
}

// Static means no PT_INTERP and no DT_NEEDED. A file that does not parse is not static.
fn is_static_elf(root: &Path, path: &Path) -> bool {
    crate::resolver::read_elf_info_in(root, path)
        .is_ok_and(|info| info.interpreter.is_none() && info.needed.is_empty())
}

/// What to do with a symlink the user named: the packed binary's own path, and each
/// `--add-file` source.
///
/// Scratchsmith has always flattened these, copying the target's content to the named path,
/// so an image never carried a link the user could see. That loses the path itself: packing
/// `/usr/bin/python3` (a link to `python3.13`) produced an image with no `/usr/bin/python3`
/// at all. These modes make the choice explicit, and `CopyAll` keeps the historical behavior
/// as the default.
///
/// "Unsafe" means a preserved link whose target is NOT in the image, so it would dangle.
/// Preserving never drags the target in by itself: an image gains only what was asked for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum, serde::Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive] // may gain modes in a minor; not a stable exhaustive library API
pub enum SymlinkMode {
    /// Copy the target's content: an `--add-file` source to the named path, the packed binary
    /// to its real path. No link in the image (the default, and the only behavior before 1.4.0).
    #[default]
    CopyAll,
    /// Recreate the link as a link, even when its target is not in the image. A dangling
    /// link warns rather than fails: the user asked for the link, not for the target.
    Preserve,
    /// Recreate the link when its target is in the image, else copy the content.
    CopyUnsafe,
    /// Recreate the link when its target is in the image, else stage nothing and warn.
    SkipUnsafe,
}

/// A host file to copy into the image (`--add-file SRC[:DST]`). `--ca-certs` and `--tz`
/// each stage one fixed path; this is the arbitrary-file escape hatch beside them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddFile {
    /// The host file to copy.
    pub src: PathBuf,
    /// Where it lands inside the image (absolute).
    pub dst: PathBuf,
}

impl AddFile {
    /// Parse a `SRC[:DST]` spec. Without `:DST` the file lands at its own path, so
    /// `--add-file /etc/motd` mirrors the host. The split is on the LAST colon, so a
    /// source path containing one still parses as long as the destination does not.
    ///
    /// # Errors
    ///
    /// Fails when `SRC` or `DST` is empty, and when the image path is relative or holds a `..`.
    pub fn parse(spec: &str) -> Result<AddFile> {
        AddFile::parse_as(spec, "--add-file")
    }

    /// [`AddFile::parse`] for the flag named `flag` (`--add-binary` takes the same spec).
    ///
    /// # Errors
    ///
    /// As [`AddFile::parse`].
    pub fn parse_as(spec: &str, flag: &str) -> Result<AddFile> {
        let (src, dst) = spec.rsplit_once(':').unwrap_or((spec, spec));
        let shown = crate::display::escape_if_line_breaking;
        if src.is_empty() || dst.is_empty() {
            bail!(
                "{flag} '{}': expected SRC or SRC:DST, both non-empty",
                shown(spec)
            );
        }
        let dst_path = Path::new(dst);
        if !dst_path.is_absolute() {
            // Name both halves: a colon inside a bare SRC splits the spec in a way the user
            // never intended, and "the image path must be absolute" alone would not show it.
            bail!(
                "{flag} '{}': read '{}' as the source and '{}' as the image path, \
                 but the image path must be absolute, e.g. ./app.conf:/etc/app.conf",
                shown(spec),
                shown(src),
                shown(dst)
            );
        }
        // The image path is joined under the staging root, so a `..` would write outside it.
        if dst_path
            .components()
            .any(|c| c == std::path::Component::ParentDir)
        {
            bail!(
                "{flag} '{}': the image path must not contain '..'",
                shown(spec)
            );
        }
        Ok(AddFile {
            src: PathBuf::from(src),
            dst: dst_path.to_path_buf(),
        })
    }
}

/// Copy each `--add-file` source into the staged rootfs. A missing source, a non-regular
/// source, or an image path already staged is an error, not a warning: the user named this
/// file explicitly, so failing beats shipping an image that silently lacks it or silently
/// lost something else.
///
/// `mode` decides what a symlinked SOURCE becomes. The default (`CopyAll`) follows it and
/// copies the content, which is what every release before this one did. Returns the
/// warnings a preserved-but-dangling or skipped entry produced.
///
/// Entries are processed in order, and "is the target in the image" is asked at that moment,
/// so an `--add-file` link can point at an earlier `--add-file` but not at a later one.
///
/// # Errors
///
/// Fails when a source cannot be read, when one to copy is not a regular file, when an image path
/// is already taken, and when the copy or the link cannot be written.
pub fn stage_added_files(dest: &Path, files: &[AddFile], mode: SymlinkMode) -> Result<Vec<String>> {
    stage_added_files_as(dest, files, mode, "--add-file")
}

/// [`stage_added_files`] for the flag named `flag`, which every message names.
///
/// # Errors
///
/// As [`stage_added_files`].
pub fn stage_added_files_as(
    dest: &Path,
    files: &[AddFile],
    mode: SymlinkMode,
    flag: &str,
) -> Result<Vec<String>> {
    stage_added_files_in(dest, files, mode, flag, Path::new("/"))
}

/// [`stage_added_files_as`] with the `--sysroot` root: a source under `root` that is copied
/// through a link is followed as the root sees it, so a link in the root cannot copy a host
/// file into the image (TASK-331).
///
/// # Errors
///
/// As [`stage_added_files`]. A link that is followed in `root` to a target not in `root` counts as a
/// source that cannot be read. A source link that `mode` keeps or skips is not followed.
pub fn stage_added_files_in(
    dest: &Path,
    files: &[AddFile],
    mode: SymlinkMode,
    flag: &str,
    root: &Path,
) -> Result<Vec<String>> {
    let mut hooks = AddFileHooks {
        after_walk: |_: &Path| {},
        after_locate: |_: &Path| {},
        after_kind: |_: &Path| {},
    };
    stage_added_files_with(dest, files, mode, flag, root, &mut hooks)
}

// Where the race tests swap an --add-file source's directory (TASK-563). Non-test callers pass
// no-ops.
#[allow(clippy::struct_field_names)] // each hook is named for the step it follows, as in NssHooks
struct AddFileHooks<W, L, K> {
    // Between a source's walk in the root and its lstat.
    after_walk: W,
    // Between a source's `locate` in the root and the check of its kind.
    after_locate: L,
    // Between a source's kind check and its copy.
    after_kind: K,
}

fn stage_added_files_with(
    dest: &Path,
    files: &[AddFile],
    mode: SymlinkMode,
    flag: &str,
    root: &Path,
    hooks: &mut AddFileHooks<impl FnMut(&Path), impl FnMut(&Path), impl FnMut(&Path)>,
) -> Result<Vec<String>> {
    let mut warnings = Vec::new();
    for file in files {
        // The source's own name, its directory walked in a `--sysroot` root, so the lstat and
        // readlink below see the root's entry, not one the host's walk reaches.
        // A source under the root that its walk cannot name keeps its spelling from the root,
        // never the host's, even through a host alias of the root (TASK-563).
        let named = if crate::resolver::is_host(root) {
            None
        } else {
            crate::resolver::named_in(root, &file.src)
                .or_else(|| crate::resolver::under_root(root, &file.src))
        };
        let named = named.as_deref().unwrap_or(&file.src);
        (hooks.after_walk)(named);
        // The lstat describes the link itself, so this runs BEFORE any decision to follow it.
        // metadata() would error on a broken link that Preserve can still honor. Under a root
        // it reads from the directory's fd there, so a directory swapped for a host link after
        // the walk above cannot show a host link's value (TASK-563).
        let (_, link) = crate::resolver::lstat_in(root, named).map_err(|e| {
            let in_root = !crate::resolver::is_host(root) && named.starts_with(root);
            let hint = if e.kind() == std::io::ErrorKind::NotFound && in_root {
                ": it is not in the --sysroot root, or a link in the root leads outside it"
            } else {
                ""
            };
            anyhow::Error::new(e).context(format!(
                "{flag}: cannot read {}{hint}",
                printable(&file.src)
            ))
        })?;

        if let Some(value) = link.filter(|_| mode != SymlinkMode::CopyAll) {
            // A link must not take the place of a staged file either. The copy path checks
            // this too, further down, where it also reports a bad SOURCE first: "you named a
            // directory" is more useful to the user than "the destination is taken".
            ensure_not_staged(dest, &file.dst, flag)?;
            let safe = link_target_in_image(dest, &file.dst, &value);
            match mode {
                SymlinkMode::Preserve => {
                    if !safe {
                        warnings.push(format!(
                            "{flag}: {} is a symlink to {}, which is not in the image, so it \
                             will dangle",
                            printable(&file.dst),
                            printable(&value)
                        ));
                    }
                    place_symlink(dest, &file.dst, &value)?;
                    continue;
                }
                SymlinkMode::CopyUnsafe if safe => {
                    place_symlink(dest, &file.dst, &value)?;
                    continue;
                }
                SymlinkMode::SkipUnsafe => {
                    if safe {
                        place_symlink(dest, &file.dst, &value)?;
                    } else {
                        warnings.push(format!(
                            "{flag}: skipped {}: it is a symlink to {}, which is not in the \
                             image",
                            printable(&file.dst),
                            printable(&value)
                        ));
                    }
                    continue;
                }
                // CopyUnsafe with an unsafe target falls through to the copy below, which is
                // what the mode name promises. CopyAll never reaches this match (the
                // `mode != SymlinkMode::CopyAll` check above gates on it) and is named only for
                // exhaustiveness, so a new SymlinkMode is a compile error here instead of a silent
                // copy.
                SymlinkMode::CopyAll | SymlinkMode::CopyUnsafe => {}
            }
        }

        // A symlinked source stages the file it names, found under `--sysroot` as the root
        // sees it. A link there that leads outside the root, or to nothing, is refused.
        let src = if crate::resolver::is_host(root) {
            file.src.clone()
        } else {
            crate::resolver::locate(root, &file.src)
                .with_context(|| format!("{flag}: cannot read {}", printable(&file.src)))?
        };
        (hooks.after_locate)(&src);
        // `locate` walked every link under a root, so the entry itself is asked there, from
        // its directory's fd in the root. On the host the link is followed, as CopyAll needs.
        let kind = if crate::resolver::is_host(root) {
            std::fs::metadata(&src).map(|md| {
                rustix::fs::FileType::from_raw_mode(std::os::unix::fs::MetadataExt::mode(&md))
            })
        } else {
            crate::resolver::lstat_in(root, &src).map(|(kind, _)| kind)
        }
        .with_context(|| format!("{flag}: cannot read {}", printable(&file.src)))?;
        if kind != rustix::fs::FileType::RegularFile {
            let kind = if kind == rustix::fs::FileType::Directory {
                "a directory"
            } else {
                "not a regular file"
            };
            bail!(
                "{flag}: {} is {kind}; {flag} takes regular files",
                printable(&file.src)
            );
        }
        ensure_not_staged(dest, &file.dst, flag)?;
        (hooks.after_kind)(&src);
        copy_into(&src, root, dest, &file.dst).with_context(|| {
            format!(
                "{flag}: staging {} at {}",
                printable(&file.src),
                printable(&file.dst)
            )
        })?;
    }
    Ok(warnings)
}

/// Copy each `--add-binary` file into the staged rootfs from the file `pack` held open when it
/// resolved the file's libraries (TASK-614). Past the cap on held files (`MAX_PINS`, or less under
/// a low `ulimit -n`) the path is opened again, and the copy must match the digest of that read.
/// `read` holds one read for each of `files`, in order. The file is always copied, whatever
/// `--symlinks` says: a link left in its place could dangle or be skipped, and the libraries
/// resolved for its target would then ship without the program they serve.
pub(crate) fn stage_added_binaries(
    dest: &Path,
    files: &[AddFile],
    read: &[StartFile],
    root: &Path,
) -> Result<()> {
    for (file, read) in files.iter().zip(read) {
        ensure_not_staged(dest, &file.dst, "--add-binary")?;
        let (held, digest) = match &read.pin {
            Pin::Open(held) => (Some(held.as_ref()), None),
            Pin::Digest(digest) => (None, Some(digest)),
        };
        copy_pinned(&read.path, held, root, dest, &file.dst)
            .and_then(|staged| check_staged_digest(&read.path, &staged, digest))
            .with_context(|| {
                format!(
                    "--add-binary: staging {} at {}",
                    printable(&file.src),
                    printable(&file.dst)
                )
            })?;
    }
    Ok(())
}

// Refuse to land on anything already there. `std::fs::copy` would truncate it without a word,
// and on a soname symlink it writes THROUGH the link and corrupts the real library.
// symlink_metadata sees the link itself, so both cases are caught here.
fn ensure_not_staged(dest: &Path, image_path: &Path, flag: &str) -> Result<()> {
    if is_staged(dest, image_path) {
        bail!(
            "{flag}: {} is already in the image; {flag} will not replace a staged \
             file, and each image path can be given only once",
            printable(image_path)
        );
    }
    Ok(())
}

// Would a link with this value resolve to something already staged? The question is about
// the value the link CARRIES, read the way the IMAGE will read it. So a relative value
// resolves against the link's directory INSIDE the image (`--add-file a/b:/etc/c` puts the
// link at /etc, not at a/), and an absolute one is already an image path. Judging a relative
// value against the host source directory instead would answer for the wrong filesystem.
fn link_target_in_image(dest: &Path, image_link: &Path, value: &Path) -> bool {
    let Some(dir) = image_link.parent() else {
        return false;
    };
    is_staged(dest, &lexical_image_path(dir, value))
}

// Resolve a link value the way the image will read it, LEXICALLY: `.` drops and `..` pops,
// and a pop at the root stays at the root. Joining without this leaves the `..` for the
// kernel, so `../../../../usr/lib/x.so` walks out of the staging root and the "is it in the
// image" probe gets answered by the HOST filesystem. A staging decision must never read
// host state that way. The inverse matters too: `/etc/../usr/x` must answer for `/usr/x`,
// not miss because `dest/etc` does not exist yet.
fn lexical_image_path(base_dir: &Path, value: &Path) -> PathBuf {
    use std::path::Component;
    let mut parts: Vec<&OsStr> = Vec::new();
    let walk: Vec<Component> = if value.is_absolute() {
        value.components().collect()
    } else {
        base_dir.components().chain(value.components()).collect()
    };
    for c in walk {
        match c {
            Component::Prefix(_) | Component::RootDir => parts.clear(),
            Component::CurDir => {}
            Component::ParentDir => {
                parts.pop();
            }
            Component::Normal(p) => parts.push(p),
        }
    }
    let mut out = PathBuf::from("/");
    out.extend(parts);
    out
}

// Express `target` relative to `from_dir`, both absolute image paths. A staged link must
// resolve inside the rootfs: an absolute value resolves against the HOST root whenever the
// tree is not mounted as `/`, which is exactly the `--no-build --output DIR` case.
fn relative_link_value(from_dir: &Path, target: &Path) -> PathBuf {
    let mut from = from_dir.components().peekable();
    let mut to = target.components().peekable();
    while from.peek().is_some() && from.peek() == to.peek() {
        from.next();
        to.next();
    }
    let mut out = PathBuf::new();
    for _ in from {
        out.push("..");
    }
    out.extend(to);
    out
}

// Create a symlink at an image path, carrying the value verbatim so a relative link stays
// relative (an absolute one would break the moment the image root moves).
fn place_symlink(dest: &Path, image_path: &Path, value: &Path) -> Result<()> {
    let link = staged_path(dest, image_path, true)?;
    std::os::unix::fs::symlink(value, &link)
        .with_context(|| format!("linking {} -> {}", printable(image_path), printable(value)))?;
    Ok(())
}

/// Where glibc looks for compiled locale data inside the image.
const LOCALE_ROOT: &str = "/usr/lib/locale";

/// Stage each requested locale (`--locale en_US.UTF-8`) at `/usr/lib/locale/<name>`, the path
/// glibc reads with no `LOCPATH` set.
///
/// The host's `locale-archive` is never copied. It is one file holding every locale the host
/// has, which is hundreds of megabytes on a full distro, and a scratch image should carry only
/// what was asked for. Two sources, in order: a per-locale directory the host already has, then
/// `localedef`, which compiles one locale out of `/usr/share/i18n`. When neither works the pack
/// fails, because the user named this locale explicitly.
///
/// # Errors
///
/// Fails on a name that is empty or a path, on a locale that is already in `dest`, on a name that
/// has no character map, unless that locale is already compiled, and when the copy or `localedef`
/// fails.
pub fn stage_locales(dest: &Path, locales: &[String]) -> Result<()> {
    stage_locales_in(dest, locales, Path::new("/")).map(drop)
}

/// [`stage_locales`], taking a compiled locale from under a `--sysroot` root first. A locale
/// the root lacks comes from this host, and a warning says so: the host's glibc compiled it,
/// and the root's libc may read another format.
///
/// # Errors
///
/// As [`stage_locales`].
pub fn stage_locales_in(dest: &Path, locales: &[String], root: &Path) -> Result<Vec<String>> {
    stage_locales_with_host(dest, locales, root, Path::new("/"))
}

// The host root is a parameter so a test can stand in a fake one, and check the fallback from
// a root that lacks a locale on every machine, not only one that ships a compiled locale.
fn stage_locales_with_host(
    dest: &Path,
    locales: &[String],
    root: &Path,
    host: &Path,
) -> Result<Vec<String>> {
    let mut warnings = Vec::new();
    for name in locales {
        let name = validate_locale_name(name, None)?;
        let shown = crate::display::escape_if_line_breaking(name);
        let image = Path::new(LOCALE_ROOT).join(name);
        if is_staged(dest, &image) {
            // A name given twice is refused in `cli::validate_pack_request`, so this is something
            // else in the tree: an --add-file, or a reused --no-build output dir. Not usage.
            bail!(
                "--locale: {shown} is already in the image; --locale will not replace what is \
                 staged there"
            );
        }
        let target = staged_path(dest, &image, true)?;
        if !crate::resolver::is_host(root) {
            let at = root.join(image.strip_prefix("/").unwrap_or(&image));
            if let Some(dir) = crate::resolver::canonical_in(root, &at).filter(|d| d.is_dir()) {
                copy_dir_into(root, &dir, &target).with_context(|| {
                    format!("--locale: staging {shown} from {}", printable(&dir))
                })?;
                continue;
            }
            warnings.push(format!(
                "--locale {shown}: --sysroot {} has no {LOCALE_ROOT}/{shown}, so it comes from \
                 this host, and the root's libc may not read it. Compile it in the root to \
                 match",
                printable(root)
            ));
        }
        let host_dir = host.join(LOCALE_ROOT.trim_start_matches('/')).join(name);
        if host_dir.is_dir() {
            copy_dir_into(Path::new("/"), &host_dir, &target).with_context(|| {
                format!("--locale: staging {shown} from {}", printable(&host_dir))
            })?;
            continue;
        }
        compile_locale(name, &target)?;
    }
    Ok(warnings)
}

// The name is joined under the staging root, so anything that could escape it, or that names
// a path rather than a locale, is refused before it reaches the filesystem. `pack` also runs it
// before the build and the hooks, so a bad name runs nothing. `config` is where a `locale` key
// set the name, such as `s.toml [profile.ci]`, so the message names that key, not the flag.
pub(crate) fn validate_locale_name<'a>(name: &'a str, config: Option<&str>) -> Result<&'a str> {
    if name.is_empty() {
        bail!(crate::error::UsageError(match config {
            Some(at) => format!("`locale` in {at}: the locale name must not be empty"),
            None => "--locale: the locale name must not be empty".into(),
        }));
    }
    if name.contains('/') || name == "." || name == ".." {
        // The file holds a list, so name the key and quote only the entry.
        let what = match config {
            Some(at) => format!("`locale` in {at}: {}", crate::display::quoted(name)),
            None => format!(
                "--locale '{}'",
                crate::display::escape_if_line_breaking(name)
            ),
        };
        bail!(crate::error::UsageError(format!(
            "{what}: name a locale such as en_US.UTF-8, not a path"
        )));
    }
    Ok(name)
}

// Compile ONE locale into `target`. `--no-archive` makes localedef write a plain directory
// instead of adding to an archive, which is the form the image needs.
fn compile_locale(name: &str, target: &Path) -> Result<()> {
    compile_locale_with("localedef", name, target)
}

// The program is a parameter so a test can point at one that is not there and prove the
// "could not run" path, which is otherwise only reachable on a host without localedef.
fn compile_locale_with(program: &str, name: &str, target: &Path) -> Result<()> {
    let (input, charmap) = localedef_input(name)?;
    let shown = crate::display::escape_if_line_breaking;
    let name = shown(name);
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let out = Command::new(program)
        .arg("--no-archive")
        .arg("-i")
        .arg(&input)
        .arg("-f")
        .arg(&charmap)
        .arg(target)
        .output()
        .with_context(|| {
            format!(
                "--locale {name}: could not run localedef; install glibc's locale tools, or build \
                 {LOCALE_ROOT}/{name} on this host first"
            )
        })?;
    if !out.status.success() {
        bail!(
            "--locale {name}: localedef -i {} -f {} failed:{}",
            shown(&input),
            shown(&charmap),
            crate::proc::quote_output(&out.stderr, crate::proc::QUOTED_LINES)
        );
    }
    Ok(())
}

// Split a locale name into the two things localedef needs: the source locale (`-i`, which
// keeps any `@modifier`) and the character map (`-f`). `de_DE.UTF-8@euro` is `de_DE@euro`
// plus `UTF-8`.
fn localedef_input(name: &str) -> Result<(String, String)> {
    let (base, modifier) = match name.split_once('@') {
        Some((base, m)) => (base, Some(m)),
        None => (name, None),
    };
    let Some((lang, charmap)) = base.rsplit_once('.') else {
        // The character map goes BEFORE the modifier, so build the suggestion from the parts.
        // Appending it to the whole name would suggest `de_DE@euro.UTF-8`, which fails here too.
        let suggestion = match modifier {
            Some(m) => format!("{base}.UTF-8@{m}"),
            None => format!("{base}.UTF-8"),
        };
        let shown = crate::display::escape_if_line_breaking;
        let (name, suggestion) = (shown(name), shown(&suggestion));
        bail!(
            "--locale '{name}': name the character map too, as in {suggestion}. Only a locale \
             already built at {LOCALE_ROOT}/{name} on this host can leave it out"
        );
    };
    let input = match modifier {
        Some(m) => format!("{lang}@{m}"),
        None => lang.to_string(),
    };
    Ok((input, charmap.to_string()))
}

// Copy a locale directory into the image, subdirectories and all: glibc keeps LC_MESSAGES as
// a directory beside the plain LC_* files. `src` opens inside `root`, the `--sysroot` root or
// `/`, and each entry by name from its directory's fd, so a link swapped in after the walk
// cannot lead to a host file (TASK-562).
fn copy_dir_into(root: &Path, src: &Path, target: &Path) -> Result<()> {
    copy_dir_into_with(root, src, target, &mut |_: &Path| {})
}

// `before_open` runs where a race test swaps an entry for a link (TASK-562). Every non-test
// caller passes a no-op.
fn copy_dir_into_with(
    root: &Path,
    src: &Path,
    target: &Path,
    before_open: &mut impl FnMut(&Path),
) -> Result<()> {
    let dir = crate::resolver::open_in(root, src, true)?;
    copy_dir_from(&dir, src, target, before_open)
}

fn copy_dir_from(
    dir: &std::fs::File,
    src: &Path,
    target: &Path,
    before_open: &mut impl FnMut(&Path),
) -> Result<()> {
    use rustix::fs::{FileType, Mode, OFlags};
    use std::os::unix::ffi::OsStrExt;
    std::fs::create_dir_all(target)?;
    let neither = |from: &Path| {
        anyhow::anyhow!(
            "--locale: {} is neither a file nor a directory",
            printable(from)
        )
    };
    for entry in rustix::fs::Dir::read_from(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if [&b"."[..], b".."].contains(&name.to_bytes()) {
            continue;
        }
        let from = src.join(OsStr::from_bytes(name.to_bytes()));
        let to = target.join(OsStr::from_bytes(name.to_bytes()));
        // The entry's own type: a link is never followed, and a device is refused unread.
        let ty = entry.file_type();
        if ![
            FileType::Directory,
            FileType::RegularFile,
            FileType::Unknown,
        ]
        .contains(&ty)
        {
            return Err(neither(&from));
        }
        before_open(&from);
        // NOFOLLOW: a link swapped in since fails the open (ELOOP) and is never followed.
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY;
        let file: std::fs::File =
            match rustix::fs::openat(dir, name, flags | OFlags::CLOEXEC, Mode::empty()) {
                Ok(fd) => fd.into(),
                Err(rustix::io::Errno::LOOP) => return Err(neither(&from)),
                Err(e) => {
                    return Err(std::io::Error::from(e))
                        .with_context(|| format!("reading {}", printable(&from)))
                }
            };
        let meta = file.metadata()?;
        if meta.is_dir() {
            copy_dir_from(&file, &from, &to, before_open)?;
        } else if meta.is_file() {
            let copying = || format!("copying {} -> {}", printable(&from), printable(&to));
            let mut out = std::fs::File::create(&to).with_context(copying)?;
            std::io::copy(&mut &file, &mut out).with_context(copying)?;
            out.set_permissions(meta.permissions())
                .with_context(copying)?;
        } else {
            return Err(neither(&from));
        }
    }
    Ok(())
}

/// What the default-include step added, and what it could not find.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct IncludeReport {
    /// The files added: the image paths of nsswitch.conf, passwd and group, and the path that each
    /// NSS module was read from (under `--sysroot`, with the root's prefix).
    pub staged: Vec<PathBuf>,
    /// Best-effort items that were absent on the host — surfaced, never silently skipped.
    pub warnings: Vec<String>,
}

// A scratch image has no name-service config, so glibc name lookups fail before they
// even try. Ship a minimal one naming only the modules the selection stages — no
// systemd/mymachines NSS module to drag in. The glibc modules are dlopen'd, so the
// resolver never sees them; they must be pulled in explicitly, from the same directory
// as libc so the versions match exactly.

/// A name-service (NSS) module selectable with `--nss` / the `nss` config key. glibc
/// uses these for name lookups; staging fewer trims CVE surface.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum, serde::Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive] // may gain modules in a minor; not a stable exhaustive library API
#[allow(clippy::doc_markdown)] // these docs are the `--nss` help text, which shows a backtick as is
pub enum NssModule {
    /// Local-file lookups (/etc/passwd, /etc/hosts, ...): the libnss_files module.
    Files,
    /// DNS host lookups: the libnss_dns + libresolv modules.
    Dns,
    /// Stage no NSS modules and no nsswitch.conf. Must be the only value.
    None,
}

/// Which name-service modules to stage into the image. Built from `--nss`; the default
/// (both on) reproduces the historical local-files-plus-DNS behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NssSelection {
    pub files: bool,
    pub dns: bool,
}

impl Default for NssSelection {
    fn default() -> Self {
        Self {
            files: true,
            dns: true,
        }
    }
}

impl NssSelection {
    /// Stage nothing — no NSS modules and no nsswitch.conf.
    pub const NONE: Self = Self {
        files: false,
        dns: false,
    };

    /// Build a selection from the `--nss` values. Empty means the default set. A `none`
    /// value must stand alone; combining it with a module is a usage error.
    ///
    /// # Errors
    ///
    /// Fails when [`NssModule::None`] comes with another value.
    pub fn from_modules(modules: &[NssModule]) -> Result<Self> {
        if modules.is_empty() {
            return Ok(Self::default());
        }
        if modules.contains(&NssModule::None) {
            if modules.len() > 1 {
                bail!("--nss none cannot be combined with other modules");
            }
            return Ok(Self::NONE);
        }
        Ok(Self {
            files: modules.contains(&NssModule::Files),
            dns: modules.contains(&NssModule::Dns),
        })
    }

    fn is_none(self) -> bool {
        !self.files && !self.dns
    }

    // The glibc modules this selection needs, version-matched beside libc.
    fn modules(self) -> Vec<&'static str> {
        let mut m = Vec::new();
        if self.files {
            m.push("libnss_files.so.2");
        }
        if self.dns {
            m.push("libnss_dns.so.2");
            m.push("libresolv.so.2");
        }
        m
    }

    // A minimal nsswitch.conf naming only the selected sources, or None when nothing is
    // staged (a static image doing no name lookups). The file never names a source whose
    // module is absent: the file-only databases appear only when `files` is staged.
    fn nsswitch(self) -> Option<String> {
        if self.is_none() {
            return None;
        }
        let hosts = match (self.files, self.dns) {
            (true, true) => "files dns",
            (true, false) => "files",
            (false, true) => "dns",
            (false, false) => unreachable!("is_none returned early"),
        };
        let files_dbs = if self.files {
            "\
passwd:         files
group:          files
shadow:         files
networks:       files
protocols:      files
services:       files
"
        } else {
            ""
        };
        Some(format!("{files_dbs}hosts:          {hosts}\n"))
    }
}

// A `passwd: files` nsswitch is a lie without a passwd database, and binaries that
// call getpwuid() at startup (to find $HOME) get a null and can misbehave. Ship a
// minimal one. `nonroot` at 65532 is the image's default user, so it has to resolve
// here or the default pack ships a user with no passwd entry.
const MINIMAL_PASSWD: &str = "\
root:x:0:0:root:/root:/sbin/nologin
nonroot:x:65532:65532:nonroot:/home/nonroot:/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin
";

const MINIMAL_GROUP: &str = "\
root:x:0:
nonroot:x:65532:
nobody:x:65534:
";

/// Stage `binary` and its resolved dependencies under `dest`, then build the loader's cache, or
/// for musl its search path file.
///
/// Under `--sysroot`, a `binary` in the root must already be its real path there, as the root's
/// lookup gives it (TASK-339). It is opened inside the root, so a link left in it is followed as
/// the root sees it, never through the host.
///
/// # Errors
///
/// Fails when `resolution` has a missing library, when a file cannot be staged or is not what the
/// resolver read, and when the loader's cache or path file cannot be made.
pub fn stage(
    binary: &Path,
    resolution: &Resolution,
    dest: &Path,
    symlinks: SymlinkMode,
) -> Result<StagedTree> {
    let tree = stage_files(binary, resolution, dest, symlinks)?;
    configure_loader(dest, resolution)?;
    Ok(tree)
}

/// Where the binary and its link land in the image. Named fields, so `at` and `named` cannot
/// be swapped by position.
#[derive(Debug, Clone, Copy)]
pub struct Placement<'a> {
    /// How links among the resolved files are kept (`--symlinks`).
    pub symlinks: SymlinkMode,
    /// Places the binary at this image path instead of its own, for a program built in a
    /// temporary directory (`pack go`). Its libraries are found as before.
    pub at: Option<&'a Path>,
    /// The path the user named, as `pack` gives `binary` by its real path, found in the root under
    /// `--sysroot` (TASK-339). The link back to the binary goes here; with `None`, at `binary`.
    /// Ignored when `at` is set: a binary placed with `at` has no name of its own in the image
    /// to link back.
    pub named: Option<&'a Path>,
}

/// What [`stage_with_includes`] stages: the placement and the NSS modules.
#[derive(Debug, Clone, Copy)]
pub struct StageOptions<'a> {
    /// Where the binary and its link go.
    pub place: Placement<'a>,
    /// The NSS modules to stage (`--nss`).
    pub nss: &'a NssSelection,
}

/// [`stage`] plus [`stage_default_includes`], with the cache built last. `binary` is as for
/// [`stage`]. The NSS modules sit beside libc, a directory the cache already scans, so building it
/// after they are copied is what lists them. glibc loads them by name, so a module in a directory
/// that only the binary's RUNPATH reaches is found through the cache alone.
///
/// [`Placement`] says where the binary and its link go.
///
/// # Errors
///
/// As [`stage`] and [`stage_default_includes`].
pub fn stage_with_includes(
    binary: &Path,
    resolution: &Resolution,
    dest: &Path,
    opts: StageOptions,
) -> Result<(StagedTree, IncludeReport)> {
    let tree = stage_files_at(binary, resolution, dest, opts.place)?;
    let includes = stage_default_includes(resolution, dest, opts.nss)?;
    configure_loader(dest, resolution)?;
    Ok((tree, includes))
}

/// Add the runtime files glibc loads outside the dependency graph so that DNS and
/// user lookups work: a minimal nsswitch.conf, the NSS modules (version-matched to
/// the staged libc), and — when `files` is staged — a minimal passwd/group. `nss`
/// selects which modules and nsswitch sources are staged (`--nss`). Missing NSS modules
/// become warnings, not errors. TLS CA certs are a separate opt-in (`--ca-certs`).
///
/// # Errors
///
/// Fails when an NSS module is not a shared object that the staged libc can load, when one changes
/// while it is staged, and when a file cannot be read or written.
pub fn stage_default_includes(
    resolution: &Resolution,
    dest: &Path,
    nss: &NssSelection,
) -> Result<IncludeReport> {
    let mut hooks = NssHooks {
        after_walk: |_: &Path| {},
        after_check: |_: &Path| {},
    };
    stage_default_includes_with(resolution, dest, *nss, &mut hooks)
}

// Where the race tests swap or rewrite an NSS module (TASK-410, TASK-562). Non-test callers
// pass no-ops.
struct NssHooks<W, C> {
    // Between the walk of a module's links and its open.
    after_walk: W,
    // Between a module's check and its copy.
    after_check: C,
}

fn stage_default_includes_with(
    resolution: &Resolution,
    dest: &Path,
    nss: NssSelection,
    hooks: &mut NssHooks<impl FnMut(&Path), impl FnMut(&Path)>,
) -> Result<IncludeReport> {
    let mut report = IncludeReport::default();

    // musl has no NSS and reads passwd and group itself, so a musl image gets the two files
    // and nothing else here, whatever `nss` selects.
    if resolution.musl.is_some() {
        write_user_db(dest, &mut report)?;
        return Ok(report);
    }

    if let Some(body) = nss.nsswitch() {
        write_into(dest, Path::new("/etc/nsswitch.conf"), body.as_bytes())?;
        crate::verbose::line(|| "wrote /etc/nsswitch.conf".to_string());
        report.staged.push(PathBuf::from("/etc/nsswitch.conf"));
    }

    // NSS modules live beside libc; without libc (a static binary) there is nothing
    // to match against, so there is nothing to do here.
    let modules = nss.modules();
    if !modules.is_empty() {
        match glibc(resolution) {
            Some(libc) => stage_nss_modules(resolution, dest, libc, &modules, &mut report, hooks)?,
            // Said plainly, not as a fault: a default `pack go` program is static.
            None => report.warnings.push(
                "no NSS modules staged: the binary links no libc, as a static program such as a \
                 Go program built without cgo does"
                    .into(),
            ),
        }
    }

    // passwd/group are read through the `files` NSS module. Without it (a `dns`-only or
    // `none` selection) glibc cannot read them, so shipping them would be dead weight and
    // a lie — an image with /etc/passwd whose getpwuid() still returns null. Stage them
    // only when `files` is staged.
    if nss.files {
        write_user_db(dest, &mut report)?;
    }

    Ok(report)
}

// The NSS modules `modules`, from libc's directory.
fn stage_nss_modules(
    resolution: &Resolution,
    dest: &Path,
    libc: &ResolvedLib,
    modules: &[&str],
    report: &mut IncludeReport,
    hooks: &mut NssHooks<impl FnMut(&Path), impl FnMut(&Path)>,
) -> Result<()> {
    let dir = libc.path.parent().unwrap_or(Path::new("/"));
    let libc_info = resolved_info(resolution, &libc.path)?;
    for name in modules {
        stage_nss_module(
            resolution,
            dest,
            &dir.join(name),
            name,
            &libc_info,
            report,
            hooks,
        )?;
    }
    Ok(())
}

// What the resolver read of a library or the loader, so a file swapped in at the path since is not
// judged in place of the one that ships (TASK-687). A resolution has no record only of a file that
// was no ELF when the resolver read it. A second read is harmless there: no loader takes the file
// that ships, whatever the path holds now.
fn resolved_info(resolution: &Resolution, path: &Path) -> Result<crate::resolver::ElfInfo> {
    let object = resolution.objects.get(path);
    debug_assert!(
        object.is_some() || !resolution.elf_types.contains_key(path),
        "the resolver kept no record of {}, an ELF it read",
        path.display()
    );
    match object {
        Some(object) => Ok(object.info.clone()),
        None => crate::resolver::read_elf_info_in(resolution.root(), path),
    }
}

// One NSS module: check, copy, digest, re-check. The TOCTOU guards rely on that order.
fn stage_nss_module(
    resolution: &Resolution,
    dest: &Path,
    src: &Path,
    name: &str,
    libc_info: &crate::resolver::ElfInfo,
    report: &mut IncludeReport,
    hooks: &mut NssHooks<impl FnMut(&Path), impl FnMut(&Path)>,
) -> Result<()> {
    let root = resolution.root();
    let Some((file, real)) = open_nss_module(resolution, src, &mut hooks.after_walk)? else {
        report
            .warnings
            .push(format!("NSS module not found: {name}"));
        return Ok(());
    };
    let checked = check_nss_module(name, &real, &file, libc_info)?;
    (hooks.after_check)(&real);
    // A module that is also a library of the binary (libresolv, or a libnss_*
    // in its DT_NEEDED) lands on the same image path as that library, so it
    // copies from the same pin, or this copy would replace the pinned one
    // (TASK-405). Any other copies from the file just checked, never opened
    // again by name.
    let pin = resolution.pins.get(&real);
    let image = resolution.image_path(src);
    let staged = match pin {
        Some(pin) => copy_pinned(&real, Some(pin), root, dest, &image)?,
        None => copy_from_handle(&real, &file, None, dest, &image)?,
    };
    // A write in place can still change the file after its check, so the copy
    // must be the bytes just checked (TASK-410). A held module's copy is refused
    // by its stamp in `copy_from_handle` instead (TASK-574).
    if pin.is_none() {
        let digest = resolution.pins.digest(&real).unwrap_or(&checked);
        check_staged_digest(&real, &staged, Some(digest))?;
    }
    // The same check on the copy, so a link swapped in after the first
    // read does not ship (TASK-370).
    check_staged_nss(name, &real, &staged, libc_info)?;
    crate::verbose::line(|| format!("staged the NSS module {}", src.display()));
    report.staged.push(src.to_path_buf());
    Ok(())
}

// Walk a module's links and open what they reach, with its real path. `None` when it is
// missing.
fn open_nss_module(
    resolution: &Resolution,
    src: &Path,
    mut after_walk: impl FnMut(&Path),
) -> Result<Option<(std::fs::File, PathBuf)>> {
    let root = resolution.root();
    // Under --sysroot a module's links are walked inside the root: the host's
    // copy would not match the staged libc.
    let real = if resolution.sysroot.is_host() {
        std::fs::canonicalize(src).ok()
    } else {
        crate::resolver::canonical_in(resolution.sysroot.path(), src)
    };
    if let Some(real) = &real {
        after_walk(real);
    }
    // The open stays in the root too, so a link swapped in after the walk cannot
    // lead to a host file (TASK-562). It does not wait on a FIFO.
    let opened = real.map(|real| (crate::resolver::open_in(root, &real, true), real));
    match opened {
        Some((Ok(file), real)) => Ok(Some((file, real))),
        // The walk proved it there (the host's, or the one inside the root), so
        // the root changed under the pack. A host path outside the root that
        // `canonical_in` passed through unwalked is only missing.
        Some((Err(e), real))
            if e.kind() == std::io::ErrorKind::NotFound
                && (resolution.sysroot.is_host() || real.starts_with(&resolution.sysroot)) =>
        {
            Err(e).with_context(|| nss_changed(&real))
        }
        Some((Err(e), _)) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Some((Err(e), real)) => Err(e).with_context(|| format!("cannot read {}", printable(&real))),
        None => Ok(None),
    }
}

// The minimal /etc/passwd and /etc/group.
fn write_user_db(dest: &Path, report: &mut IncludeReport) -> Result<()> {
    for (path, body) in [
        ("/etc/passwd", MINIMAL_PASSWD),
        ("/etc/group", MINIMAL_GROUP),
    ] {
        write_into(dest, Path::new(path), body.as_bytes())?;
        crate::verbose::line(|| format!("wrote {path}"));
        report.staged.push(PathBuf::from(path));
    }
    Ok(())
}

/// One staged ELF file's size, before and after an optional strip.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct SizeEntry {
    pub path: String,
    pub before: u64,
    pub after: u64,
}

/// Sizes of the staged ELF payload (binary + loader + libraries + NSS modules), with totals.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct SizeReport {
    pub entries: Vec<SizeEntry>,
    pub total_before: u64,
    pub total_after: u64,
    pub stripped: bool,
    /// The executable was UPX-compressed (its `after` reflects the compressed size).
    pub upx: bool,
}

impl std::fmt::Display for SizeReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Show before -> after columns whenever a size reduction was applied (strip or UPX).
        let reduced = self.stripped || self.upx;
        for e in &self.entries {
            // A library's path ends in the DT_NEEDED name the resolver searched for, a raw
            // string out of the packed binary.
            let path = crate::display::escape_if_line_breaking(&e.path);
            if reduced {
                writeln!(f, "  {:>10} -> {:>10}  {path}", e.before, e.after)?;
            } else {
                writeln!(f, "  {:>10}  {path}", e.after)?;
            }
        }
        if reduced {
            let saved = self.total_before.saturating_sub(self.total_after);
            write!(
                f,
                "  total {} -> {} bytes (saved {})",
                self.total_before, self.total_after, saved
            )
        } else {
            write!(f, "  total {} bytes", self.total_after)
        }
    }
}

/// What [`strip_and_measure_with`] does to the staged files besides measuring them.
#[derive(Debug, Clone, Copy)]
pub struct SizeOptions<'a> {
    /// Other files staged at their host paths, as [`IncludeReport::staged`] lists them.
    pub extra: &'a [PathBuf],
    /// The strip program, `None` to keep the files whole: a foreign-arch image needs a strip
    /// that reads its machine.
    pub strip: Option<&'a str>,
    /// UPX-compress the binary after the strip (`--upx`).
    pub upx: bool,
}

/// Measure the staged ELF payload, optionally stripping each file first. Strip uses
/// `strip --strip-unneeded`, which is safe for both executables and shared objects
/// (it keeps the dynamic symbols the loader needs). A non-ELF `--include` is measured but
/// never stripped. The shared objects of `opts.extra`, the NSS modules, are stripped and
/// counted too, and the rest is left alone.
///
/// # Errors
///
/// Fails when a staged file cannot be read, and when the strip program or `upx` is missing or
/// fails.
pub fn strip_and_measure_with(
    dest: &Path,
    tree: &StagedTree,
    resolution: &Resolution,
    opts: SizeOptions,
) -> Result<SizeReport> {
    let SizeOptions { extra, strip, upx } = opts;
    let binary = staged_path(dest, &tree.entrypoint, false)?;
    let targets = size_targets(dest, tree, resolution, extra, &binary)?;

    let mut report = SizeReport {
        stripped: strip.is_some(),
        upx,
        ..Default::default()
    };
    // Measure everything before any strip, so one batched strip call serves all files.
    let mut sizes_before = Vec::with_capacity(targets.len());
    let mut elves = Vec::new();
    for (path, _) in &targets {
        sizes_before.push(std::fs::metadata(path)?.len());
        // A non-ELF `--include` (a plugin's data file) is in `libs` by design. strip rejects
        // it ("file format not recognized"), so it ships byte-identical instead.
        if strip.is_some() && is_elf(path)? {
            elves.push(path.as_path());
        }
    }
    if let Some(program) = strip {
        strip_all(program, &elves, crate::proc::exec_args_budget())?;
    }
    // Strip first (a smaller input compresses better), then UPX the executable.
    if upx {
        run_upx(&binary)?;
    }
    for ((path, label), before) in targets.into_iter().zip(sizes_before) {
        let after = std::fs::metadata(&path)?.len();
        report.total_before += before;
        report.total_after += after;
        report.entries.push(SizeEntry {
            path: label,
            before,
            after,
        });
    }
    Ok(report)
}

// The ELF files we placed: the binary, the loader, and every resolved library, then the
// shared objects of `extra`. UPX compresses the executable ONLY — compressing the loader or
// a shared library would break startup — so it is applied to the binary (the first target)
// alone. Each target is (file to measure, path the report shows).
fn size_targets(
    dest: &Path,
    tree: &StagedTree,
    resolution: &Resolution,
    extra: &[PathBuf],
    binary: &Path,
) -> Result<Vec<(PathBuf, String)>> {
    let shown = |p: PathBuf| {
        let label = display_image_path(dest, &p);
        (p, label)
    };
    let mut targets: Vec<(PathBuf, String)> = vec![shown(binary.to_path_buf())];
    // Measure the loader where stage_loader put it (strip rewrites in place, so never the
    // raw join), but keep reporting it by its PT_INTERP string, as `interpreter` does.
    match (&tree.loader, &resolution.interpreter) {
        (Some(loader), Some(interp)) => {
            let label = display_image_path(dest, &under(dest, &interp.image_path));
            targets.push((under(dest, loader), label));
        }
        (None, None) => {}
        // `stage_loader` fills the tree's loader from this interpreter; a mismatch would skip it.
        _ => bail!("the staged tree and the resolution disagree about the loader"),
    }
    // Measure where the walk resolved the library, but label it by its own path, as the
    // loader is labelled above.
    for lib in &resolution.libs {
        // The loader reached again by its real path is the same file, already counted above.
        if tree.loader.is_some() && is_loader_alias(resolution, lib) {
            continue;
        }
        let image = resolution.image_path(&lib.path);
        let staged = staged_path(dest, &image, false)?;
        targets.push((staged, display_image_path(dest, &under(dest, &image))));
    }
    let is_lib = |p: &Path| resolution.libs.iter().any(|l| l.path == p);
    for module in extra {
        if is_shared_object_name(module) && !is_lib(module) {
            let image = resolution.image_path(module);
            let staged = staged_path(dest, &image, false)?;
            targets.push((staged, display_image_path(dest, &under(dest, &image))));
        }
    }
    Ok(targets)
}

/// `strip --strip-unneeded` every path, in as few calls as `budget` argument bytes allow.
///
/// A call that exits non-zero and leaves nothing new beside its targets is rerun one file at a
/// time, in order, so the error names the file that broke, exactly as a per-file run did. A
/// spawn failure is final: no rerun. So is a call killed by a signal, or one that leaves a new
/// entry beside a target, such as strip's temp file.
fn strip_all(program: &str, paths: &[&Path], budget: usize) -> Result<()> {
    for chunk in crate::proc::exec_runs(paths, budget) {
        let staged = dir_entries(chunk)?;
        let out = Command::new(program)
            .arg("--strip-unneeded")
            .args(chunk)
            .output()
            .map_err(|e| not_started(program, "install binutils?", e))?;
        let more = match chunk.len() - 1 {
            0 => String::new(),
            n => format!(" and {n} more"),
        };
        // A killed strip can leave its temp file beside a target: fail, never rerun.
        if let Some(signal) = std::os::unix::process::ExitStatusExt::signal(&out.status) {
            bail!(
                "{program} was killed by signal {signal} on {}{more}:{}",
                printable(chunk[0]),
                crate::proc::quote_output(&out.stderr, crate::proc::QUOTED_LINES)
            );
        }
        if !out.status.success() {
            // A wrapper that maps strip's signal death to 128+n exits with a code, so the
            // temp file can be there too, and the rerun would ship it.
            if let Some(left) = dir_entries(chunk)?.difference(&staged).next() {
                bail!(
                    "{program} failed ({}) on {}{more} and left {} behind:{}",
                    out.status,
                    printable(chunk[0]),
                    printable(left),
                    crate::proc::quote_output(&out.stderr, crate::proc::QUOTED_LINES)
                );
            }
            for path in chunk {
                run_in_place(program, "--strip-unneeded", path, "install binutils?")?;
            }
        }
    }
    Ok(())
}

// Every entry in the directories that hold `paths`.
fn dir_entries(paths: &[&Path]) -> Result<BTreeSet<PathBuf>> {
    let dirs: BTreeSet<&Path> = paths.iter().filter_map(|p| p.parent()).collect();
    let mut entries = BTreeSet::new();
    for dir in dirs {
        let listing = std::fs::read_dir(dir)
            .and_then(|list| {
                list.map(|e| e.map(|e| e.path()))
                    .collect::<std::io::Result<Vec<_>>>()
            })
            .with_context(|| format!("listing {}", printable(dir)))?;
        entries.extend(listing);
    }
    Ok(entries)
}

// The four bytes every ELF file starts with.
const ELF_MAGIC: [u8; 4] = *b"\x7fELF";

// Does the staged file start with the ELF magic? A file shorter than the magic is data; any
// other read error fails the pack rather than shipping the file unstripped in silence.
fn is_elf(path: &Path) -> Result<bool> {
    use std::io::Read;
    let mut magic = [0u8; 4];
    let read = std::fs::File::open(path).and_then(|mut f| f.read_exact(&mut magic));
    match read {
        Ok(()) => Ok(magic == ELF_MAGIC),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e).with_context(|| format!("reading {}", printable(path))),
    }
}

// Compress an executable in place with UPX (`--best` for ratio). UPX is absent on many
// hosts, so a spawn failure is surfaced as a clear, actionable error, not a panic.
fn run_upx(path: &Path) -> Result<()> {
    run_in_place("upx", "--best", path, "install upx?")
}

/// Run `program flag path`, rewriting the file in place, and fail loudly either way.
///
/// Both tools are absent on many hosts, so a spawn failure carries `hint` rather than a bare
/// "No such file or directory", and a non-zero exit carries the tool's own stderr rather than
/// a panic. The two call sites differ only in the program, the flag and that hint.
fn run_in_place(program: &str, flag: &str, path: &Path, hint: &str) -> Result<()> {
    let out = Command::new(program)
        .arg(flag)
        .arg(path)
        .output()
        .map_err(|e| not_started(program, hint, e))?;
    if !out.status.success() {
        bail!(
            "{program} failed on {}:{}",
            printable(path),
            crate::proc::quote_output(&out.stderr, crate::proc::QUOTED_LINES)
        );
    }
    Ok(())
}

// Why `program` did not start. `strip_all` sizes its argument list to half the room that the
// environment leaves, so E2BIG means the environment, and to install the tool would not help.
fn not_started(program: &str, hint: &str, e: std::io::Error) -> anyhow::Error {
    let why = match e.kind() {
        std::io::ErrorKind::ArgumentListTooLong => {
            "the environment is too large to start it, so unset some variables"
        }
        _ => hint,
    };
    anyhow::Error::new(e).context(format!("running {program} ({why})"))
}

// Show a staged file by its image-absolute path, not the temp staging prefix.
fn display_image_path(dest: &Path, staged: &Path) -> String {
    staged.strip_prefix(dest).map_or_else(
        |_| staged.display().to_string(),
        |rel| format!("/{}", rel.display()),
    )
}

// glibc's `libc.so.6`, whose directory holds the version-matched NSS modules. Only that
// exact name: another name that starts `libc.so` is any library a search path reached.
fn glibc(resolution: &Resolution) -> Option<&ResolvedLib> {
    resolution.libs.iter().find(|l| l.soname == "libc.so.6")
}

// `check_nss_module` on a module's staged copy. A refused copy is removed, because it may hold
// a host secret and an --output tree outlives the failed pack (TASK-370).
fn check_staged_nss(
    name: &str,
    real: &Path,
    staged: &Path,
    libc: &crate::resolver::ElfInfo,
) -> Result<()> {
    let checked = crate::resolver::open_in(Path::new("/"), staged, true)
        .with_context(|| format!("cannot read {}", printable(staged)))
        .and_then(|file| check_nss_module(name, staged, &file, libc));
    let Err(e) = checked else {
        return Ok(());
    };
    refuse_staged_copy(
        staged,
        e.context(format!(
            "{} changed while scratchsmith packed it",
            printable(real)
        )),
    )
}

// Remove a refused staged copy, then return `refusal`. The copy may hold a host secret, and an
// --output tree outlives the failed pack (TASK-370, TASK-410). A failed remove is the error.
fn refuse_staged_copy(staged: &Path, refusal: anyhow::Error) -> Result<()> {
    std::fs::remove_file(staged)
        .with_context(|| format!("removing the staged copy {}", printable(staged)))?;
    Err(refusal)
}

// An NSS module the walk found and the open did not.
fn nss_changed(real: &Path) -> String {
    format!(
        "{} changed while scratchsmith packed it: it was there when its links were walked, and \
         not when it was opened",
        printable(real)
    )
}

// glibc loads an NSS module by a fixed name from libc's directory, so the module gets the
// checks a library the binary named gets. The name can be a link to any host file, such as
// `~/.docker/config.json`, which would ship in the image. `real` is the module's real path.
// The module must be a regular file and a shared object of libc's class and machine, the
// only file glibc's `dlopen` loads there.
// Returns the SHA-256 of the bytes it checked, which the copy must match when the resolver did
// not hold the module open.
// `file` is `real`, open. Nothing here opens a path.
fn check_nss_module(
    name: &str,
    real: &Path,
    file: &std::fs::File,
    libc: &crate::resolver::ElfInfo,
) -> Result<[u8; 32]> {
    use std::io::Read;
    let refuse = |what: &str| {
        anyhow::anyhow!(
            "the NSS module `{name}` beside libc resolved to {}, and {what}. Refusing it, \
             because that name can point at any host file. Put glibc's own module there, or \
             leave it out with `--nss`.",
            printable(real)
        )
    };
    // fstat on the open file: the open did not wait on a FIFO.
    let meta = file
        .metadata()
        .with_context(|| format!("cannot read {}", printable(real)))?;
    if !meta.is_file() {
        return Err(refuse("that is not a regular file"));
    }
    // The magic first, so a large host file is refused after four bytes, not read whole.
    let mut file = file;
    let mut magic = [0u8; 4];
    if file.read_exact(&mut magic).is_err() || magic != ELF_MAGIC {
        return Err(refuse("that file is not an ELF"));
    }
    let mut bytes = magic.to_vec();
    file.read_to_end(&mut bytes)
        .with_context(|| format!("cannot read {}", printable(real)))?;
    let info = crate::resolver::parse_elf_info(&bytes)
        .map_err(|e| refuse(&format!("that file cannot be parsed as an ELF ({e:#})")))?;
    if info.e_type != goblin::elf::header::ET_DYN {
        return Err(refuse(&format!(
            "that file is {}, not a shared object",
            crate::resolver::elf_type_name(info.e_type)
        )));
    }
    if (info.is_64, info.machine) != (libc.is_64, libc.machine) {
        return Err(refuse(
            "that file is built for another ELF class or machine than libc",
        ));
    }
    Ok(crate::resolver::sha256(&bytes))
}

// File placement only — no ld.so.cache — so the copy and symlink logic is testable
// without the external ldconfig tool.
fn stage_files(
    binary: &Path,
    resolution: &Resolution,
    dest: &Path,
    symlinks: SymlinkMode,
) -> Result<StagedTree> {
    let place = Placement {
        symlinks,
        at: None,
        named: None,
    };
    stage_files_at(binary, resolution, dest, place)
}

fn stage_files_at(
    binary: &Path,
    resolution: &Resolution,
    dest: &Path,
    place: Placement,
) -> Result<StagedTree> {
    let Placement {
        symlinks,
        at,
        named,
    } = place;
    // Never build an image known to be broken; the caller must fix the deps first.
    if !resolution.missing.is_empty() {
        bail!(
            "refusing to stage: unresolved dependencies: {}",
            resolution.missing_for_display()
        );
    }

    let binary_real = stage_binary(binary, resolution, dest, at)?;

    // The path the USER named is not always the real one. `pack /usr/bin/python3` follows a
    // link to python3.13, and the image then has no /usr/bin/python3 at all, which is a
    // surprise for anything that execs the name rather than the target. Put the link back,
    // unless the caller asked for the flattening default. Its target IS staged (just above),
    // so it can never dangle, and the entrypoint stays the real path either way.
    //
    // The value is RELATIVE, like every other link the stager writes. An absolute value
    // resolves against the host root whenever the tree is not mounted as `/`, which is the
    // whole of the `--no-build --output DIR` case.
    // A binary placed with `at` has no name of its own in the image to link back.
    let named = match at {
        Some(_) => None,
        None => Some(resolution.image_path(&named_binary_path(named.unwrap_or(binary))?)),
    }
    .filter(|named| *named != binary_real);
    let named_linked = named.is_some() && symlinks != SymlinkMode::CopyAll;
    if let Some(named) = named.as_ref().filter(|_| named_linked) {
        stage_name_link(dest, named, &binary_real)?;
    }

    let loader = stage_loader(resolution, dest)?;

    stage_libs(resolution, dest, loader.as_deref())?;
    for (edge, at, real) in resolution.opened_paths() {
        let at = resolution.image_path(&at);
        link_found_path(dest, &at, &resolution.image_path(real))
            .with_context(|| soname_context(&edge.soname))?;
    }
    if let Some(search) = &resolution.musl {
        for (at, real) in &search.links {
            let at = resolution.image_path(at);
            link_found_path(dest, &at, &resolution.image_path(real))?;
        }
    }

    Ok(StagedTree {
        root: dest.to_path_buf(),
        entrypoint: binary_real,
        loader,
        // `pack` sets it from the ELF read it already did, so a read error there fails loud.
        machine: None,
        named,
        named_linked,
    })
}

// Mirror the binary at its real path so any $ORIGIN-relative RPATH still resolves;
// that same absolute path is the default entrypoint. Returns that image path.
fn stage_binary(
    binary: &Path,
    resolution: &Resolution,
    dest: &Path,
    at: Option<&Path>,
) -> Result<PathBuf> {
    // Under `--sysroot` the binary is already its real path in the root (TASK-339), and the
    // host's walk could leave the root through a link swapped in since. A path the resolution
    // keeps a read of is a real path too, and a link swapped in there must not move the binary.
    let in_root = !resolution.sysroot.is_host() && binary.starts_with(&resolution.sysroot);
    let binary_host = if in_root || resolution.pins.holds(binary) {
        binary.to_path_buf()
    } else {
        std::fs::canonicalize(binary).with_context(|| format!("locating {}", printable(binary)))?
    };
    // A binary under `--sysroot` sits in the image without the prefix, as its libraries do.
    let binary_real = match at {
        Some(at) => at.to_path_buf(),
        None => resolution.image_path(&binary_host),
    };
    let pin = resolution.pins.get(&binary_host);
    let staged = copy_pinned(&binary_host, pin, resolution.root(), dest, &binary_real)?;
    check_staged_digest(&binary_host, &staged, resolution.pins.digest(&binary_host))?;
    crate::verbose::line(|| {
        format!(
            "staged the binary {} at {}",
            binary_host.display(),
            binary_real.display()
        )
    });
    Ok(binary_real)
}

// Link the name the user gave to the staged binary, unless that path is staged already.
fn stage_name_link(dest: &Path, named: &Path, binary_real: &Path) -> Result<()> {
    if !is_staged(dest, named) {
        let dir = named.parent().unwrap_or(Path::new("/"));
        place_symlink(dest, named, &relative_link_value(dir, binary_real))?;
        crate::verbose::line(|| {
            format!(
                "linked {} to the binary {}",
                named.display(),
                binary_real.display()
            )
        });
    }
    Ok(())
}

// The kernel execs PT_INTERP verbatim, so the loader must live where that path resolves.
// Returns where it was staged.
fn stage_loader(resolution: &Resolution, dest: &Path) -> Result<Option<PathBuf>> {
    let loader = match &resolution.interpreter {
        Some(interp) => {
            let target = interp_target(dest, &interp.image_path)?;
            let pin = resolution.pins.get(&interp.source);
            let staged = copy_pinned(&interp.source, pin, resolution.root(), dest, &target)?;
            let digest = resolution.pins.digest(&interp.source);
            check_staged_digest(&interp.source, &staged, digest)?;
            if !resolution.pins.holds(&interp.source) {
                let e_type = resolution.elf_types.get(&interp.source).copied();
                check_staged_copy(&interp.source, &staged, e_type)?;
            }
            crate::verbose::line(|| {
                format!(
                    "staged the interpreter {} from {}",
                    interp.image_path.display(),
                    interp.source.display()
                )
            });
            Some(target)
        }
        None => None,
    };
    Ok(loader)
}

// Each library: place the real file, then recreate the soname symlink the loader
// looks up when the real file name differs (the versioned-soname case). `libs` keeps one name
// per file, so `stage_files_at` links the paths that every other name opens.
fn stage_libs(resolution: &Resolution, dest: &Path, loader: Option<&Path>) -> Result<()> {
    for lib in &resolution.libs {
        stage_lib(resolution, dest, lib, loader)?;
    }
    Ok(())
}

fn stage_lib(
    resolution: &Resolution,
    dest: &Path,
    lib: &ResolvedLib,
    loader: Option<&Path>,
) -> Result<()> {
    let image = resolution.image_path(&lib.path);
    // On a merged-/usr host the loader has two names: PT_INTERP (`/lib64/...`) and the
    // real path libc's DT_NEEDED resolves to. One host file stays one file in the image.
    if let Some(loader) = loader.filter(|_| is_loader_alias(resolution, lib)) {
        link_to_loader(dest, &image, loader)?;
        crate::verbose::line(|| format!("linked {} to the interpreter", lib.path.display()));
    } else {
        let pin = resolution.pins.get(&lib.path);
        let staged = copy_pinned(&lib.path, pin, resolution.root(), dest, &image)?;
        let digest = resolution.pins.digest(&lib.path);
        check_staged_digest(&lib.path, &staged, digest)?;
        if !resolution.pins.holds(&lib.path) {
            let e_type = resolution.elf_types.get(&lib.path).copied();
            check_staged_copy(&lib.path, &staged, e_type)?;
        }
        crate::verbose::line(|| format!("staged {}", lib.path.display()));
    }
    // `./libx.so` too: ld.so.cache can then answer the bare name of a file with no DT_SONAME.
    let bare = lib.soname.strip_prefix("./").unwrap_or(&lib.soname);
    if crate::resolver::is_bare(bare) {
        let dir = image.parent().context("library has no parent dir")?;
        link_found_path(dest, &dir.join(bare), &image)
            .with_context(|| soname_context(&lib.soname))?;
    }
    Ok(())
}

// The image path for the name the user gave. `std::path::absolute` keeps a `..`, so
// `../app` never equals the real path and its link lands on the staged binary, and the link
// value counts the `..` as a directory. Only then is the parent canonicalized, the way the
// kernel walks it. A path with no `..` stays as given, so `/bin/python3` is not rewritten to
// `/usr/bin/python3` on a merged-/usr host.
pub(crate) fn named_binary_path(binary: &Path) -> Result<PathBuf> {
    use std::path::Component;
    let named =
        std::path::absolute(binary).with_context(|| format!("resolving {}", printable(binary)))?;
    if !named.components().any(|c| c == Component::ParentDir) {
        return Ok(named);
    }
    // The binary was already canonicalized, so its parent exists and its name is a file.
    let (Some(dir), Some(name)) = (named.parent(), named.file_name()) else {
        return Ok(named);
    };
    let dir = std::fs::canonicalize(dir).with_context(|| format!("locating {}", printable(dir)))?;
    Ok(dir.join(name))
}

// Where the loader goes: PT_INTERP resolved inside the image (see `image_dir`). Joining the raw
// string under `dest` left the walk to the HOST, so `/../../tmp/x` landed outside the staging
// root. The directories on the way are created, as that join's `create_dir_all` did, because
// the image still carries the unchanged string: `/lib/../lib64/ld.so` needs `/lib` too.
fn interp_target(dest: &Path, pt_interp: &Path) -> Result<PathBuf> {
    use std::path::Component;
    let shown = || crate::display::escape_for_display(&pt_interp.to_string_lossy());
    let Some(Component::Normal(name)) = pt_interp.components().next_back() else {
        bail!("PT_INTERP {} does not name a file", shown());
    };
    let dir = pt_interp.parent().unwrap_or(Path::new("/"));
    let dir = image_dir(dest, dir, true).with_context(|| format!("PT_INTERP {}", shown()))?;
    Ok(dir.join(name))
}

// A directory path resolved the way the kernel resolves it once the tree is the root: `.`
// drops, `..` pops and stays at the root, and each staged link on the way is followed by the
// value it carries, read inside the image as `link_target_in_image` reads one (its walk,
// `lexical_image_path`, is the twin of this one for a path with no link on it). The HOST must
// never follow a staged link: an absolute value, or `..` out of a link, would then name a host
// path. The result holds no link, so a host call under it stays inside `dest`. `create` makes
// each missing directory; without it, `..` out of a missing one fails, as the host's walk did.
fn image_dir(dest: &Path, dir: &Path, create: bool) -> Result<PathBuf> {
    use std::path::Component;
    // The kernel's own limit before ELOOP.
    const MAX_LINKS: usize = 40;
    enum Step {
        Root,
        Up,
        Name(std::ffi::OsString),
    }
    // Pending steps, last one first, so a link's value can be pushed in front of the rest.
    let push = |todo: &mut Vec<Step>, p: &Path| {
        todo.extend(p.components().rev().filter_map(|c| match c {
            Component::Prefix(_) | Component::RootDir => Some(Step::Root),
            Component::CurDir => None,
            Component::ParentDir => Some(Step::Up),
            Component::Normal(n) => Some(Step::Name(n.to_owned())),
        }));
    };
    let shown = |p: &Path| crate::display::escape_for_display(&p.to_string_lossy());
    // The walk creates one directory at a time under the root, so the root comes first.
    if create {
        std::fs::create_dir_all(dest).with_context(|| format!("creating {}", printable(dest)))?;
    }
    let mut todo = Vec::new();
    push(&mut todo, dir);
    let mut at = PathBuf::from("/");
    let (mut links, mut missing) = (0, false);
    while let Some(step) = todo.pop() {
        match step {
            Step::Root => (at, missing) = (PathBuf::from("/"), false),
            Step::Up if missing => bail!("{} is not a directory in the image", shown(&at)),
            Step::Up => {
                at.pop();
            }
            Step::Name(name) => {
                let next = at.join(name);
                let host = under(dest, &next);
                if missing {
                    at = next;
                    continue;
                }
                match host.symlink_metadata() {
                    Ok(m) if m.file_type().is_symlink() => {
                        links += 1;
                        if links > MAX_LINKS {
                            bail!("{}: too many levels of links", shown(&next));
                        }
                        let value = std::fs::read_link(&host)
                            .with_context(|| format!("reading the link {}", printable(&host)))?;
                        // A relative value resolves against `at`, the link's own directory.
                        push(&mut todo, &value);
                    }
                    Ok(m) if m.is_dir() => at = next,
                    Ok(_) => bail!("{} is not a directory in the image", shown(&next)),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        if create {
                            std::fs::create_dir(&host)
                                .with_context(|| format!("creating {}", printable(&host)))?;
                        } else {
                            missing = true;
                        }
                        at = next;
                    }
                    Err(e) => {
                        return Err(e).with_context(|| format!("reading {}", printable(&host)))
                    }
                }
            }
        }
    }
    Ok(at)
}

// Give the loader what it needs to find the staged libraries: glibc's ld.so.cache, or musl's
// search path file. musl reads no cache, and an Alpine host has no glibc `ldconfig`, so a musl
// image skips the cache before any `ldconfig` call. A static binary has no loader to read
// either, and no libc beside which NSS modules could be staged for a `dlopen` that reads the
// cache, so it skips both: on Alpine, where `ldconfig` is a stub that writes no cache, it still
// packs.
fn configure_loader(dest: &Path, resolution: &Resolution) -> Result<()> {
    match &resolution.musl {
        Some(search) => write_musl_path_file(dest, search),
        None if is_static(resolution) => {
            crate::verbose::line(|| "no loader cache: the binary is static".to_string());
            Ok(())
        }
        None => generate_ld_cache(dest, resolution),
    }
}

// No loader and no library to load, the packed binary's or an `--add-binary` one's.
fn is_static(resolution: &Resolution) -> bool {
    resolution.interpreter.is_none() && resolution.libs.is_empty()
}

// Write musl's search path file only when the system search found a library outside musl's
// default directories. Once the file exists, musl searches only what it lists, so it lists
// those directories and the defaults, sorted, one per line. A library found through the
// binary's own search path needs no entry, because that search path works in the image too.
fn write_musl_path_file(dest: &Path, search: &MuslSearch) -> Result<()> {
    let defaults: Vec<PathBuf> = MUSL_DEFAULT_DIRS.iter().map(PathBuf::from).collect();
    if search.system_dirs.iter().all(|dir| defaults.contains(dir)) {
        return Ok(());
    }
    let dirs: BTreeSet<&PathBuf> = search.system_dirs.iter().chain(&defaults).collect();
    // The raw bytes, as musl reads them: `display()` would turn a non-UTF-8 name into U+FFFD.
    let body: Vec<u8> = dirs
        .iter()
        .flat_map(|d| d.as_os_str().as_bytes().iter().chain(b"\n"))
        .copied()
        .collect();
    write_into(dest, &search.path_file, &body)?;
    crate::verbose::line(|| {
        format!(
            "wrote {} for {}",
            search.path_file.display(),
            dirs.iter()
                .map(|d| d.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )
    });
    Ok(())
}

// Regenerate /etc/ld.so.cache inside the staged root. A fresh root has no
// ld.so.conf, so write one listing every dir we staged into, then let ldconfig
// (which knows the glibc cache format) build the cache against that root. The host's
// ldconfig skips libraries of another architecture, so for a loader of another
// architecture the cache is built in Rust instead (`ldcache`).
fn generate_ld_cache(dest: &Path, resolution: &Resolution) -> Result<()> {
    use std::fmt::Write;
    let mut dirs = BTreeSet::new();
    for lib in &resolution.libs {
        if let Some(dir) = resolution.image_path(&lib.path).parent() {
            dirs.insert(dir.to_path_buf());
        }
    }
    if let Some(interp) = &resolution.interpreter {
        if let Some(dir) = interp.image_path.parent() {
            dirs.insert(dir.to_path_buf());
        }
    }

    let mut body = String::new();
    for dir in &dirs {
        let _ = writeln!(body, "{}", dir.display());
    }
    write_into(dest, Path::new("/etc/ld.so.conf"), body.as_bytes())?;

    if let Some(machine) = foreign_loader(resolution) {
        let dirs: Vec<PathBuf> = dirs.iter().cloned().collect();
        let cache = crate::ldcache::build(dest, &dirs, machine)?;
        write_into(dest, Path::new("/etc/ld.so.cache"), &cache)?;
    } else {
        refuse_climbing_sonames(dest)?;
        run_ldconfig(dest)?;
    }

    let cache = staged_path(dest, Path::new("/etc/ld.so.cache"), false)?;
    if !cache.exists() {
        bail!("ldconfig produced no cache at {}", printable(&cache));
    }
    crate::verbose::line(|| {
        let shown: Vec<_> = dirs.iter().map(|d| d.display().to_string()).collect();
        format!("built /etc/ld.so.cache for {}", shown.join(", "))
    });
    Ok(())
}

// The staged loader's ELF machine when it is not this host's. The loader names the image's
// architecture: every library it loads is of its machine.
fn foreign_loader(resolution: &Resolution) -> Option<u16> {
    let interp = resolution.interpreter.as_ref()?;
    let machine = resolved_info(resolution, &interp.source).ok()?.machine;
    (machine != crate::resolver::host_machine()).then_some(machine)
}

// Map an absolute image path to its location under the staging root. The HOST walks the
// result, so it is right only where no staged link can be on the way; anything that touches
// the tree goes through `staged_path`.
fn under(root: &Path, abs: &Path) -> PathBuf {
    root.join(abs.strip_prefix("/").unwrap_or(abs))
}

/// The host path of `image` inside the staging root `dest`, with every staged link on the way
/// read inside the image (`image_dir`). A link staged earlier in this pack, such as an
/// `--add-file` link `lib -> /usr/lib`, would let a plain join follow it to the host's `/usr/lib`.
/// `create` makes the missing directories. The final name is not resolved: a caller that
/// writes replaces it by a rename (`copy_into`, `write_into`), never writes through it.
pub(crate) fn staged_path(dest: &Path, image: &Path, create: bool) -> Result<PathBuf> {
    let Some(name) = image.file_name() else {
        return Ok(under(dest, &image_dir(dest, image, create)?));
    };
    let dir = image_dir(dest, image.parent().unwrap_or(Path::new("/")), create)?;
    Ok(under(dest, &dir.join(name)))
}

// Whether anything (a link included) is at `image` in the staged tree. A path through a
// missing directory is simply not there.
fn is_staged(dest: &Path, image: &Path) -> bool {
    staged_path(dest, image, false).is_ok_and(|p| p.symlink_metadata().is_ok())
}

/// Whether the image opens a regular file at `image`, each staged link read inside the image.
pub(crate) fn opens_file(dest: &Path, image: &Path) -> bool {
    let mut at = image.to_path_buf();
    // The kernel's own limit before ELOOP.
    for _ in 0..40 {
        let Ok(host) = staged_path(dest, &at, false) else {
            return false;
        };
        let Ok(value) = std::fs::read_link(&host) else {
            return host.is_file();
        };
        // A relative value starts at the link's own directory, which `staged_path` resolved.
        let dir = host.strip_prefix(dest).ok().and_then(Path::parent);
        at = Path::new("/")
            .join(dir.unwrap_or(Path::new("")))
            .join(value);
    }
    false
}

// Write a generated file at an image path, replacing whatever is there by a rename, as
// `copy_into` does, so a link at that name is swapped out rather than written through.
fn write_into(dest: &Path, image: &Path, body: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let target = staged_path(dest, image, true)?;
    persist_sibling(&target, |tmp| {
        tmp.write_all(body)
            .with_context(|| format!("writing {}", printable(&target)))?;
        // A generated file is world-readable, as `std::fs::write` left it under the usual umask.
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o644))
            .with_context(|| format!("writing {}", printable(&target)))
    })
}

// Fill a sibling tempfile of `target` and rename it over the name, so a link or a hard link
// there is replaced, never written through. `fill` writes the bytes and sets the mode; when it
// fails, the tempfile is removed and `target` is left as it was.
fn persist_sibling(
    target: &Path,
    fill: impl FnOnce(&mut tempfile::NamedTempFile) -> Result<()>,
) -> Result<()> {
    let dir = target.parent().context("a staged file has no directory")?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".scratchsmith-")
        .tempfile_in(dir)
        .with_context(|| format!("creating a file in {}", printable(dir)))?;
    fill(&mut tmp)?;
    tmp.persist(target)
        .with_context(|| format!("replacing {}", printable(target)))?;
    Ok(())
}

/// A shared object by its file name: the name holds `.so`, as the NSS modules count. Only
/// the file name counts, so a whole path is safe to pass: a directory such as `x.sources/`
/// does not match. A path with no file name is not one.
pub(crate) fn is_shared_object_name(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|n| n.to_string_lossy().contains(".so"))
}

// Whether `lib` is the loader itself, found again by its real path (libc's DT_NEEDED on a
// merged-/usr host). `stage_lib` links it and the size report skips it; both ask here.
fn is_loader_alias(resolution: &Resolution, lib: &ResolvedLib) -> bool {
    resolution
        .interpreter
        .as_ref()
        .is_some_and(|interp| interp.source == lib.path)
}

// Stage `image_path` as a relative link to the staged loader, unless it is the loader's own
// path. Whatever is already at the name is replaced, as `copy_into` replaces it.
fn link_to_loader(dest: &Path, image_path: &Path, loader: &Path) -> Result<()> {
    let name = image_path
        .file_name()
        .context("a staged file has no name")?;
    let dir = image_dir(dest, image_path.parent().unwrap_or(Path::new("/")), true)?;
    let at = dir.join(name);
    if at == loader {
        return Ok(());
    }
    let link = under(dest, &at);
    if link.symlink_metadata().is_ok_and(|md| !md.is_dir()) {
        std::fs::remove_file(&link).with_context(|| format!("replacing {}", printable(&link)))?;
    }
    let value = relative_link_value(&dir, loader);
    std::os::unix::fs::symlink(&value, &link)
        .with_context(|| format!("linking {} -> {}", printable(&at), printable(&value)))
}

// Returns the staged copy's path on the host. `src` opens inside `from`, the `--sysroot` root
// or `/`, as `copy_pinned` opens it.
fn copy_into(src: &Path, from: &Path, root: &Path, abs_target: &Path) -> Result<PathBuf> {
    copy_pinned(src, None, from, root, abs_target)
}

// `copy_into`, from `pin` when the resolver held the file it read open. The path is then never
// opened again, so a link or file swapped in at it after the resolution cannot ship (TASK-405).
fn copy_pinned(
    src: &Path,
    pin: Option<&crate::resolver::PinnedFile>,
    from: &Path,
    root: &Path,
    abs_target: &Path,
) -> Result<PathBuf> {
    if let Some(pin) = pin {
        return copy_from_handle(src, pin.file(), Some(pin.read()), root, abs_target);
    }
    // Opened inside a `--sysroot` root as the resolver's reads are, so a link swapped in after
    // the walk cannot lead to a host file (TASK-562). The open does not wait on a FIFO with no
    // writer, and fstat on the open file refuses anything but a regular file.
    let reading = || format!("cannot read {}", printable(src));
    let file = crate::resolver::open_in(from, src, true).with_context(reading)?;
    if !file.metadata().with_context(reading)?.is_file() {
        bail!(
            "{} is not a regular file, so it cannot be staged",
            printable(src)
        );
    }
    copy_from_handle(src, &file, None, root, abs_target)
}

// The copy of an open file: to a sibling, renamed over the name, with the bytes and the mode
// read from the file. A file already at the name is replaced, never written into: a read-only
// copy (a 0444 CA bundle) would refuse the write for anyone but root, and a hard link or a
// symlink would carry it elsewhere. With `read`, the resolver's read of a held file, a copy
// whose stamp differs from that read is refused before it reaches the name.
fn copy_from_handle(
    src: &Path,
    file: &std::fs::File,
    read: Option<crate::resolver::ReadStamp>,
    root: &Path,
    abs_target: &Path,
) -> Result<PathBuf> {
    use std::io::Seek;
    let target = staged_path(root, abs_target, true)?;
    let copying = || format!("copying {} -> {}", printable(src), printable(&target));
    persist_sibling(&target, |tmp| {
        // The resolver read the file to its end, and another copy may share the offset.
        let mut from = file;
        from.seek(std::io::SeekFrom::Start(0))
            .with_context(copying)?;
        let copied = std::io::copy(&mut from, tmp.as_file_mut()).with_context(copying)?;
        let meta = file.metadata().with_context(copying)?;
        // A held file is the inode read, but a write in place reaches it (TASK-574). The fstat
        // already taken for the mode and the copy's count tell one, with no read of the bytes.
        // A refusal here leaves the copy unpersisted, and persist_sibling drops it.
        if let Some(read) = read {
            let now = crate::resolver::ReadStamp::new(copied, &meta);
            if now != read {
                let what = if now.len == read.len {
                    "its modification time changed".to_string()
                } else {
                    format!("{} bytes read, {copied} copied", read.len)
                };
                bail!(
                    "{} changed in place since scratchsmith read it ({what}), so the copy may \
                     differ from what was read. Refusing it. Pack again once nothing writes to \
                     that file.",
                    printable(src)
                );
            }
        }
        tmp.as_file()
            .set_permissions(meta.permissions())
            .with_context(copying)
    })?;
    Ok(target)
}

// A file the resolver read past MAX_PINS is opened again for its copy, inside the root under
// `--sysroot` (TASK-562), so any other file swapped in at the path, an ELF of the same type or
// the file a link swapped in there names, is removed and refused. An NSS module is copied from
// the handle of its check, but a write in place can change it after that check. Either way,
// the copy must have the bytes that were read and checked (TASK-410).
fn check_staged_digest(src: &Path, staged: &Path, digest: Option<&[u8; 32]>) -> Result<()> {
    let Some(digest) = digest else {
        return Ok(());
    };
    let bytes = std::fs::read(staged)
        .with_context(|| format!("reading the staged copy of {}", printable(src)))?;
    if crate::resolver::sha256(&bytes) == *digest {
        return Ok(());
    }
    refuse_staged_copy(
        staged,
        anyhow::anyhow!(
            "{} changed while scratchsmith packed it: the copy is not the file that was read \
             when its dependencies were resolved. Refusing it, because a link swapped in at \
             that path can name any host file.",
            printable(src)
        ),
    )
}

// The resolver read `src` as an ELF of type `e_type`. A copy with no pin opened it again, inside
// the root under `--sysroot`, and a link or file swapped in between would ship whatever it names,
// so read the copy, which sits in the private staging tree where nothing else writes, and refuse it
// unless it is still an ELF of that type (TASK-370 F74, F110). Only a copy with no pin entry is
// checked (TASK-451), which is a file that was not regular at the resolver's read: a copy from a
// held file is the inode the resolver read, which no swap at the path reaches, and a write in
// place to it is refused by its length or mtime in `copy_from_handle` (TASK-574); a copy past
// `MAX_PINS` already matched the digest of the bytes read. A file the resolver did not read as an
// ELF, such as an --include'd data file, has no `e_type` and is not checked.
fn check_staged_copy(src: &Path, staged: &Path, e_type: Option<u16>) -> Result<()> {
    let Some(e_type) = e_type else {
        return Ok(());
    };
    let bytes = std::fs::read(staged)
        .with_context(|| format!("reading the staged copy of {}", printable(src)))?;
    let now = match crate::resolver::parse_elf_info(&bytes) {
        Ok(info) if info.e_type == e_type => return Ok(()),
        Ok(info) => crate::resolver::elf_type_name(info.e_type),
        Err(_) => "not an ELF".to_string(),
    };
    refuse_staged_copy(
        staged,
        anyhow::anyhow!(
            "{} changed while scratchsmith packed it: it was {} when its dependencies were \
             resolved, and the copy is {now}. Refusing it, because a link swapped in at that \
             path can name any host file.",
            printable(src),
            crate::resolver::elf_type_name(e_type)
        ),
    )
}

// Link a path the loader opens to the staged file it opens there: a soname beside its file, a
// path that a name with a slash gives, or, as musl reads no cache, a library found through a
// directory link (`/usr/lib64 -> lib`) or a link into another directory. The value is relative,
// so it stays valid once the tree becomes the image root. `at` can come from a raw DT_NEEDED
// string, so `image_dir` walks it inside the image and a `..` cannot leave the staging root. A
// path already staged is left alone, and so is a file that was never staged (a musl libc copy,
// which the loader replaces).
fn link_found_path(root: &Path, at: &Path, real_abs: &Path) -> Result<()> {
    let name = at.file_name().context("a found library has no file name")?;
    if is_staged(root, at) || !is_staged(root, real_abs) {
        return Ok(());
    }
    let shown = |p: &Path| crate::display::escape_for_display(&p.to_string_lossy());
    let dir = image_dir(root, at.parent().unwrap_or(Path::new("/")), true)?;
    let real_dir = real_abs.parent().context("library has no parent dir")?;
    let real_name = real_abs.file_name().context("library has no file name")?;
    let real_image = image_dir(root, real_dir, false)?.join(real_name);
    // `$ORIGIN/../lib` from a directory not staged yet (an added library's) is the staged
    // file itself once its `..` is walked inside the image, or the soname link to it that
    // staging made for a versioned file (`libx.so.1 -> libx.so.1.0`).
    let here = under(root, &dir.join(name));
    if dir.join(name) == real_image || same_file(&here, &under(root, &real_image)) {
        return Ok(());
    }
    let target = relative_link_value(&dir, &real_image);
    let link = under(root, &dir.join(name));
    std::os::unix::fs::symlink(&target, &link)
        .with_context(|| format!("linking {} -> {}", shown(at), shown(&target)))?;
    crate::verbose::line(|| format!("linked {} to {}", at.display(), real_abs.display()));
    Ok(())
}

// Whether two staged paths end at one file. Both resolve on the host, which is safe here:
// every link staging makes is relative and stays under the staging root.
fn same_file(a: &Path, b: &Path) -> bool {
    a.symlink_metadata().is_ok()
        && matches!(
            (std::fs::canonicalize(a), std::fs::canonicalize(b)),
            (Ok(x), Ok(y)) if x == y
        )
}

fn soname_context(soname: &str) -> String {
    format!("soname {}", crate::display::escape_for_display(soname))
}

// The most bytes of a refused soname, before escaping, that its error shows: all that the check
// copies.
const SONAME_SHOWN_MAX: usize = crate::ldcache::NAME_KEPT_MAX;

// The host's ldconfig makes a link named for each library's DT_SONAME next to the library, and
// does not check that the name stays in that directory (F4). glibc 2.39 keeps the link inside
// the root, but a `..` in the name still puts it anywhere in the image, over a link staged
// there, and an older ldconfig may walk out of the root. DT_SONAME comes from the file, so a
// name with a `..` part is refused. No library needs one: the loader matches DT_SONAME against
// DT_NEEDED names, and a name with `..` is one no build tool writes. ldconfig scans more than
// the listed directories (its own system and hwcaps directories), and a library link can
// lead to a file of any name, so every ELF in the tree is checked. The foreign-arch builder
// (`ldcache`) makes no link for a name with `/`.
// Each ELF is read in 4 KiB blocks, only the blocks that `raw_sonames`' model of ldconfig
// touches (TASK-554), with at most a few blocks, 65536 name starts (all readings together)
// and the first 256 bytes of a refused name held at a time (TASK-584, TASK-605), and in time
// linear in the file size, however many DT_SONAME entries share a string (TASK-579). A file
// with more starts is refused.
fn refuse_climbing_sonames(root: &Path) -> Result<()> {
    use crate::ldcache::TooManySonames;
    use std::os::unix::fs::FileExt;
    for entry in crate::walk(root) {
        let entry = entry.with_context(|| format!("reading {}", printable(root)))?;
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        // A file this user may not read is skipped, as ldconfig, run as the same user, cannot
        // read it either and makes no link for it. Any other failure to open fails the pack,
        // so no file that ldconfig can read escapes the check.
        let file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => continue,
            Err(e) => return Err(e).with_context(|| format!("reading {}", printable(path))),
        };
        let mut magic = [0u8; 4];
        if file.read_exact_at(&mut magic, 0).is_err() || magic != ELF_MAGIC {
            continue;
        }
        let reading = || format!("reading {}", printable(path));
        // The size is read once: bytes appended later are not read, and a file cut short
        // fails the read.
        let size = file.metadata().with_context(reading)?.len();
        let image = Path::new("/").join(path.strip_prefix(root).unwrap_or(path));
        let climbing = match crate::ldcache::climbing_soname_read(size, 4096, |buf, at| {
            file.read_exact_at(buf, at)
        }) {
            Err(err) if matches!(err.get_ref(), Some(e) if e.is::<TooManySonames>()) => {
                bail!(
                    "{} has {err}, where a library has one DT_SONAME entry. Refusing it as a \
                 crafted file. Leave the file out of the image.",
                    printable(&image)
                )
            }
            read => read.with_context(reading)?,
        };
        if let Some(soname) = climbing {
            // A name with no NUL runs to the end of the file, so only its start is kept.
            let kept = &soname.kept[..soname.kept.len().min(SONAME_SHOWN_MAX)];
            let cut = match soname.len - kept.len() as u64 {
                0 => String::new(),
                n => format!("…(+{n} bytes)"),
            };
            bail!(
                "{} has the soname {}{cut}, and its `..` would have ldconfig make a link outside \
                 the library's directory. Refusing it, because the name comes from the file. \
                 Rebuild the library with a plain soname.",
                printable(&image),
                crate::display::escape_for_display(&String::from_utf8_lossy(kept))
            );
        }
    }
    Ok(())
}

// Run ldconfig against `root`. ldconfig lives in a system sbin that is not always
// on PATH, so try the usual locations; a genuine failure is reported, not skipped.
fn run_ldconfig(root: &Path) -> Result<()> {
    for prog in ["ldconfig", "/usr/sbin/ldconfig", "/sbin/ldconfig"] {
        match Command::new(prog).arg("-r").arg(root).output() {
            Ok(out) if out.status.success() => return Ok(()),
            Ok(out) => bail!(
                "ldconfig failed:{}",
                crate::proc::quote_output(&out.stderr, crate::proc::QUOTED_LINES)
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).context("running ldconfig"),
        }
    }
    bail!("ldconfig not found; install glibc tools (libc-bin) to build the loader cache")
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use crate::resolver::tests::{assert_not_found, swap_once, SWAP};
    use crate::resolver::{ResolvedInterp, ResolvedLib};
    use crate::test_support::{optional, required};
    use std::fs;

    #[test]
    fn a_shared_object_is_named_by_its_file_name() {
        for name in ["libnss_files.so.2", "libfoo.so"] {
            assert!(is_shared_object_name(Path::new(name)), "{name}");
        }
        for name in ["nsswitch.conf", "passwd", "/x.sources/etc/passwd"] {
            assert!(!is_shared_object_name(Path::new(name)), "{name}");
        }
    }

    // TASK-427: a failed create of /tmp, other than one that finds it there, names the create.
    #[test]
    fn stage_tmp_names_a_failed_create() {
        let tmp = tempfile::tempdir().unwrap();
        let err = stage_tmp(&tmp.path().join("absent")).unwrap_err();
        assert!(format!("{err:#}").starts_with("creating "), "{err:#}");
    }

    // `files` under `dest` that hold the host's secret.
    fn host_secret_in(dest: &Path) -> Vec<PathBuf> {
        if dest.exists() {
            walk_files(dest)
                .into_iter()
                .filter(|f| fs::read(f).is_ok_and(|b| b == b"HOST SECRET"))
                .collect()
        } else {
            vec![]
        }
    }

    // TASK-563. An --add-file link in a --sysroot root, kept by Preserve: its directory swapped
    // for a host link after the walk does not place the host link's value in the image, through
    // openat2 and its fallback walk.
    #[test]
    fn an_add_file_dir_swapped_for_a_host_link_places_no_host_link() {
        fn swap(named: &Path) {
            let dir = named.parent().unwrap();
            let host = dir.parent().unwrap().parent().unwrap().join("host");
            fs::rename(dir, dir.with_file_name("walked")).unwrap();
            std::os::unix::fs::symlink(host, dir).unwrap();
        }
        for walk in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let base = fs::canonicalize(tmp.path()).unwrap();
            let root = base.join("root");
            fs::create_dir_all(root.join("etc")).unwrap();
            std::os::unix::fs::symlink("in-root", root.join("etc/app.conf")).unwrap();
            fs::create_dir_all(base.join("host")).unwrap();
            std::os::unix::fs::symlink("/HOST SECRET", base.join("host/app.conf")).unwrap();
            let dest = base.join("dest");
            fs::create_dir_all(&dest).unwrap();
            let files = [AddFile {
                src: root.join("etc/app.conf"),
                dst: PathBuf::from("/etc/app.conf"),
            }];
            crate::resolver::FORCE_WALK.with(|force| force.set(walk));
            let mut hooks = AddFileHooks {
                after_walk: swap,
                after_locate: |_: &Path| {},
                after_kind: |_: &Path| {},
            };
            let result = stage_added_files_with(
                &dest,
                &files,
                SymlinkMode::Preserve,
                "--add-file",
                &root,
                &mut hooks,
            );
            crate::resolver::FORCE_WALK.with(|force| force.set(false));
            let placed = fs::read_link(dest.join("etc/app.conf")).ok();
            assert_ne!(placed, Some(PathBuf::from("/HOST SECRET")), "walk: {walk}");
            assert!(result.is_err(), "walk: {walk}: {placed:?}");
        }
    }

    // TASK-563. A source that is the root itself, named straight, through `..`, or through a
    // link in the root to `/`, is refused as a directory. Preserve keeps the link as a link.
    #[test]
    fn an_add_file_source_that_is_the_root_is_refused_as_a_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let root = base.join("root");
        fs::create_dir_all(root.join("etc")).unwrap();
        std::os::unix::fs::symlink("/", root.join("self")).unwrap();
        for src in [root.clone(), root.join("etc/.."), root.join("self")] {
            for mode in [SymlinkMode::CopyAll, SymlinkMode::Preserve] {
                let dest = tempfile::tempdir().unwrap();
                let files = [AddFile {
                    src: src.clone(),
                    dst: PathBuf::from("/x"),
                }];
                let result = stage_added_files_in(dest.path(), &files, mode, "--add-file", &root);
                // Preserve keeps the link in the root as a link, with its own value.
                if src.ends_with("self") && mode == SymlinkMode::Preserve {
                    result.unwrap();
                    assert_eq!(
                        fs::read_link(dest.path().join("x")).unwrap(),
                        Path::new("/")
                    );
                    continue;
                }
                let msg = format!("{:#}", result.unwrap_err());
                assert!(msg.contains("is a directory"), "{src:?} {mode:?}: {msg}");
            }
        }
    }

    // TASK-563. A source spelled through a host link to the root is read in the root: its
    // directory there that links to a host directory shows no host link.
    #[test]
    fn an_add_file_through_a_host_alias_of_the_root_reads_the_root() {
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let (root, host) = (base.join("root"), base.join("host"));
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&host).unwrap();
        std::os::unix::fs::symlink("/HOST SECRET", host.join("l")).unwrap();
        std::os::unix::fs::symlink(&host, root.join("a")).unwrap();
        std::os::unix::fs::symlink(&root, base.join("alias")).unwrap();
        let dest = base.join("dest");
        fs::create_dir_all(&dest).unwrap();
        let files = [AddFile {
            src: base.join("alias/a/l"),
            dst: PathBuf::from("/x"),
        }];
        let result =
            stage_added_files_in(&dest, &files, SymlinkMode::Preserve, "--add-file", &root);
        let placed = fs::read_link(dest.join("x")).ok();
        assert_eq!(placed, None, "a host link was placed");
        let msg = format!("{:#}", result.unwrap_err());
        assert!(msg.contains("a link in the root leads outside it"), "{msg}");
        // No hint for a missing source on the host, or another error in the root.
        fs::write(root.join("f"), b"").unwrap();
        let cases = [
            (base.join("missing"), "No such file or directory"),
            (root.join("f/x"), "Not a directory"),
        ];
        for (src, cause) in cases {
            let files = [AddFile {
                src,
                dst: PathBuf::from("/y"),
            }];
            let err =
                stage_added_files_in(&dest, &files, SymlinkMode::Preserve, "--add-file", &root)
                    .unwrap_err();
            let msg = format!("{err:#}");
            assert!(!msg.contains("leads outside it"), "{msg}");
            assert!(msg.contains(cause), "{msg}");
        }
    }

    // TASK-563. An --add-file source's kind is read inside the root, also when its directory is
    // swapped for a host link after `locate` found it. The host has a directory there.
    #[test]
    fn an_add_file_dir_swapped_after_locate_is_not_judged_by_the_host() {
        fn swap(src: &Path) {
            let dir = src.parent().unwrap();
            let host = dir.parent().unwrap().parent().unwrap().join("host");
            crate::resolver::tests::swap_dir(dir, &host);
        }
        for walk in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let base = fs::canonicalize(tmp.path()).unwrap();
            let root = base.join("root");
            make_file(&root.join("etc/app.conf"), b"root");
            fs::create_dir_all(base.join("host/app.conf")).unwrap();
            let dest = base.join("dest");
            fs::create_dir_all(&dest).unwrap();
            let files = [AddFile {
                src: root.join("etc/app.conf"),
                dst: PathBuf::from("/etc/app.conf"),
            }];
            crate::resolver::FORCE_WALK.with(|force| force.set(walk));
            let mut hooks = AddFileHooks {
                after_walk: |_: &Path| {},
                after_locate: swap,
                after_kind: |_: &Path| {},
            };
            let result = stage_added_files_with(
                &dest,
                &files,
                SymlinkMode::CopyAll,
                "--add-file",
                &root,
                &mut hooks,
            );
            crate::resolver::FORCE_WALK.with(|force| force.set(false));
            assert_not_found(&result.unwrap_err().context(format!("walk: {walk}")));
        }
    }

    // TASK-563. A --sysroot locale is looked for inside the root: a link that climbs out of it
    // names nothing there, so the locale comes from the host fallback, with its warning.
    #[test]
    fn a_sysroot_locale_through_a_climbing_link_is_not_the_hosts() {
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let (root, host) = (base.join("root"), base.join("fakehost"));
        let name = "xx_XX.UTF-8";
        make_file(&base.join("hostloc/LC_CTYPE"), b"HOST SECRET");
        make_file(
            &host.join("usr/lib/locale").join(name).join("LC_CTYPE"),
            b"fallback",
        );
        fs::create_dir_all(root.join("usr/lib/locale")).unwrap();
        std::os::unix::fs::symlink(
            "../../../../hostloc",
            root.join("usr/lib/locale").join(name),
        )
        .unwrap();
        let dest = base.join("dest");
        let warnings = stage_locales_with_host(&dest, &[name.to_string()], &root, &host).unwrap();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert_eq!(
            fs::read(dest.join("usr/lib/locale").join(name).join("LC_CTYPE")).unwrap(),
            b"fallback"
        );
    }

    // TASK-563. The loader's machine is read inside the root.
    #[test]
    fn the_loaders_machine_is_read_in_the_root() {
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let root = base.join("root");
        // This test program, as an aarch64 ELF (or x86_64 on an aarch64 host).
        let mut bytes = fs::read(std::env::current_exe().unwrap()).unwrap();
        let other = match crate::resolver::host_machine() {
            goblin::elf::header::EM_AARCH64 => goblin::elf::header::EM_X86_64,
            _ => goblin::elf::header::EM_AARCH64,
        };
        bytes[18..20].copy_from_slice(&other.to_le_bytes());
        make_file(&base.join("host/ld.so"), &bytes);
        make_file(&root.join("in/ld.so"), &bytes);
        std::os::unix::fs::symlink("../host", root.join("d")).unwrap();
        let with_loader = |source: PathBuf| Resolution {
            sysroot: crate::resolver::Root::new(root.clone()),
            interpreter: Some(ResolvedInterp {
                image_path: PathBuf::from("/lib/ld.so"),
                source,
            }),
            ..Default::default()
        };
        assert_eq!(
            foreign_loader(&with_loader(root.join("in/ld.so"))),
            Some(other)
        );
        assert_eq!(foreign_loader(&with_loader(root.join("d/ld.so"))), None);
    }

    // TASK-563. A runtime extra found in the root is copied from inside it, also when its
    // directory is swapped for a host link after the walk found it.
    #[test]
    fn a_runtime_extra_dir_swapped_after_the_walk_copies_no_host_byte() {
        let cases: [(RuntimeExtras, &str); 3] = [
            (
                RuntimeExtras {
                    ca_certs: true,
                    ..Default::default()
                },
                CA_BUNDLE,
            ),
            (
                RuntimeExtras {
                    tz: true,
                    ..Default::default()
                },
                "/etc/localtime",
            ),
            (
                RuntimeExtras {
                    init: true,
                    ..Default::default()
                },
                "/usr/bin/tini-static",
            ),
        ];
        for (extras, image) in cases {
            for walk in [false, true] {
                let tmp = tempfile::tempdir().unwrap();
                let base = fs::canonicalize(tmp.path()).unwrap();
                let root = base.join("root");
                let at = root.join(image.trim_start_matches('/'));
                make_file(&at, b"root");
                let name = at.file_name().unwrap();
                make_file(&base.join("host").join(name), b"HOST SECRET");
                let dir = at.parent().unwrap().to_path_buf();
                SWAP.with(|swap| *swap.borrow_mut() = Some((dir, base.join("host"))));
                let dest = base.join("dest");
                let from = ExtrasFrom {
                    root: &root,
                    machine: None,
                };
                crate::resolver::FORCE_WALK.with(|force| force.set(walk));
                let result = stage_runtime_extras_with(&dest, extras, from, &mut swap_once);
                crate::resolver::FORCE_WALK.with(|force| force.set(false));
                assert!(
                    SWAP.with(|swap| swap.borrow().is_none()),
                    "{image}: no swap"
                );
                assert_eq!(
                    host_secret_in(&dest),
                    Vec::<PathBuf>::new(),
                    "{image} {walk}"
                );
                assert!(result.is_err(), "{image} walk: {walk}");
            }
        }
    }

    // TASK-563. A tini candidate is judged static by its bytes in the root, not the host's.
    #[test]
    fn a_tini_candidate_is_judged_static_in_the_root() {
        use goblin::elf::section_header::SHT_PROGBITS;
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let root = base.join("root");
        let payload = crate::resolver::tests::go_payload(64, 16);
        let static_elf = crate::resolver::tests::go_elf(&payload, 0x1000, 4, Some(SHT_PROGBITS));
        make_file(&base.join("host/tini"), &static_elf);
        make_file(&root.join("in/tini"), &static_elf);
        std::os::unix::fs::symlink("../host", root.join("d")).unwrap();
        let (_, warning) = pick_tini(&root, [root.join("in/tini")]).unwrap();
        assert_eq!(warning, None);
        let (_, warning) = pick_tini(&root, [root.join("d/tini")]).unwrap();
        assert!(warning.is_some(), "the host's tini was read as the root's");
    }

    // TASK-563. An --add-file source is copied from inside the root, also when its directory
    // is swapped for a host link after its kind was checked.
    #[test]
    fn an_add_file_dir_swapped_before_the_copy_copies_no_host_byte() {
        for walk in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let base = fs::canonicalize(tmp.path()).unwrap();
            let root = base.join("root");
            make_file(&root.join("etc/app.conf"), b"root");
            make_file(&base.join("host/app.conf"), b"HOST SECRET");
            SWAP.with(|swap| *swap.borrow_mut() = Some((root.join("etc"), base.join("host"))));
            let dest = base.join("dest");
            fs::create_dir_all(&dest).unwrap();
            let files = [AddFile {
                src: root.join("etc/app.conf"),
                dst: PathBuf::from("/etc/app.conf"),
            }];
            crate::resolver::FORCE_WALK.with(|force| force.set(walk));
            let mut hooks = AddFileHooks {
                after_walk: |_: &Path| {},
                after_locate: |_: &Path| {},
                after_kind: swap_once,
            };
            let result = stage_added_files_with(
                &dest,
                &files,
                SymlinkMode::CopyAll,
                "--add-file",
                &root,
                &mut hooks,
            );
            crate::resolver::FORCE_WALK.with(|force| force.set(false));
            assert!(SWAP.with(|swap| swap.borrow().is_none()), "no swap");
            assert_eq!(host_secret_in(&dest), Vec::<PathBuf>::new(), "walk: {walk}");
            assert!(result.is_err(), "walk: {walk}");
        }
    }

    // TASK-563. libc is read inside the root for the NSS modules' check.
    #[test]
    fn the_nss_check_reads_libc_in_the_root() {
        let (_tmp, root, host) = crate::resolver::tests::climbing_root();
        let libc = crate::resolver::resolve(
            Path::new("/usr/bin/id"),
            &crate::resolver::Sysroot::new("/"),
        )
        .unwrap()
        .libs
        .into_iter()
        .find(|l| l.soname == "libc.so.6")
        .unwrap();
        fs::copy(&libc.path, host.join("libc.so.6")).unwrap();
        let res = Resolution {
            sysroot: crate::resolver::Root::new(root.clone()),
            libs: vec![ResolvedLib {
                soname: "libc.so.6".into(),
                path: root.join("d/libc.so.6"),
            }],
            ..Default::default()
        };
        let dest = root.parent().unwrap().join("dest");
        fs::create_dir_all(&dest).unwrap();
        let err = stage_default_includes(&res, &dest, &NssSelection::default()).unwrap_err();
        assert_not_found(&err);
    }

    // TASK-563. Under `--sysroot`, the binary and the loader are copied from inside the root.
    #[test]
    fn the_binary_and_the_loader_are_copied_from_the_root() {
        let (_tmp, root, host) = crate::resolver::tests::climbing_root();
        make_file(&host.join("exe"), b"HOST SECRET");
        make_file(&host.join("ld.so"), b"HOST SECRET");
        make_file(&root.join("in/exe"), b"binary");
        make_file(&root.join("in/ld.so"), b"LOADER");
        let res = |loader: &Path| Resolution {
            sysroot: crate::resolver::Root::new(root.clone()),
            interpreter: Some(ResolvedInterp {
                image_path: PathBuf::from("/lib/ld.so"),
                source: loader.to_path_buf(),
            }),
            ..Default::default()
        };
        let dest = root.parent().unwrap().join("dest");
        let stage = |binary: &Path, loader: &Path| {
            let _ = fs::remove_dir_all(&dest);
            stage(binary, &res(loader), &dest, SymlinkMode::CopyAll)
        };
        stage(&root.join("in/exe"), &root.join("in/ld.so")).unwrap();
        for (binary, loader) in [("d/exe", "in/ld.so"), ("in/exe", "d/ld.so")] {
            let result = stage(&root.join(binary), &root.join(loader));
            assert_eq!(
                host_secret_in(&dest),
                Vec::<PathBuf>::new(),
                "{binary} {loader}"
            );
            assert!(result.is_err(), "{binary} {loader}");
        }
    }

    // TASK-563. The same --add-file link with no swap is placed with its value in the root.
    #[test]
    fn an_add_file_link_in_a_sysroot_keeps_its_value() {
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let root = base.join("root");
        fs::create_dir_all(root.join("etc")).unwrap();
        std::os::unix::fs::symlink("in-root", root.join("etc/app.conf")).unwrap();
        std::os::unix::fs::symlink("top", root.join("top.conf")).unwrap();
        let dest = base.join("dest");
        fs::create_dir_all(&dest).unwrap();
        let files =
            [("etc/app.conf", "/etc/app.conf"), ("top.conf", "/top.conf")].map(|(src, dst)| {
                AddFile {
                    src: root.join(src),
                    dst: PathBuf::from(dst),
                }
            });
        stage_added_files_in(&dest, &files, SymlinkMode::Preserve, "--add-file", &root).unwrap();
        assert_eq!(
            fs::read_link(dest.join("etc/app.conf")).unwrap(),
            Path::new("in-root")
        );
        assert_eq!(
            fs::read_link(dest.join("top.conf")).unwrap(),
            Path::new("top")
        );
    }

    // TASK-562. A --sysroot locale directory swapped for a host link after the walk is not
    // copied from the host, through openat2 and its fallback walk.
    #[test]
    fn a_sysroot_locale_dir_swapped_for_a_host_link_reads_no_host_byte() {
        for walk in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let base = fs::canonicalize(tmp.path()).unwrap();
            let root = base.join("root");
            let dir = root.join("usr/lib/locale/xx_XX.UTF-8");
            make_file(&dir.join("LC_CTYPE"), b"root");
            make_file(&base.join("host/LC_CTYPE"), b"HOST SECRET");
            fs::rename(&dir, root.join("usr/lib/locale/walked")).unwrap();
            std::os::unix::fs::symlink(base.join("host"), &dir).unwrap();
            let target = base.join("dest/usr/lib/locale/xx_XX.UTF-8");
            crate::resolver::FORCE_WALK.with(|force| force.set(walk));
            let result = copy_dir_into(&root, &dir, &target);
            crate::resolver::FORCE_WALK.with(|force| force.set(false));
            assert!(
                walk_files(&base.join("dest"))
                    .iter()
                    .all(|f| fs::read(f).unwrap() != b"HOST SECRET"),
                "walk: {walk}: the host's locale shipped"
            );
            assert!(result.is_err(), "walk: {walk}");
        }
    }

    // TASK-562. A locale file swapped for a link after its directory was listed fails its open
    // (ELOOP), so the link is never followed, in the locale folder or one below it.
    #[test]
    fn a_locale_entry_swapped_for_a_link_after_the_listing_is_refused() {
        for name in ["LC_CTYPE", "LC_MESSAGES/SYS_LC_MESSAGES"] {
            let tmp = tempfile::tempdir().unwrap();
            let base = fs::canonicalize(tmp.path()).unwrap();
            let src = base.join("locale");
            let entry = make_file(&src.join(name), b"locale");
            let secret = base.join("secret");
            fs::write(&secret, b"HOST SECRET").unwrap();
            let mut swap = |from: &Path| {
                if from == entry {
                    fs::remove_file(from).unwrap();
                    std::os::unix::fs::symlink(&secret, from).unwrap();
                }
            };
            let result = copy_dir_into_with(Path::new("/"), &src, &base.join("dest"), &mut swap);
            let msg = format!("{:#}", result.expect_err(name));
            assert!(
                msg.contains(&format!("{name} is neither a file nor a directory")),
                "{msg}"
            );
            assert!(!base.join("dest").join(name).exists(), "{name}");
        }
    }

    // Build a fake source file with known bytes and return its canonical path.
    fn make_file(path: &Path, bytes: &[u8]) -> PathBuf {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
        fs::canonicalize(path).unwrap()
    }

    // A minimal x86-64 ELF executable: no program headers (static), or one PT_INTERP.
    fn tiny_elf(interp: Option<&str>) -> Vec<u8> {
        let phnum: u16 = interp.is_some().into();
        let mut b = b"\x7fELF\x02\x01\x01".to_vec();
        b.resize(16, 0);
        b.extend(2u16.to_le_bytes()); // ET_EXEC
        b.extend(62u16.to_le_bytes()); // EM_X86_64
        b.extend(1u32.to_le_bytes());
        b.extend(0u64.to_le_bytes()); // e_entry
        b.extend(if phnum == 0 { 0u64 } else { 64u64 }.to_le_bytes()); // e_phoff
        b.extend(0u64.to_le_bytes()); // e_shoff
        b.extend(0u32.to_le_bytes());
        for half in [64u16, 56, phnum, 64, 0, 0] {
            b.extend(half.to_le_bytes());
        }
        if let Some(interp) = interp {
            let len = interp.len() as u64 + 1;
            b.extend(3u32.to_le_bytes()); // PT_INTERP
            b.extend(4u32.to_le_bytes());
            for word in [120u64, 120, 120, len, len, 1] {
                b.extend(word.to_le_bytes());
            }
            b.extend(interp.as_bytes());
            b.push(0);
        }
        b
    }

    // A minimal 64-bit shared object (`ET_DYN`) for the ELF machine `machine`.
    fn tiny_so(machine: u16) -> Vec<u8> {
        let mut b = tiny_elf(None);
        b[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        b[18..20].copy_from_slice(&machine.to_le_bytes());
        b
    }

    #[test]
    fn tiny_elf_fixtures_parse_as_static_and_dynamic() {
        let info = crate::resolver::parse_elf_info(&tiny_elf(None)).unwrap();
        assert!(info.interpreter.is_none() && info.needed.is_empty());
        let info = crate::resolver::parse_elf_info(&tiny_elf(Some("/lib64/ld.so"))).unwrap();
        assert_eq!(info.interpreter.as_deref(), Some("/lib64/ld.so"));
    }

    #[test]
    fn pick_tini_prefers_a_static_tini_over_an_earlier_dynamic_one() {
        let tmp = tempfile::tempdir().unwrap();
        let dynamic = make_file(&tmp.path().join("tini"), &tiny_elf(Some("/lib64/ld.so")));
        let fixed = make_file(&tmp.path().join("tini-static"), &tiny_elf(None));
        // Dynamic listed first: the ELF check, not the order, decides.
        let (path, warning) = pick_tini(Path::new("/"), [dynamic, fixed.clone()]).unwrap();
        assert_eq!(path, fixed);
        assert_eq!(warning, None);
    }

    #[test]
    fn pick_tini_takes_a_lone_static_tini_without_a_warning() {
        let tmp = tempfile::tempdir().unwrap();
        let fixed = make_file(&tmp.path().join("tini-static"), &tiny_elf(None));
        let missing = tmp.path().join("absent/tini");
        assert_eq!(
            pick_tini(Path::new("/"), [missing, fixed.clone()]).unwrap(),
            (fixed, None)
        );
    }

    #[test]
    fn pick_tini_falls_back_to_a_dynamic_tini_with_a_warning() {
        let tmp = tempfile::tempdir().unwrap();
        let dynamic = make_file(&tmp.path().join("tini"), &tiny_elf(Some("/lib64/ld.so")));
        // Not an ELF at all: not static either, and the first dynamic candidate still wins.
        let junk = make_file(&tmp.path().join("tini-junk"), b"#!/bin/sh\n");
        let (path, warning) = pick_tini(Path::new("/"), [dynamic.clone(), junk]).unwrap();
        assert_eq!(path, dynamic);
        let warning = warning.expect("a dynamic tini warns");
        assert!(warning.contains("not a static binary"), "{warning}");
        assert!(warning.contains("tini-static"), "{warning}");
        assert!(
            warning.contains(&dynamic.display().to_string()),
            "{warning}"
        );
    }

    #[test]
    fn pick_tini_skips_a_directory_and_fails_when_nothing_is_found() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("tini");
        fs::create_dir(&dir).unwrap();
        let err = pick_tini(Path::new("/"), [dir, tmp.path().join("absent")]).unwrap_err();
        assert!(err.to_string().contains("no tini binary found"), "{err}");
    }

    // Under --sysroot the CA bundle, the zone file and tini come from the root, through its
    // own links, and the CA source is recorded for the package convention.
    #[test]
    fn runtime_extras_under_a_sysroot_come_from_the_root() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap().join("root");
        let bundle = make_file(&root.join("etc/ca/bundle.crt"), b"root bundle");
        fs::create_dir_all(root.join("etc/ssl/certs")).unwrap();
        symlink("/etc/ca/bundle.crt", root.join(&CA_BUNDLE[1..])).unwrap();
        let zone = make_file(&root.join("usr/share/zoneinfo/UTC"), b"TZif root");
        symlink("/usr/share/zoneinfo/UTC", root.join("etc/localtime")).unwrap();
        let tini = make_file(&root.join("usr/bin/tini-static"), &tiny_elf(None));
        let dest = tmp.path().join("dest");
        let extras = RuntimeExtras {
            ca_certs: true,
            tz: true,
            init: true,
            ..Default::default()
        };
        let from = ExtrasFrom {
            root: &root,
            machine: Some(crate::resolver::host_machine()),
        };
        let result = stage_runtime_extras_in(&dest, &extras, from).unwrap();
        assert!(result.warnings.is_empty(), "{:?}", result.warnings);
        assert_eq!(result.ca_source, Some(bundle));
        assert_eq!(
            fs::read(dest.join(&CA_BUNDLE[1..])).unwrap(),
            b"root bundle"
        );
        assert_eq!(
            result.copied,
            [
                (zone, PathBuf::from("/etc/localtime")),
                (tini.clone(), PathBuf::from("/tini"))
            ]
        );
        assert_eq!(fs::read(dest.join("etc/localtime")).unwrap(), b"TZif root");
        assert_eq!(
            fs::read(dest.join("tini")).unwrap(),
            fs::read(tini).unwrap()
        );
    }

    // A machine this host cannot run: x86_64 on aarch64, and aarch64 anywhere else.
    fn foreign_machine() -> u16 {
        use goblin::elf::header::{EM_AARCH64 as ARM, EM_X86_64 as X86};
        let host = crate::resolver::host_machine();
        // The first of the two that is not the host, as one expression with no branch.
        [ARM, X86].into_iter().find(|&m| m != host).unwrap()
    }

    // A foreign-arch image cannot start this host's tini, so a root without one is a usage
    // error.
    #[test]
    fn a_sysroot_without_tini_refuses_a_foreign_init() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let from = ExtrasFrom {
            root: &root,
            machine: Some(foreign_machine()),
        };
        let init = RuntimeExtras {
            init: true,
            ..Default::default()
        };
        let err = stage_runtime_extras_in(&tmp.path().join("a"), &init, from).unwrap_err();
        assert!(
            err.downcast_ref::<crate::error::UsageError>().is_some(),
            "{err}"
        );
        assert!(err.to_string().contains("has no tini"), "{err}");
    }

    // A same-arch image can run this host's tini, so it is staged, and the note says so.
    #[test]
    fn a_sysroot_without_tini_stages_the_host_s_for_a_same_arch_image() {
        // CI installs tini in the coverage job only, so the test job has none.
        optional!(find_tini().ok(), "tini is not installed");
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let native = ExtrasFrom {
            root: &root,
            machine: Some(crate::resolver::host_machine()),
        };
        let init = RuntimeExtras {
            init: true,
            ..Default::default()
        };
        let result = stage_runtime_extras_in(&tmp.path().join("c"), &init, native).unwrap();
        assert!(
            result.warnings[0].starts_with("--init: --sysroot"),
            "{:?}",
            result.warnings
        );
    }

    // A root without a CA bundle takes the host's, and the note says so.
    #[test]
    fn a_sysroot_without_a_ca_bundle_stages_the_host_s_and_says_so() {
        let bundle = Path::new(CA_BUNDLE).is_file().then_some(());
        required!(bundle, &format!("no CA bundle at {CA_BUNDLE}"));
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let from = ExtrasFrom {
            root: &root,
            machine: Some(foreign_machine()),
        };
        let ca = RuntimeExtras {
            ca_certs: true,
            ..Default::default()
        };
        let result = stage_runtime_extras_in(&tmp.path().join("b"), &ca, from).unwrap();
        assert_eq!(result.ca_source, Some(PathBuf::from(CA_BUNDLE)));
        assert!(
            result.warnings[0].contains("so this host's is staged"),
            "{:?}",
            result.warnings
        );
    }

    // TASK-687. libc and the loader swapped for ELFs of another machine after the resolver read
    // them: the NSS modules are still judged against the libc that ships, and the cache is still
    // built for the loader that ships.
    #[test]
    fn a_libc_or_loader_swapped_after_the_resolution_is_not_read_again() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let root = base.join("root");
        let id = Path::new("/usr/bin/id");
        let host = crate::resolver::Sysroot::new("/");
        let on_host = crate::resolver::resolve(id, &host).unwrap();
        let copy = |from: &Path, image: &Path| {
            let at = under(&root, image);
            fs::create_dir_all(at.parent().unwrap()).unwrap();
            fs::copy(from, &at).unwrap();
            at
        };
        let app = copy(id, id);
        for lib in &on_host.libs {
            copy(&lib.path, &lib.path.with_file_name(&lib.soname));
        }
        let interp = on_host.interpreter.unwrap();
        copy(&interp.source, &interp.image_path);

        let res = crate::resolver::resolve(&app, &crate::resolver::Sysroot::new(&root)).unwrap();
        let libc = glibc(&res).unwrap().path.clone();
        let modules = NssSelection::default().modules();
        for name in &modules {
            let so = tiny_so(crate::resolver::host_machine());
            make_file(&libc.with_file_name(name), &so);
        }
        let loader = res.interpreter.as_ref().unwrap().source.clone();
        for swapped in [&libc, &loader] {
            fs::remove_file(swapped).unwrap();
            fs::write(swapped, tiny_so(foreign_machine())).unwrap();
        }

        assert_eq!(foreign_loader(&res), None);
        let dest = base.join("dest");
        let report = stage_default_includes(&res, &dest, &NssSelection::default()).unwrap();
        assert_eq!(report.warnings, [] as [String; 0]);
        for name in &modules {
            let staged = under(&dest, &res.image_path(&libc.with_file_name(name)));
            assert!(staged.is_file(), "{name}");
        }

        // Modules swapped too fit the libc at the path, but not the one that ships: refused.
        for name in &modules {
            fs::write(libc.with_file_name(name), tiny_so(foreign_machine())).unwrap();
        }
        let dest = base.join("swapped");
        let err = stage_default_includes(&res, &dest, &NssSelection::default()).unwrap_err();
        let err = format!("{err:#}");
        assert!(
            err.contains("another ELF class or machine than libc"),
            "{err}"
        );
    }

    // TASK-594. The Debian path wins, then the RHEL family's two in order, on the host and
    // inside a root. With none, the error names each path.
    #[test]
    fn the_ca_bundle_is_found_at_the_debian_path_then_the_rhel_ones() {
        // Spelled out, so a change of the order in `CA_BUNDLE_SOURCES` fails here.
        let images = [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/certs/ca-bundle.crt",
        ];
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let (root, host) = (base.join("root"), base.join("host"));
        fs::create_dir_all(&root).unwrap();
        let find = |root: &Path| {
            let from = ExtrasFrom {
                root,
                machine: None,
            };
            find_ca_bundle(from, &host, &mut |_: &Path| {})
        };

        // A folder at the first path is no bundle, on the host or in the root.
        for dir in [&host, &root] {
            fs::create_dir_all(under(dir, Path::new(images[0]))).unwrap();
        }
        let on_host = format!("{:#}", find(Path::new("/")).unwrap_err());
        let in_root = format!("{:#}", find(&root).unwrap_err());
        for image in images {
            assert!(on_host.contains(image), "{on_host}");
            assert!(in_root.contains(image), "{in_root}");
        }
        let fix = format!("--add-file BUNDLE:{}", images[0]);
        assert!(on_host.contains(&fix), "{on_host}");
        assert!(!on_host.contains("--sysroot"), "{on_host}");
        assert!(in_root.contains(&root.display().to_string()), "{in_root}");

        // From the last to the first, so each new file must win over those already there. The
        // folder at the first path stays until its file comes, and is passed over.
        let make_file = |at: &Path, bytes: &[u8]| {
            let _ = fs::remove_dir(at);
            make_file(at, bytes)
        };
        for image in images.iter().rev() {
            let bundle = make_file(&under(&host, Path::new(image)), b"host");
            assert_eq!(find(Path::new("/")).unwrap(), (bundle.clone(), None));
            let (found, warning) = find(&root).unwrap();
            assert_eq!(found, bundle);
            let warning = warning.expect("the host's bundle under --sysroot warns");
            assert!(warning.contains("has no CA bundle, so this host's is staged"));
        }
        for image in images.iter().rev() {
            let bundle = make_file(&under(&root, Path::new(image)), b"root");
            assert_eq!(find(&root).unwrap(), (bundle, None));
        }
    }

    // TASK-594. A root laid out as RHEL's, whose bundle is a link, stages it at the Debian path.
    #[test]
    fn a_rhel_sysroots_ca_bundle_is_staged_at_the_debian_path() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap().join("root");
        let pem = "etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem";
        let bundle = make_file(&root.join(pem), b"rhel bundle");
        fs::create_dir_all(root.join("etc/pki/tls/certs")).unwrap();
        std::os::unix::fs::symlink(
            Path::new("/").join(pem),
            root.join("etc/pki/tls/certs/ca-bundle.crt"),
        )
        .unwrap();
        let dest = tmp.path().join("dest");
        let from = ExtrasFrom {
            root: &root,
            machine: None,
        };
        let ca = RuntimeExtras {
            ca_certs: true,
            ..Default::default()
        };
        let result = stage_runtime_extras_in(&dest, &ca, from).unwrap();
        assert_eq!(result.ca_source, Some(bundle));
        assert_eq!(result.warnings, [] as [String; 0]);
        assert_eq!(
            fs::read(dest.join(&CA_BUNDLE[1..])).unwrap(),
            b"rhel bundle"
        );
    }

    // A compiled locale under --sysroot is copied from there, with no warning.
    #[test]
    fn a_locale_under_a_sysroot_is_copied_from_the_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap().join("root");
        make_file(&root.join("usr/lib/locale/xx_XX.UTF-8/LC_CTYPE"), b"ctype");
        let dest = tmp.path().join("dest");
        let warnings = stage_locales_in(&dest, &["xx_XX.UTF-8".to_string()], &root).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(
            fs::read(dest.join("usr/lib/locale/xx_XX.UTF-8/LC_CTYPE")).unwrap(),
            b"ctype"
        );
    }

    // A locale the root lacks comes from this host, with a warning that says so. A fake host
    // root stands in for `/`, so the warning is checked on any machine.
    #[test]
    fn a_locale_missing_from_a_sysroot_comes_from_the_host_with_a_warning() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let root = base.join("root");
        fs::create_dir_all(root.join("usr/lib/locale")).unwrap();
        let host = base.join("host");
        make_file(
            &host.join("usr/lib/locale/xx_XX.UTF-8/LC_CTYPE"),
            b"host ctype",
        );
        make_file(&host.join("usr/lib/locale/x\ny/LC_CTYPE"), b"host ctype");
        let dest = base.join("dest");
        let warnings =
            stage_locales_with_host(&dest, &["xx_XX.UTF-8".into(), "x\ny".into()], &root, &host)
                .unwrap();
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        // The report escapes a whole line that still holds such a character, the root with it.
        assert!(warnings[1].contains(r"no /usr/lib/locale/x\ny, so"));
        assert!(!warnings[1].contains(crate::display::breaks_a_line));
        let expected = format!(
            "--locale xx_XX.UTF-8: --sysroot {} has no /usr/lib/locale/xx_XX.UTF-8, so it comes \
             from this host",
            root.display()
        );
        assert!(warnings[0].starts_with(&expected), "{warnings:?}");
        assert_eq!(
            fs::read(dest.join("usr/lib/locale/xx_XX.UTF-8/LC_CTYPE")).unwrap(),
            b"host ctype"
        );
    }

    // With no --sysroot there is nothing to fall back from, so a host locale stages silently.
    #[test]
    fn a_host_locale_with_no_sysroot_stages_without_a_warning() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let host = base.join("host");
        make_file(
            &host.join("usr/lib/locale/xx_XX.UTF-8/LC_CTYPE"),
            b"host ctype",
        );
        let dest = base.join("dest");
        let warnings =
            stage_locales_with_host(&dest, &["xx_XX.UTF-8".to_string()], Path::new("/"), &host)
                .unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(
            fs::read(dest.join("usr/lib/locale/xx_XX.UTF-8/LC_CTYPE")).unwrap(),
            b"host ctype"
        );
    }

    #[test]
    fn stage_runtime_extras_without_init_has_no_warnings() {
        let tmp = tempfile::tempdir().unwrap();
        let result = stage_runtime_extras(tmp.path(), &RuntimeExtras::default()).unwrap();
        assert!(result.warnings.is_empty() && result.tini_image_path.is_none());
    }

    #[test]
    fn ca_bundle_link_points_at_the_staged_bundle_by_a_relative_value() {
        let tmp = tempfile::tempdir().unwrap();
        make_file(
            &tmp.path().join("etc/ssl/certs/ca-certificates.crt"),
            b"bundle",
        );
        stage_ca_bundle_link(tmp.path()).unwrap();
        let link = tmp.path().join("etc/ssl/cert.pem");
        // Relative, as on Alpine, so it resolves wherever the tree is mounted.
        assert_eq!(
            fs::read_link(&link).unwrap(),
            Path::new("certs/ca-certificates.crt")
        );
        assert_eq!(fs::read(&link).unwrap(), b"bundle");
    }

    #[test]
    fn ca_bundle_link_keeps_a_file_already_at_cert_pem() {
        let tmp = tempfile::tempdir().unwrap();
        make_file(
            &tmp.path().join("etc/ssl/certs/ca-certificates.crt"),
            b"bundle",
        );
        let own = make_file(&tmp.path().join("etc/ssl/cert.pem"), b"mine");
        stage_ca_bundle_link(tmp.path()).unwrap();
        assert!(!fs::symlink_metadata(&own).unwrap().is_symlink());
        assert_eq!(fs::read(&own).unwrap(), b"mine");
    }

    #[test]
    fn tmp_keeps_a_staged_tmp_directory_and_refuses_anything_else_there() {
        use std::os::unix::fs::PermissionsExt;
        let extras = RuntimeExtras {
            tmp: true,
            ..Default::default()
        };
        let mode = |p: &Path| fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777;
        // A library staged under /tmp already made the directory: it stays, with the mode.
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir_all(tmp.path().join("tmp/lib")).unwrap();
        stage_runtime_extras(tmp.path(), &extras).unwrap();
        assert_eq!(mode(&tmp.path().join("tmp")), TMP_MODE);
        assert!(tmp.path().join("tmp/lib").is_dir());
        // A link there is never followed: the host directory keeps its mode.
        let host = tempfile::tempdir().unwrap();
        let before = mode(host.path());
        let linked = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(host.path(), linked.path().join("tmp")).unwrap();
        let err = stage_runtime_extras(linked.path(), &extras).unwrap_err();
        assert!(err.to_string().contains("not a directory"), "{err}");
        assert_eq!(mode(host.path()), before);
        // A file there is refused too, and keeps its mode.
        let file = tempfile::tempdir().unwrap();
        fs::write(file.path().join("tmp"), b"").unwrap();
        let before = mode(&file.path().join("tmp"));
        let err = stage_runtime_extras(file.path(), &extras).unwrap_err();
        assert!(err.to_string().contains("not a directory"), "{err}");
        assert_eq!(mode(&file.path().join("tmp")), before);
    }

    #[test]
    fn a_fifo_source_fails_without_opening_it() {
        let tmp = tempfile::tempdir().unwrap();
        let fifo = tmp.path().join("plugin.conf");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            0,
        )
        .unwrap();
        let root = tmp.path().join("root");
        fs::create_dir(&root).unwrap();
        // No writer ever opens the FIFO, so an open of it never returns.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(
                copy_into(&fifo, Path::new("/"), &root, Path::new("/etc/plugin.conf"))
                    .map_err(|e| e.to_string()),
            );
        });
        let err = rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the copy blocked")
            .unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
    }

    #[test]
    fn loader_lands_at_its_pt_interp_path() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let dest = tmp.path().join("dest");
        let binary = make_file(&src.join("app"), b"binary");
        let loader = make_file(&src.join("real-ld.so"), b"LOADER");

        let res = Resolution {
            interpreter: Some(ResolvedInterp {
                image_path: PathBuf::from("/lib64/ld-linux-x86-64.so.2"),
                source: loader,
            }),
            ..Resolution::default()
        };
        stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();

        let staged_loader = dest.join("lib64/ld-linux-x86-64.so.2");
        assert!(
            staged_loader.exists(),
            "loader must be at its PT_INTERP path"
        );
        assert_eq!(fs::read(&staged_loader).unwrap(), b"LOADER");
    }

    // The loader is staged before the libraries, so a pack where both fail names the loader.
    #[test]
    fn the_loader_is_staged_before_the_libraries() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let dest = tmp.path().join("dest");
        let binary = make_file(&src.join("app"), b"binary");
        let mut res = with_interp("/lib64/ld.so", &src.join("gone-ld.so"));
        res.libs = with_lib("libgone.so.1", &src.join("libgone.so.1")).libs;
        let err = stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap_err();
        let err = format!("{err:#}");
        assert!(err.contains("gone-ld.so"), "{err}");
        assert!(!err.contains("libgone"), "{err}");
    }

    // A musl resolution under `src`: the loader, and the system dirs its search used.
    fn musl_res(src: &Path, system_dirs: &[&str]) -> Resolution {
        let loader = make_file(&src.join("lib/ld-musl-x86_64.so.1"), b"MUSL");
        let mut res = with_interp("/lib/ld-musl-x86_64.so.1", &loader);
        res.musl = Some(MuslSearch {
            path_file: PathBuf::from("/etc/ld-musl-x86_64.path"),
            system_dirs: system_dirs.iter().map(PathBuf::from).collect(),
            links: Vec::new(),
        });
        res
    }

    // D7: a musl image gets no ld.so.conf or ld.so.cache, so `ldconfig` never runs. D3: no path
    // file while every library the system search found is in a default directory.
    #[test]
    fn a_musl_stage_builds_no_cache_and_needs_no_path_file_in_the_defaults() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let dest = tmp.path().join("dest");
        let binary = make_file(&src.join("app"), b"binary");
        let res = musl_res(&src, &["/lib", "/usr/lib"]);
        stage(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
        assert_eq!(
            fs::read(dest.join("lib/ld-musl-x86_64.so.1")).unwrap(),
            b"MUSL"
        );
        for absent in [
            "etc/ld.so.conf",
            "etc/ld.so.cache",
            "etc/ld-musl-x86_64.path",
        ] {
            assert!(!dest.join(absent).exists(), "{absent} was written");
        }
    }

    // TASK-302: a static binary has no loader to read a cache, so the stage writes no
    // ld.so.conf or ld.so.cache and never runs `ldconfig`, which on Alpine is a stub that writes
    // no cache. The name-service files still come.
    #[test]
    fn a_static_stage_builds_no_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let dest = tmp.path().join("dest");
        let binary = make_file(&src.join("app"), &tiny_elf(None));
        stage_with_includes(
            &binary,
            &Resolution::default(),
            &dest,
            StageOptions {
                place: Placement {
                    symlinks: SymlinkMode::CopyAll,
                    at: None,
                    named: None,
                },
                nss: &NssSelection::default(),
            },
        )
        .unwrap();
        for absent in ["etc/ld.so.conf", "etc/ld.so.cache"] {
            assert!(!dest.join(absent).exists(), "{absent} was written");
        }
        assert!(dest.join("etc/nsswitch.conf").is_file());
    }

    // D3: a library outside the defaults puts its dir and the defaults, sorted, in the file.
    #[test]
    fn a_musl_library_outside_the_defaults_writes_the_path_file() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let dest = tmp.path().join("dest");
        let binary = make_file(&src.join("app"), b"binary");
        let res = musl_res(&src, &["/usr/lib", "/opt/sys", "/lib"]);
        stage(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
        assert_eq!(
            fs::read_to_string(dest.join("etc/ld-musl-x86_64.path")).unwrap(),
            "/lib\n/opt/sys\n/usr/lib\n/usr/local/lib\n"
        );
        assert!(!dest.join("etc/ld.so.cache").exists());
    }

    // musl opens a library by the path its search found. A path away from the staged file is
    // linked to it inside the image, the directory made as needed. A path whose file was never
    // staged (a musl libc copy) gets no link.
    #[test]
    fn a_musl_found_path_links_to_the_staged_file() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let dest = tmp.path().join("dest");
        let binary = make_file(&src.join("app"), b"binary");
        let libz = make_file(&src.join("usr/lib/libz.so.1"), b"Z");
        let own = make_file(&src.join("opt/other/libown.so.1.0"), b"OWN");
        let mut res = musl_res(&src, &["/usr/lib64"]);
        res.libs = vec![
            ResolvedLib {
                soname: "libz.so.1".into(),
                path: libz.clone(),
            },
            ResolvedLib {
                soname: "libown.so.1".into(),
                path: own.clone(),
            },
        ];
        let found_z = src.join("usr/lib64/libz.so.1");
        let found_own = src.join("app.d/libs/libown.so.1");
        let found_copy = src.join("usr/lib64/libc.so");
        res.musl.as_mut().unwrap().links = vec![
            (found_z.clone(), libz),
            (found_own.clone(), own),
            (found_copy.clone(), src.join("usr/lib/libc.so")),
        ];
        stage(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
        for (found, body) in [(&found_z, &b"Z"[..]), (&found_own, &b"OWN"[..])] {
            let link = under(&dest, found);
            let value = fs::read_link(&link).expect("the found path is a link");
            assert!(value.is_relative(), "{value:?}");
            assert_eq!(fs::read(&link).unwrap(), body);
        }
        assert!(under(&dest, &found_copy).symlink_metadata().is_err());
    }

    // TASK-278: an added library's `$ORIGIN/../opt` path runs through its own directory,
    // which is not staged yet when the links are made. Walked inside the image it is the
    // staged file, so it gets no link and the staging does not fail on its own file.
    #[test]
    fn a_musl_found_path_through_an_unstaged_dir_to_the_staged_file_gets_no_link() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let dest = tmp.path().join("dest");
        let binary = make_file(&src.join("bin/app"), b"binary");
        let lib = make_file(&src.join("opt/lib64/libx.so.1"), b"X");
        fs::create_dir_all(src.join("plugins")).unwrap();
        let mut res = musl_res(&src, &[]);
        res.libs = vec![ResolvedLib {
            soname: "libx.so.1".into(),
            path: lib.clone(),
        }];
        let found = src.join("plugins/../opt/lib64/libx.so.1");
        res.musl.as_mut().unwrap().links = vec![(found, lib.clone())];
        stage(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
        let staged = under(&dest, &lib);
        assert!(staged.symlink_metadata().unwrap().is_file());
        assert_eq!(fs::read(staged).unwrap(), b"X");
    }

    // The same walk to a versioned file ends at the soname link staging made for it, which
    // is the file the loader opens, so it is left alone too.
    #[test]
    fn a_musl_found_path_through_an_unstaged_dir_to_a_soname_link_gets_no_link() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let dest = tmp.path().join("dest");
        let binary = make_file(&src.join("bin/app"), b"binary");
        let lib = make_file(&src.join("opt/lib64/libx.so.1.0"), b"X");
        fs::create_dir_all(src.join("plugins")).unwrap();
        let mut res = musl_res(&src, &[]);
        res.libs = vec![ResolvedLib {
            soname: "libx.so.1".into(),
            path: lib.clone(),
        }];
        let found = src.join("plugins/../opt/lib64/libx.so.1");
        res.musl.as_mut().unwrap().links = vec![(found, lib.clone())];
        stage(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
        let link = under(&dest, &src.join("opt/lib64/libx.so.1"));
        assert!(link.symlink_metadata().unwrap().is_symlink());
        assert_eq!(fs::read(link).unwrap(), b"X");
    }

    // musl reads its path file as bytes, so a directory name that is not UTF-8 is written as
    // it is, not with U+FFFD in its place.
    #[test]
    fn a_musl_path_file_keeps_a_non_utf8_dir() {
        use std::os::unix::ffi::OsStrExt;
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let dest = tmp.path().join("dest");
        let binary = make_file(&src.join("app"), b"binary");
        let mut res = musl_res(&src, &[]);
        res.musl.as_mut().unwrap().system_dirs =
            vec![PathBuf::from(OsStr::from_bytes(b"/opt/\xff"))];
        stage(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
        assert_eq!(
            fs::read(dest.join("etc/ld-musl-x86_64.path")).unwrap(),
            b"/lib\n/opt/\xff\n/usr/lib\n/usr/local/lib\n"
        );
    }

    // D5: musl has no NSS, so whatever `--nss` selects, a musl image gets passwd and group and
    // no nsswitch.conf or module.
    #[test]
    fn a_musl_image_gets_passwd_and_group_and_no_nss() {
        for nss in [NssSelection::default(), NssSelection::NONE] {
            let tmp = tempfile::tempdir().unwrap();
            let src = tmp.path().join("src");
            let dest = tmp.path().join("dest");
            let res = musl_res(&src, &[]);
            let report = stage_default_includes(&res, &dest, &nss).unwrap();
            assert_eq!(
                report.staged,
                [PathBuf::from("/etc/passwd"), PathBuf::from("/etc/group")]
            );
            assert!(report.warnings.is_empty(), "{:?}", report.warnings);
            assert_eq!(
                fs::read_to_string(dest.join("etc/passwd")).unwrap(),
                MINIMAL_PASSWD
            );
            assert_eq!(
                fs::read_to_string(dest.join("etc/group")).unwrap(),
                MINIMAL_GROUP
            );
            assert!(!dest.join("etc/nsswitch.conf").exists());
        }
    }

    #[test]
    fn at_places_the_binary_at_a_fixed_image_path() {
        // `pack go` builds in a temporary directory, which must not reach the image.
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("build/bin");
        let dest = tmp.path().join("dest");
        let binary = make_file(&src.join("tool"), b"binary");
        let link = src.join("tool-link");
        std::os::unix::fs::symlink("tool", &link).unwrap();
        let loader = make_file(&tmp.path().join("ld.so"), b"LOADER");
        let res = with_interp("/lib64/ld-linux-x86-64.so.2", &loader);
        let tree = stage_files_at(
            &link,
            &res,
            &dest,
            Placement {
                symlinks: SymlinkMode::Preserve,
                at: Some(Path::new("/usr/local/bin/tool")),
                named: None,
            },
        )
        .unwrap();
        assert_eq!(tree.entrypoint, Path::new("/usr/local/bin/tool"));
        assert_eq!((tree.named, tree.named_linked), (None, false));
        assert_eq!(
            fs::read(dest.join("usr/local/bin/tool")).unwrap(),
            b"binary"
        );
        // Nothing under the build directory, not even the name the caller passed.
        assert!(!under(&dest, &binary).exists());
        assert!(!under(&dest, &link).exists());
        assert!(!dest.join(tmp.path().strip_prefix("/").unwrap()).exists());
    }

    // TASK-481: `at` and `named` are both paths, so a swap would still compile. With both set,
    // the binary goes at `at` and no link is made at `named`.
    #[test]
    fn at_and_named_are_not_swapped_by_stage_with_includes() {
        let tmp = tempfile::tempdir().unwrap();
        let binary = make_file(&tmp.path().join("build/app"), &tiny_elf(None));
        let dest = tmp.path().join("dest");
        let (at, named) = (Path::new("/usr/local/bin/app"), Path::new("/usr/bin/app"));
        let opts = StageOptions {
            place: Placement {
                symlinks: SymlinkMode::Preserve,
                at: Some(at),
                named: Some(named),
            },
            nss: &NssSelection::NONE,
        };
        let (tree, _) = stage_with_includes(&binary, &Resolution::default(), &dest, opts).unwrap();
        // The binary's image path.
        assert_eq!(tree.entrypoint, at);
        assert!(under(&dest, at).is_file());
        // The link path: none, since a binary placed with `at` has no name of its own.
        assert_eq!((tree.named, tree.named_linked), (None, false));
        assert!(fs::symlink_metadata(under(&dest, named)).is_err());
    }

    #[test]
    fn a_loader_reached_by_two_paths_is_staged_once() {
        // Merged /usr: PT_INTERP names /lib64/..., libc's DT_NEEDED resolves the loader to its
        // real path, and the resolver lists that path in `libs` too. Both are one host file.
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let dest = tmp.path().join("dest");
        let binary = make_file(&src.join("app"), b"binary");
        let loader = make_file(&src.join("usr/lib/ld-linux-x86-64.so.2"), b"LOADER");

        let mut res = with_interp("/lib64/ld-linux-x86-64.so.2", &loader);
        res.libs = vec![ResolvedLib {
            soname: "ld-linux-x86-64.so.2".into(),
            path: loader.clone(),
        }];
        let tree = stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();

        let real = dest.join("lib64/ld-linux-x86-64.so.2");
        assert!(real.symlink_metadata().unwrap().is_file());
        let alias = under(&dest, &loader);
        let value = fs::read_link(&alias).expect("the second path is a link");
        assert!(value.is_relative(), "{value:?}");
        assert_eq!(fs::read(&alias).unwrap(), b"LOADER");

        // The report lists the loader once, by its PT_INTERP path.
        let report = strip_and_measure_with(
            &dest,
            &tree,
            &res,
            SizeOptions {
                extra: &[],
                strip: None,
                upx: false,
            },
        )
        .unwrap();
        assert_eq!(report.entries.len(), 2, "{report}");
        assert_eq!(
            report.total_after,
            (b"binary".len() + b"LOADER".len()) as u64
        );
    }

    #[test]
    fn a_lib_at_the_loaders_own_pt_interp_path_is_left_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        let loader = make_file(&tmp.path().join("lib64/ld.so"), b"LOADER");
        // PT_INTERP is the real path, so both names are one image path: no link is made.
        let image = PathBuf::from(&loader);
        copy_into(&loader, Path::new("/"), &dest, &image).unwrap();
        link_to_loader(&dest, &image, &image).unwrap();
        assert!(under(&dest, &image).symlink_metadata().unwrap().is_file());
    }

    #[test]
    fn without_a_libc_the_nss_modules_are_skipped_with_a_warning() {
        let tmp = tempfile::tempdir().unwrap();
        let report =
            stage_default_includes(&Resolution::default(), tmp.path(), &NssSelection::default())
                .unwrap();
        assert_eq!(
            report.warnings,
            vec![
                "no NSS modules staged: the binary links no libc, as a static program such as a \
                 Go program built without cgo does"
                    .to_string()
            ]
        );
        assert!(report.staged.iter().all(|p| !p.starts_with("/lib")));
    }

    #[test]
    fn the_staged_path_of_the_root_is_the_staging_root() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(
            staged_path(tmp.path(), Path::new("/"), false).unwrap(),
            tmp.path()
        );
    }

    fn with_interp(pt_interp: &str, source: &Path) -> Resolution {
        Resolution {
            interpreter: Some(ResolvedInterp {
                image_path: PathBuf::from(pt_interp),
                source: source.to_path_buf(),
            }),
            ..Resolution::default()
        }
    }

    #[test]
    fn interp_target_reads_pt_interp_inside_the_image() {
        let tmp = tempfile::tempdir().unwrap();
        for (pt, want) in [
            ("/lib64/ld-linux-x86-64.so.2", "/lib64/ld-linux-x86-64.so.2"),
            ("/usr/lib/../lib64/ld.so", "/usr/lib64/ld.so"),
            ("/../../../../tmp/x", "/tmp/x"),
            ("/a/../../b/x", "/b/x"),
            ("lib/ld.so", "/lib/ld.so"),
        ] {
            assert_eq!(
                interp_target(tmp.path(), Path::new(pt)).unwrap(),
                Path::new(want)
            );
            // With no staged link on the way, the walk is the lexical one.
            assert_eq!(
                lexical_image_path(Path::new("/"), Path::new(pt)),
                Path::new(want)
            );
        }
        // No file name left: refused, never mapped onto the staging root itself.
        for pt in ["", "/", "/..", "/lib64/.."] {
            assert!(interp_target(tmp.path(), Path::new(pt)).is_err(), "{pt:?}");
        }
    }

    #[test]
    fn a_pt_interp_that_climbs_above_the_root_stages_inside_it() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("stage/root");
        let binary = make_file(&tmp.path().join("src/app"), b"binary");
        let loader = make_file(&tmp.path().join("src/real-ld.so"), b"LOADER");

        // Joined raw under dest, each of these is tmp/escaped/ld.so.
        for (pt, label) in [
            ("/../../escaped/ld.so", "/../../escaped/ld.so"),
            ("/lib/../../../escaped/ld.so", "/lib/../../../escaped/ld.so"),
            ("../../escaped/ld.so", "/../../escaped/ld.so"),
        ] {
            let res = with_interp(pt, &loader);
            let tree = stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
            let staged = dest.join("escaped/ld.so");
            assert_eq!(fs::read(&staged).unwrap(), b"LOADER");
            // strip_and_measure_with must measure the loader where staging put it, yet report it
            // under the same label as before.
            let report = strip_and_measure_with(
                &dest,
                &tree,
                &res,
                SizeOptions {
                    extra: &[],
                    strip: None,
                    upx: false,
                },
            )
            .unwrap();
            let entry = report.entries.iter().find(|e| e.path == label);
            let entry = entry.unwrap_or_else(|| panic!("{pt}: {:?}", report.entries));
            assert_eq!(entry.after, fs::metadata(&staged).unwrap().len(), "{pt}");
        }
        assert!(!tmp.path().join("escaped").exists(), "wrote above the root");
        assert!(!tmp.path().join("stage/escaped").exists());
    }

    #[test]
    fn a_tree_without_the_resolved_loader_fails_the_size_report() {
        // The loader would drop out of strip and of the report in silence.
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        let binary = make_file(&tmp.path().join("src/app"), b"binary");
        let loader = make_file(&tmp.path().join("src/real-ld.so"), b"LOADER");
        let res = with_interp("/lib64/ld.so", &loader);
        let mut tree = stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
        tree.loader = None;
        let err = strip_and_measure_with(
            &dest,
            &tree,
            &res,
            SizeOptions {
                extra: &[],
                strip: None,
                upx: false,
            },
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("disagree about the loader"),
            "{err}"
        );
    }

    #[test]
    fn the_size_report_names_the_loader_by_its_raw_pt_interp() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        let binary = make_file(&tmp.path().join("src/app"), b"binary");
        let loader = make_file(&tmp.path().join("src/real-ld.so"), b"LOADER");

        for (pt, staged) in [
            ("/usr/lib/../lib64/ld.so", "usr/lib64/ld.so"),
            ("/lib64/./ld.so", "lib64/ld.so"),
        ] {
            let res = with_interp(pt, &loader);
            let tree = stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
            let report = strip_and_measure_with(
                &dest,
                &tree,
                &res,
                SizeOptions {
                    extra: &[],
                    strip: None,
                    upx: false,
                },
            )
            .unwrap();
            // Entries run binary, loader, libs. The label is the unnormalised string.
            let entry = &report.entries[1];
            assert_eq!(entry.path, pt);
            let len = fs::metadata(dest.join(staged)).unwrap().len();
            assert_eq!(entry.after, len, "{pt}");
        }
    }

    #[test]
    fn an_in_tree_dotdot_pt_interp_stages_where_the_raw_path_resolves() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        let binary = make_file(&tmp.path().join("src/app"), b"binary");
        let loader = make_file(&tmp.path().join("src/real-ld.so"), b"LOADER");

        let pt = "/usr/lib/../lib64/ld-linux-x86-64.so.2";
        stage_files(
            &binary,
            &with_interp(pt, &loader),
            &dest,
            SymlinkMode::CopyAll,
        )
        .unwrap();
        let staged = dest.join("usr/lib64/ld-linux-x86-64.so.2");
        assert_eq!(fs::read(&staged).unwrap(), b"LOADER");
        // The image keeps the raw string, and the kernel walks /usr/lib to get there.
        assert!(dest.join("usr/lib").is_dir());
        assert_eq!(fs::read(under(&dest, Path::new(pt))).unwrap(), b"LOADER");
    }

    #[test]
    fn a_staged_link_left_by_dotdot_is_followed_inside_the_root() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        let binary = make_file(&tmp.path().join("src/app"), b"binary");
        let loader = make_file(&tmp.path().join("src/real-ld.so"), b"LOADER");
        // A tree that already holds a merged-usr style link.
        fs::create_dir_all(dest.join("usr/lib")).unwrap();
        std::os::unix::fs::symlink("usr/lib", dest.join("lib")).unwrap();

        let res = with_interp("/lib/../lib64/ld.so", &loader);
        stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
        // `/lib/..` is `/usr` through the link, in the image as on the host.
        assert_eq!(fs::read(dest.join("usr/lib64/ld.so")).unwrap(), b"LOADER");
        assert!(!dest.join("lib64").exists());
    }

    #[test]
    fn a_staged_absolute_link_is_read_inside_the_image() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        let outside = tmp.path().join("outside");
        let binary = make_file(&tmp.path().join("src/app"), b"binary");
        let loader = make_file(&tmp.path().join("src/real-ld.so"), b"LOADER");
        fs::create_dir_all(outside.join("usr/lib")).unwrap();
        fs::create_dir_all(dest.join("usr/lib")).unwrap();
        // The merged-usr form an image really carries. On the host it names the host's /usr/lib.
        std::os::unix::fs::symlink("/usr/lib", dest.join("lib")).unwrap();
        // A link whose value is a host path: in the image it is just a path under the root.
        std::os::unix::fs::symlink(&outside, dest.join("out")).unwrap();

        for (pt, staged) in [
            ("/lib/../x/ld.so", "usr/x/ld.so"),
            ("/lib/ld.so", "usr/lib/ld.so"),
            ("/out/usr/lib/ld.so", "outside-in-image/usr/lib/ld.so"),
        ] {
            let staged = match staged.strip_prefix("outside-in-image/") {
                Some(rest) => under(&dest, &outside).join(rest),
                None => dest.join(staged),
            };
            let res = with_interp(pt, &loader);
            stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
            assert_eq!(fs::read(&staged).unwrap(), b"LOADER", "{pt}");
        }
        assert!(
            !outside.join("usr/lib/ld.so").exists(),
            "wrote through the link"
        );
    }

    #[test]
    fn a_staged_link_loop_or_a_file_on_the_way_fails_with_its_name() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        fs::create_dir_all(&dest).unwrap();
        std::os::unix::fs::symlink("b", dest.join("a")).unwrap();
        std::os::unix::fs::symlink("a", dest.join("b")).unwrap();
        fs::write(dest.join("file"), b"x").unwrap();

        let err = interp_target(&dest, Path::new("/a/ld.so")).unwrap_err();
        assert!(
            format!("{err:#}").contains("too many levels of links"),
            "{err:#}"
        );
        let err = interp_target(&dest, Path::new("/file/ld.so")).unwrap_err();
        let err = format!("{err:#}");
        assert!(
            err.contains("/file is not a directory in the image"),
            "{err}"
        );
        assert!(err.contains("PT_INTERP /file/ld.so"), "{err}");
    }

    #[test]
    fn image_dir_without_create_makes_nothing_and_fails_on_dotdot_out_of_a_gap() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path();
        assert_eq!(
            image_dir(dest, Path::new("/gap/x"), false).unwrap(),
            Path::new("/gap/x")
        );
        assert!(!dest.join("gap").exists(), "created a directory");
        let err = image_dir(dest, Path::new("/gap/../x"), false).unwrap_err();
        assert!(err.to_string().contains("/gap is not a directory"), "{err}");
    }

    #[test]
    fn versioned_soname_gets_real_file_plus_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("usr/lib/x86_64-linux-gnu");
        let dest = tmp.path().join("dest");
        let binary = make_file(&tmp.path().join("bin/app"), b"binary");
        // Real file is libfoo.so.1.2.3; the loader looks up soname libfoo.so.1.
        let real = make_file(&src.join("libfoo.so.1.2.3"), b"FOO");

        let res = Resolution {
            libs: vec![ResolvedLib {
                soname: "libfoo.so.1".into(),
                path: real.clone(),
            }],
            ..Resolution::default()
        };
        stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();

        let staged_dir = under(&dest, real.parent().unwrap());
        let real_file = staged_dir.join("libfoo.so.1.2.3");
        let soname_link = staged_dir.join("libfoo.so.1");
        assert!(real_file.exists(), "real versioned file must be staged");
        assert_eq!(
            fs::read_link(&soname_link).unwrap(),
            PathBuf::from("libfoo.so.1.2.3"),
            "soname symlink must point at the real file's basename"
        );
    }

    #[test]
    fn a_library_or_loader_that_changed_after_resolution_refuses_the_pack() {
        // TASK-370 (F74, F110). The resolver read each file as a shared object; a file swapped
        // in at that path before the stager copies it must not ship.
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("bin");
        fs::write(&bin, b"binary").unwrap();
        let secret = tmp.path().join("libsecret.so.1");
        fs::write(&secret, b"a registry credential").unwrap();
        let mut res = with_lib("libsecret.so.1", &secret);
        res.elf_types
            .insert(secret.clone(), goblin::elf::header::ET_DYN);
        let err =
            stage_files(&bin, &res, &tmp.path().join("lib"), SymlinkMode::CopyAll).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("changed while scratchsmith packed it") && msg.contains("not an ELF"));
        let staged = under(&tmp.path().join("lib"), &secret);
        assert!(!staged.exists(), "the refused copy stays in the tree");

        let mut res = with_interp("/lib/ld.so", &secret);
        res.elf_types
            .insert(secret.clone(), goblin::elf::header::ET_DYN);
        let err =
            stage_files(&bin, &res, &tmp.path().join("ld"), SymlinkMode::CopyAll).unwrap_err();
        assert!(format!("{err:#}").contains("changed while scratchsmith packed it"));
        let staged = under(&tmp.path().join("ld"), Path::new("/lib/ld.so"));
        assert!(!staged.exists(), "the refused copy stays in the tree");

        // An ELF of another type than the resolver read is refused too.
        let exe = std::env::current_exe().unwrap();
        let exe_type = crate::resolver::read_elf_info(&exe).unwrap().e_type;
        let mut res = with_lib("libexe.so", &exe);
        res.elf_types.insert(exe.clone(), exe_type ^ 1);
        let err =
            stage_files(&bin, &res, &tmp.path().join("type"), SymlinkMode::CopyAll).unwrap_err();
        assert!(format!("{err:#}").contains("changed while scratchsmith packed it"));
        assert!(
            !under(&tmp.path().join("type"), &exe).exists(),
            "the refused copy stays in the tree"
        );

        // A file the resolver did not need as an ELF (an --include'd data file) still stages,
        // and so does one that is still what the resolver read.
        let res = with_lib("libsecret.so.1", &secret);
        stage_files(&bin, &res, &tmp.path().join("data"), SymlinkMode::CopyAll).unwrap();
        let mut res = with_lib("libexe.so", &exe);
        res.elf_types.insert(exe.clone(), exe_type);
        stage_files(&bin, &res, &tmp.path().join("same"), SymlinkMode::CopyAll).unwrap();
    }

    #[test]
    fn a_pinned_library_or_loader_stages_what_the_resolver_read() {
        // TASK-405. The resolver held each file it read open, so a file swapped in at the path
        // afterwards, even an ELF of the same type, never ships: the copy reads the open file.
        use crate::resolver::LinkInfoSource;
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("bin");
        fs::write(&bin, b"binary").unwrap();
        let exe = std::env::current_exe().unwrap();
        let lib = tmp.path().join("libreal.so.1");
        fs::copy(&exe, &lib).unwrap();
        fs::set_permissions(&lib, fs::Permissions::from_mode(0o750)).unwrap();
        let original = fs::read(&lib).unwrap();
        let pinned = |path: &Path| {
            let (info, pin) = crate::resolver::GoblinSource.read_pinned(path).unwrap();
            assert!(pin.is_some(), "a regular file is held open");
            (info.unwrap().e_type, pin)
        };

        let (e_type, pin) = pinned(&lib);
        let mut res = with_lib("libreal.so.1", &lib);
        res.elf_types.insert(lib.clone(), e_type);
        res.pins.insert(lib.clone(), pin);
        // The same type, and a held copy is never type-checked: only the pin stops the swap.
        let mut swapped = original.clone();
        *swapped.last_mut().unwrap() ^= 0xff;
        fs::remove_file(&lib).unwrap();
        fs::write(&lib, &swapped).unwrap();
        let out = tmp.path().join("lib");
        stage_files(&bin, &res, &out, SymlinkMode::CopyAll).unwrap();
        let staged = under(&out, &lib);
        assert_eq!(fs::read(&staged).unwrap(), original);
        let mode = fs::metadata(&staged).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o750, "the copy keeps the mode of the file read");

        let ld = tmp.path().join("ld.so");
        fs::copy(&exe, &ld).unwrap();
        let (e_type, pin) = pinned(&ld);
        let mut res = with_interp("/lib/ld.so", &ld);
        res.elf_types.insert(ld.clone(), e_type);
        res.pins.insert(ld.clone(), pin);
        fs::remove_file(&ld).unwrap();
        std::os::unix::fs::symlink(&bin, &ld).unwrap();
        let out = tmp.path().join("ld");
        stage_files(&bin, &res, &out, SymlinkMode::CopyAll).unwrap();
        assert_eq!(fs::read(out.join("lib/ld.so")).unwrap(), original);
    }

    #[test]
    fn a_file_past_the_pin_cap_that_changed_is_removed_and_refused() {
        // TASK-410. Past MAX_PINS the resolver keeps the SHA-256 of what it read, and the copy
        // must match it: a same-type ELF and a non-ELF swapped in at the path are both refused.
        use crate::resolver::{sha256, Pin};
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("bin");
        fs::write(&bin, b"binary").unwrap();
        let exe = std::env::current_exe().unwrap();
        let original = fs::read(&exe).unwrap();
        let e_type = crate::resolver::read_elf_info(&exe).unwrap().e_type;
        let mut same_type = original.clone();
        *same_type.last_mut().unwrap() ^= 0xff;
        let refuse = |name: &str, typed: bool, swap: Option<&[u8]>| {
            let lib = tmp.path().join(name);
            fs::write(&lib, &original).unwrap();
            let mut res = with_lib(name, &lib);
            if typed {
                res.elf_types.insert(lib.clone(), e_type);
            }
            res.pins
                .insert(lib.clone(), Some(Pin::Digest(sha256(&original))));
            if let Some(bytes) = swap {
                fs::remove_file(&lib).unwrap();
                fs::write(&lib, bytes).unwrap();
            }
            let out = tmp.path().join(format!("out-{name}"));
            let result = stage_files(&bin, &res, &out, SymlinkMode::CopyAll);
            (result, under(&out, &lib))
        };

        let (result, staged) = refuse("libsame.so.1", true, Some(&same_type));
        let msg = format!("{:#}", result.unwrap_err());
        assert!(
            msg.contains("changed while scratchsmith packed it"),
            "{msg}"
        );
        assert!(!staged.exists(), "the refused copy stays in the tree");
        // An --include'd data file has no ELF type, so only the digest stops a host secret.
        let (result, staged) = refuse("plugin.conf", false, Some(b"a registry credential"));
        let msg = format!("{:#}", result.unwrap_err());
        assert!(
            msg.contains("changed while scratchsmith packed it"),
            "{msg}"
        );
        assert!(!staged.exists(), "the refused copy stays in the tree");
        let (result, staged) = refuse("libkept.so.1", true, None);
        result.unwrap();
        assert_eq!(fs::read(staged).unwrap(), original);

        // The loader takes the same check.
        let ld = tmp.path().join("ld.so");
        fs::write(&ld, &original).unwrap();
        let mut res = with_interp("/lib/ld.so", &ld);
        res.elf_types.insert(ld.clone(), e_type);
        res.pins
            .insert(ld.clone(), Some(Pin::Digest(sha256(&original))));
        fs::remove_file(&ld).unwrap();
        fs::write(&ld, &same_type).unwrap();
        let out = tmp.path().join("ld");
        let msg = format!(
            "{:#}",
            stage_files(&bin, &res, &out, SymlinkMode::CopyAll).unwrap_err()
        );
        assert!(
            msg.contains("changed while scratchsmith packed it"),
            "{msg}"
        );
        assert!(!out.join("lib/ld.so").exists());
    }

    #[test]
    fn a_held_or_digested_copy_skips_the_type_check() {
        // TASK-451. A wrong `elf_types` entry would refuse a copy by path. A copy from a held
        // file, or one that matched its digest, is the bytes read, so it stages as read.
        use crate::resolver::{sha256, LinkInfoSource, Pin};
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("bin");
        fs::write(&bin, b"binary").unwrap();
        let original = tiny_so(62);
        let mut swapped = original.clone();
        *swapped.last_mut().unwrap() ^= 0xff;
        for (held, loader) in [(true, false), (true, true), (false, false), (false, true)] {
            let path = tmp.path().join(format!("lib-{held}-{loader}.so.1"));
            fs::write(&path, &original).unwrap();
            let e_type = crate::resolver::read_elf_info(&path).unwrap().e_type;
            let pin = if held {
                let (_, pin) = crate::resolver::GoblinSource.read_pinned(&path).unwrap();
                assert!(
                    matches!(pin, Some(Pin::Open(_))),
                    "a regular file is held open"
                );
                // Swapped after the read, so only the held file has the bytes read.
                fs::remove_file(&path).unwrap();
                fs::write(&path, &swapped).unwrap();
                pin
            } else {
                Some(Pin::Digest(sha256(&original)))
            };
            let mut res = if loader {
                with_interp("/lib/ld.so", &path)
            } else {
                with_lib("lib.so.1", &path)
            };
            res.elf_types.insert(path.clone(), e_type ^ 1);
            res.pins.insert(path.clone(), pin);
            let out = tmp.path().join(format!("out-{held}-{loader}"));
            stage_files(&bin, &res, &out, SymlinkMode::CopyAll).unwrap();
            let staged = if loader {
                out.join("lib/ld.so")
            } else {
                under(&out, &path)
            };
            assert_eq!(fs::read(staged).unwrap(), original, "{held} {loader}");
        }
    }

    #[test]
    fn a_held_file_truncated_in_place_after_its_read_is_refused() {
        // TASK-574. A write in place reaches the held inode, so the copy would ship it. Its
        // length differs from the read's, and the copy is refused before it reaches the name.
        use crate::resolver::{LinkInfoSource, Pin};
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("bin");
        fs::write(&bin, b"binary").unwrap();
        let original = tiny_so(62);
        for loader in [false, true] {
            let path = tmp.path().join(format!("lib{loader}.so.1"));
            fs::write(&path, &original).unwrap();
            let (info, pin) = crate::resolver::GoblinSource.read_pinned(&path).unwrap();
            let Some(Pin::Open(held)) = &pin else {
                panic!("a regular file is held open")
            };
            assert_eq!(held.read().len, original.len() as u64, "the length read");
            let mut res = if loader {
                with_interp("/lib/ld.so", &path)
            } else {
                with_lib("lib.so.1", &path)
            };
            res.elf_types.insert(path.clone(), info.unwrap().e_type);
            res.pins.insert(path.clone(), pin);
            fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap()
                .set_len(16)
                .unwrap();
            let out = tmp.path().join(format!("out-{loader}"));
            let err = stage_files(&bin, &res, &out, SymlinkMode::CopyAll).unwrap_err();
            let msg = format!("{err:#}");
            assert!(
                msg.contains("changed in place since scratchsmith read it")
                    && msg.contains("bytes read")
                    && msg.contains(&path.display().to_string()),
                "loader: {loader}: {msg}"
            );
            let staged = if loader {
                out.join("lib/ld.so")
            } else {
                under(&out, &path)
            };
            assert!(!staged.exists(), "loader: {loader}: the refused copy stays");
            let left: Vec<_> = fs::read_dir(staged.parent().unwrap())
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .filter(|name| name.to_string_lossy().starts_with(".scratchsmith-"))
                .collect();
            assert!(left.is_empty(), "loader: {loader}: {left:?} stays");
        }
    }

    #[test]
    fn a_held_file_rewritten_in_place_to_the_same_length_is_refused() {
        // TASK-574. A rewrite in place that keeps the length still moves the mtime. Set apart
        // here, so the test does not hang on the mtime's granularity.
        use crate::resolver::LinkInfoSource;
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("bin");
        fs::write(&bin, b"binary").unwrap();
        let path = tmp.path().join("lib.so.1");
        let original = tiny_so(62);
        fs::write(&path, &original).unwrap();
        let (info, pin) = crate::resolver::GoblinSource.read_pinned(&path).unwrap();
        let mut res = with_lib("lib.so.1", &path);
        res.elf_types.insert(path.clone(), info.unwrap().e_type);
        res.pins.insert(path.clone(), pin);
        let mut rewritten = original.clone();
        *rewritten.last_mut().unwrap() ^= 0xff;
        let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
        std::io::Write::write_all(&mut &file, &rewritten).unwrap();
        file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1 << 30))
            .unwrap();
        drop(file);
        let out = tmp.path().join("out");
        let err = stage_files(&bin, &res, &out, SymlinkMode::CopyAll).unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("changed in place since scratchsmith read it")
                && msg.contains("modification time")
                // The text of a plain touch too, whose bytes are the ones read.
                && msg.contains("the copy may differ")
                && msg.contains("Pack again"),
            "{msg}"
        );
        assert!(!under(&out, &path).exists(), "the refused copy stays");
    }

    #[test]
    fn a_digested_copy_swapped_for_a_secret_is_still_refused() {
        // TASK-451. With the type check skipped for a digested copy, the digest alone refuses a
        // non-ELF swapped in after the read, and removes the copy.
        use crate::resolver::{sha256, Pin};
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("bin");
        fs::write(&bin, b"binary").unwrap();
        let original = tiny_so(62);
        let e_type = goblin::elf::header::ET_DYN;
        for loader in [false, true] {
            let path = tmp.path().join(format!("lib{loader}.so.1"));
            let mut res = if loader {
                with_interp("/lib/ld.so", &path)
            } else {
                with_lib("lib.so.1", &path)
            };
            res.elf_types.insert(path.clone(), e_type);
            res.pins
                .insert(path.clone(), Some(Pin::Digest(sha256(&original))));
            fs::write(&path, b"a registry credential").unwrap();
            let out = tmp.path().join(format!("out-{loader}"));
            let err = stage_files(&bin, &res, &out, SymlinkMode::CopyAll).unwrap_err();
            let msg = format!("{err:#}");
            // The digest's refusal, not the type check's ("the copy is not an ELF").
            assert!(
                msg.contains("the copy is not the file that was read"),
                "loader: {loader}: {msg}"
            );
            let staged = if loader {
                out.join("lib/ld.so")
            } else {
                under(&out, &path)
            };
            assert!(!staged.exists(), "loader: {loader}: the refused copy stays");
        }
    }

    // TASK-562. Under --sysroot, a file past MAX_PINS is opened again for its copy, inside the
    // root: its directory swapped for a link to a host one holding the same bytes is not read,
    // through openat2 and its fallback walk.
    #[test]
    fn a_sysroot_file_past_the_pin_cap_is_opened_again_inside_the_root() {
        use crate::resolver::{sha256, Pin};
        let original = tiny_so(62);
        for walk in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let base = fs::canonicalize(tmp.path()).unwrap();
            let root = base.join("root");
            let bin = make_file(&root.join("bin/app"), b"binary");
            let lib = make_file(&root.join("lib/libx.so.1"), &original);
            make_file(&base.join("host/libx.so.1"), &original);
            let mut res = with_lib("libx.so.1", &lib);
            res.sysroot = crate::resolver::Root::new(root.clone());
            res.pins
                .insert(lib.clone(), Some(Pin::Digest(sha256(&original))));
            crate::resolver::tests::swap_dir(&root.join("lib"), &base.join("host"));
            crate::resolver::FORCE_WALK.with(|force| force.set(walk));
            let result = stage_files(&bin, &res, &base.join("out"), SymlinkMode::CopyAll);
            crate::resolver::FORCE_WALK.with(|force| force.set(false));
            let msg = format!("{:#}", result.expect_err("a host file is not copied"));
            assert!(msg.contains("cannot read"), "walk: {walk}: {msg}");
        }
    }

    #[test]
    fn a_staged_nss_module_that_changed_is_removed_and_refused() {
        // TASK-370. The module passed its first check, and its copy is now another file.
        let tmp = tempfile::tempdir().unwrap();
        let exe = std::env::current_exe().unwrap();
        let libc = crate::resolver::read_elf_info(&exe).unwrap();
        let real = tmp.path().join("libnss_files.so.2");
        let staged = tmp.path().join("staged");
        fs::write(&staged, b"a registry credential").unwrap();
        let err = check_staged_nss("libnss_files.so.2", &real, &staged, &libc).unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("changed while scratchsmith packed it"),
            "{msg}"
        );
        assert!(msg.contains(&real.display().to_string()), "{msg}");
        assert!(!staged.exists(), "the refused copy stays in the tree");
    }

    // One library, needed by an object in its own directory, where a relative `soname` starts.
    fn with_lib(soname: &str, path: &Path) -> Resolution {
        Resolution {
            libs: vec![ResolvedLib {
                soname: soname.into(),
                path: path.to_path_buf(),
            }],
            edges: vec![edge(&path.with_file_name("needer"), soname, path)],
            ..Resolution::default()
        }
    }

    fn edge(from: &Path, soname: &str, to: &Path) -> crate::resolver::DepEdge {
        crate::resolver::DepEdge {
            from: from.to_path_buf(),
            soname: soname.into(),
            to: Some(to.to_path_buf()),
            ..Default::default()
        }
    }

    // Everything under `base` but `dest`, with a link's value.
    fn outside_of(dest: &Path, base: &Path) -> Vec<(PathBuf, Option<PathBuf>)> {
        let mut found: Vec<_> = crate::walk(base)
            .into_iter()
            .filter_entry(|e| e.path() != dest)
            .map(|e| e.unwrap().into_path())
            .map(|path| (path.clone(), fs::read_link(&path).ok()))
            .collect();
        found.sort();
        found
    }

    // TASK-681. A DT_NEEDED name is a raw string out of the file. Whatever it holds, staging puts
    // no file, folder or link outside the output folder, also when links staged earlier are on
    // the way, and each link it makes is relative and ends inside. The names are pseudo-random with
    // a fixed seed, so a failure repeats.
    #[test]
    fn staging_arbitrary_needed_names_never_leaves_the_output_folder() {
        const PARTS: [&str; 14] = [
            "..",
            "..",
            "..",
            ".",
            "",
            "usr",
            "bin",
            "lib",
            "up",
            "abs",
            "new",
            "libx.so.1",
            "libx.so.1.0",
            "a\n\u{1b}[2J",
        ];
        const MAX_PARTS: usize = 8;
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let root = base.join("root");
        let binary = make_file(&root.join("usr/bin/app"), b"binary");
        let real = make_file(&root.join("usr/lib/libx.so.1.0"), b"LIB");
        // Deeper than a name can climb, so an escape still lands in `base`, where it shows.
        let deep = base.join("d/".repeat(3 * MAX_PARTS));
        let (dest, host) = (deep.join("dest"), deep.join("host"));
        fs::create_dir_all(&host).unwrap();
        let before = outside_of(&dest, &base);
        let planted = ["usr/bin/up", "usr/bin/abs"].map(|link| dest.join(link));

        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut below = |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state % n as u64).unwrap()
        };
        let mut linked = 0;
        for case in 0..500 {
            // Links an earlier stage can leave: one that climbs, and one with a host path.
            fs::create_dir_all(dest.join("usr/bin")).unwrap();
            std::os::unix::fs::symlink("../../..", &planted[0]).unwrap();
            std::os::unix::fs::symlink(&host, &planted[1]).unwrap();

            let names: Vec<String> = (0..3)
                .map(|_| {
                    let parts: Vec<&str> = (0..=below(MAX_PARTS))
                        .map(|_| PARTS[below(PARTS.len())])
                        .collect();
                    parts.join("/")
                })
                .collect();
            let edges = names.iter().map(|name| crate::resolver::DepEdge {
                beside_file: below(2) == 0,
                ..edge([&binary, &real][below(2)], name, &real)
            });
            let res = Resolution {
                sysroot: crate::resolver::Root::new(root.clone()),
                edges: edges.collect(),
                ..with_lib(&names[0], &real)
            };
            // A refused name is fine. Only where the files went counts.
            let staged = stage_files(&binary, &res, &dest, SymlinkMode::CopyAll);
            assert_eq!(
                outside_of(&dest, &base),
                before,
                "case {case}: {names:?} left the output folder"
            );
            let links: Vec<PathBuf> = crate::walk(&dest)
                .into_iter()
                .map(|e| e.unwrap().into_path())
                .filter(|path| path.is_symlink() && !planted.contains(path))
                .collect();
            for link in &links {
                let value = fs::read_link(link).unwrap();
                let inside = fs::canonicalize(link).is_ok_and(|real| real.starts_with(&dest));
                assert!(
                    value.is_relative() && inside,
                    "case {case}: {names:?} staged {} -> {}",
                    link.display(),
                    value.display()
                );
            }
            linked += usize::from(staged.is_ok() && !links.is_empty());
            fs::remove_dir_all(&dest).unwrap();
        }
        // The names do reach the walk: many cases stage a link of their own.
        assert!(linked > 100, "only {linked} cases made a link");
    }

    // The soname link at `image_link` carries a relative value that, read inside the image,
    // names the staged copy of `real`, so the loader opens the library and not the link.
    fn assert_links_to_real(dest: &Path, image_link: &Path, real: &Path) {
        let value = fs::read_link(under(dest, image_link)).unwrap();
        assert!(value.is_relative(), "{}: {value:?}", image_link.display());
        let dir = image_link.parent().unwrap();
        let named = lexical_image_path(dir, &value);
        let real_image = image_dir(dest, real.parent().unwrap(), false)
            .unwrap()
            .join(real.file_name().unwrap());
        assert_eq!(named, real_image, "{}", image_link.display());
        assert_eq!(
            fs::read(under(dest, image_link)).unwrap(),
            fs::read(real).unwrap()
        );
    }

    // TASK-672. A relative path starts at the directory of the object that names it, not at the
    // library's, and each name of one file gets its link.
    #[test]
    fn a_relative_path_links_from_the_needing_objects_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("app");
        let binary = make_file(&app.join("bin/run"), b"binary");
        let real = make_file(&app.join("real/libfoo.so.1.2"), b"FOO");
        for (i, (soname, link)) in [
            ("plugins/libfoo.so.1", "bin/plugins/libfoo.so.1"),
            ("./libfoo.so.1", "bin/libfoo.so.1"),
            ("../lib/libfoo.so.1", "lib/libfoo.so.1"),
            ("gone/../libfoo.so.1", "bin/libfoo.so.1"),
        ]
        .into_iter()
        .enumerate()
        {
            let dest = tmp.path().join(format!("dest{i}"));
            // `libs` keeps the first name only.
            let mut res = with_lib("libfoo.so.1", &real);
            res.edges.push(edge(&binary, soname, &real));
            stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
            assert_links_to_real(&dest, &app.join(link), &real);
            assert_links_to_real(&dest, &app.join("real/libfoo.so.1"), &real);
            // The path as the program opens it, each directory on the way included.
            let raw = under(&dest, &app.join("bin").join(soname));
            assert_eq!(fs::read(raw).unwrap(), b"FOO", "{soname}");
        }
    }

    #[test]
    fn a_soname_that_climbs_above_the_root_links_inside_it() {
        let tmp = tempfile::tempdir().unwrap();
        let binary = make_file(&tmp.path().join("src/app"), b"binary");
        let real = make_file(&tmp.path().join("src/lib/libfoo.so.1.2.3"), b"FOO");
        // Joined raw under dest, both of these link at tmp/escaped/libfoo.so.1.
        let up = real.parent().unwrap().components().count();
        let relative = format!("{}escaped/libfoo.so.1", "../".repeat(up));
        fs::create_dir_all(tmp.path().join("escaped")).unwrap();

        for (i, soname) in [relative.as_str(), "/../escaped/libfoo.so.1"]
            .into_iter()
            .enumerate()
        {
            let dest = tmp.path().join(format!("dest{i}"));
            // The image directory the soname names once `..` stops at the root.
            fs::create_dir_all(dest.join("escaped")).unwrap();
            stage_files(
                &binary,
                &with_lib(soname, &real),
                &dest,
                SymlinkMode::CopyAll,
            )
            .unwrap();
            assert_links_to_real(&dest, Path::new("/escaped/libfoo.so.1"), &real);
        }
        let above = tmp.path().join("escaped/libfoo.so.1");
        assert!(above.symlink_metadata().is_err(), "linked above the root");
    }

    // `libs` keeps one name per file, and here it is a path. A bare name of the same file gets its
    // link too, but only when the loader looks for it: an object already loaded answers the rest.
    #[test]
    fn a_bare_name_of_a_file_named_by_path_links_when_the_loader_looks_for_it() {
        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("app");
        let binary = make_file(&app.join("run"), b"binary");
        let real = make_file(&app.join("real/libfoo.so.1.2"), b"FOO");
        let mut res = with_lib("./a/libfoo.so", &real);
        res.edges = vec![edge(&binary, "./a/libfoo.so", &real)];
        for (name, beside_file) in [("libfoo.so", true), ("libfoo.so.1", false)] {
            res.edges.push(crate::resolver::DepEdge {
                beside_file,
                ..edge(&binary, name, &real)
            });
        }
        let dest = tmp.path().join("dest");
        stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
        for link in ["a/libfoo.so", "real/libfoo.so"] {
            assert_links_to_real(&dest, &app.join(link), &real);
        }
        let answered = under(&dest, &app.join("real/libfoo.so.1"));
        assert!(answered.symlink_metadata().is_err(), "linked for no reason");
    }

    #[test]
    fn a_found_path_with_no_file_name_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let real = Path::new("/app/lib/libfoo.so.1");
        make_file(&under(tmp.path(), real), b"FOO");
        for at in ["/app/lib/..", "/app/gone/..", "/"] {
            let err = link_found_path(tmp.path(), Path::new(at), real).unwrap_err();
            assert!(err.to_string().contains("no file name"), "{at}: {err}");
        }
        assert!(!tmp.path().join("app/gone").exists());
    }

    #[test]
    fn opens_file_reads_each_link_inside_the_image() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = &tmp.path().join("dest");
        make_file(&dest.join("lib/libfoo.so.1"), b"FOO");
        let host = make_file(&tmp.path().join("host.so"), b"HOST");
        fs::create_dir_all(dest.join("app/dir.so")).unwrap();
        for (value, at) in [
            ("../lib/libfoo.so.1", "app/relative.so"),
            ("/lib/libfoo.so.1", "app/absolute.so"),
            ("/app/absolute.so", "chain.so"),
            ("gone.so", "app/dangling.so"),
            ("loop.so", "app/loop.so"),
            (host.to_str().unwrap(), "app/host.so"),
        ] {
            std::os::unix::fs::symlink(value, dest.join(at)).unwrap();
        }
        for at in [
            "/lib/libfoo.so.1",
            "/app/relative.so",
            "/app/absolute.so",
            "/chain.so",
        ] {
            assert!(opens_file(dest, Path::new(at)), "{at}");
        }
        for at in [
            "/app/dangling.so",
            "/app/loop.so",
            "/app/host.so",
            "/app/dir.so",
            "/app/gone/x.so",
            "/",
        ] {
            assert!(!opens_file(dest, Path::new(at)), "{at}");
        }
    }

    // The link at `./libn.so` can be in another directory than the file. v2.6.4 linked the name
    // beside the file, where the cache finds it, and an image can depend on that.
    #[test]
    fn a_dot_path_links_beside_the_file_too() {
        let tmp = tempfile::tempdir().unwrap();
        let binary = make_file(&tmp.path().join("app/run"), b"binary");
        let real = make_file(&tmp.path().join("app/real/libn.so.1"), b"N");
        let mut res = with_lib("./libn.so", &real);
        res.edges = vec![edge(&binary, "./libn.so", &real)];
        let dest = tmp.path().join("dest");
        stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
        for link in ["app/libn.so", "app/real/libn.so"] {
            assert_links_to_real(&dest, &tmp.path().join(link), &real);
        }
    }

    #[test]
    fn a_relative_path_that_climbs_above_a_sysroot_links_inside_the_image() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap().join("root");
        let binary = make_file(&root.join("app/run"), b"binary");
        let real = make_file(&root.join("lib/libfoo.so.1.2"), b"FOO");
        let up = "../".repeat(root.components().count() + 5);
        let mut res = with_lib("libfoo.so.1", &real);
        res.sysroot = crate::resolver::Root::new(root.clone());
        let climbs = format!("{up}escaped/libfoo.so.1");
        res.edges.push(edge(&binary, &climbs, &real));
        let dest = tmp.path().join("dest");
        stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
        assert_eq!(
            fs::read_link(dest.join("escaped/libfoo.so.1")).unwrap(),
            Path::new("../lib/libfoo.so.1.2")
        );
        let above = tmp.path().join("escaped");
        assert!(above.symlink_metadata().is_err(), "linked above the root");
    }

    #[test]
    fn an_in_tree_dotdot_soname_links_where_the_raw_path_resolves() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        let binary = make_file(&tmp.path().join("app/bin/run"), b"binary");
        let real = make_file(&tmp.path().join("app/lib/libfoo.so.1.2.3"), b"FOO");

        for soname in ["../lib/libfoo.so.1", "./libfoo.so.1"] {
            let res = with_lib(soname, &real);
            stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
            let link = under(&dest, &real.parent().unwrap().join("libfoo.so.1"));
            assert_eq!(fs::read_link(&link).unwrap(), Path::new("libfoo.so.1.2.3"));
            // The raw join, which stays inside the root, reaches that same link.
            let raw = under(&dest, &real.parent().unwrap().join(soname));
            assert_eq!(fs::read_link(&raw).unwrap(), Path::new("libfoo.so.1.2.3"));
            fs::remove_file(&link).unwrap();
        }
    }

    #[test]
    fn a_staged_link_left_by_a_soname_dotdot_is_followed_inside_the_root() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        let binary = make_file(&tmp.path().join("src/app"), b"binary");
        let real = make_file(&tmp.path().join("src/lib/libfoo.so.1.2.3"), b"FOO");
        // A tree that already holds a merged-usr style link.
        fs::create_dir_all(dest.join("usr/lib")).unwrap();
        fs::create_dir_all(dest.join("usr/x")).unwrap();
        std::os::unix::fs::symlink("usr/lib", dest.join("lib")).unwrap();

        let res = with_lib("/lib/../x/libfoo.so.1", &real);
        stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
        // `/lib/..` is `/usr` through the link, in the image as on the host.
        assert_links_to_real(&dest, Path::new("/usr/x/libfoo.so.1"), &real);
        assert!(!dest.join("x").exists());
    }

    #[test]
    fn a_staged_absolute_link_on_a_soname_path_is_read_inside_the_image() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        let outside = tmp.path().join("outside");
        let binary = make_file(&tmp.path().join("src/app"), b"binary");
        let real = make_file(&tmp.path().join("src/lib/libfoo.so.1.2.3"), b"FOO");
        fs::create_dir_all(outside.join("x")).unwrap();
        fs::create_dir_all(dest.join("usr/lib")).unwrap();
        fs::create_dir_all(dest.join("usr/x")).unwrap();
        // The merged-usr form an image really carries. On the host it names the host's /usr/lib.
        std::os::unix::fs::symlink("/usr/lib", dest.join("lib")).unwrap();
        // A link whose value is a host path, on an ordinary component of the soname.
        std::os::unix::fs::symlink(&outside, dest.join("out")).unwrap();
        fs::create_dir_all(under(&dest, &outside).join("x")).unwrap();

        for (soname, link) in [
            ("/lib/../x/libfoo.so.1", PathBuf::from("/usr/x/libfoo.so.1")),
            ("/out/x/libfoo.so.1", outside.join("x/libfoo.so.1")),
        ] {
            let res = with_lib(soname, &real);
            stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
            assert_links_to_real(&dest, &link, &real);
        }
        let through = outside.join("x/libfoo.so.1");
        assert!(
            through.symlink_metadata().is_err(),
            "linked through the link"
        );
    }

    #[test]
    fn a_slash_soname_through_a_host_link_names_the_real_file() {
        // A slash DT_NEEDED that a host link resolves into another directory. The basename
        // value made `lib/libfoo.so -> libfoo.so` point at itself, and the versioned one
        // dangle beside it.
        for (needed, real_name) in [
            ("libfoo.so", "libfoo.so"),
            ("libfoo.so.1", "libfoo.so.1.2.3"),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let dest = tmp.path().join("dest");
            let binary = make_file(&tmp.path().join("src/app"), b"binary");
            // A bare-soname library keeps `src/lib` in the image.
            let bar = make_file(&tmp.path().join("src/lib/libbar.so.1.0"), b"BAR");
            let real = make_file(&tmp.path().join("src/real").join(real_name), b"FOO");
            let lib_dir = bar.parent().unwrap();
            let host_link = lib_dir.join(needed);
            std::os::unix::fs::symlink(Path::new("../real").join(real_name), &host_link).unwrap();
            let soname = host_link.to_str().unwrap();

            let res = Resolution {
                libs: vec![
                    ResolvedLib {
                        soname: "libbar.so.1".into(),
                        path: bar.clone(),
                    },
                    ResolvedLib {
                        soname: soname.into(),
                        // As the resolver records it: the real file, links followed.
                        path: fs::canonicalize(&host_link).unwrap(),
                    },
                ],
                edges: vec![edge(&binary, soname, &real)],
                ..Resolution::default()
            };
            stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();

            assert_links_to_real(&dest, &host_link, &real);
            assert_eq!(
                fs::read_link(under(&dest, &host_link)).unwrap(),
                Path::new("../real").join(real_name),
                "{needed}"
            );
            // The bare soname link is still the real file's basename, beside it.
            assert_eq!(
                fs::read_link(under(&dest, &lib_dir.join("libbar.so.1"))).unwrap(),
                Path::new("libbar.so.1.0")
            );
        }
    }

    #[test]
    fn is_elf_reads_the_magic_and_fails_on_a_missing_file() {
        let tmp = tempfile::tempdir().unwrap();
        let elf = make_file(&tmp.path().join("lib.so"), b"\x7fELF and the rest");
        let data = make_file(&tmp.path().join("app.conf"), b"listen = 8080\n");
        let short = make_file(&tmp.path().join("tiny"), b"\x7fE");
        assert!(is_elf(&elf).unwrap());
        assert!(!is_elf(&data).unwrap());
        assert!(
            !is_elf(&short).unwrap(),
            "a file shorter than the magic is data"
        );
        let err = is_elf(&tmp.path().join("gone")).unwrap_err();
        assert!(format!("{err:#}").contains("gone"), "{err:#}");
    }

    #[test]
    fn strip_skips_a_data_include_and_measures_it_unchanged() {
        // With no ELF in the tree, strip never runs, so this needs no binutils. Before the
        // fix every target went to strip, which fails on a data file.
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        let binary = make_file(&tmp.path().join("src/app"), b"binary");
        let conf = make_file(&tmp.path().join("src/etc/app.conf"), b"listen = 8080\n");
        let res = with_lib("app.conf", &conf);
        let tree = stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();

        let report = strip_and_measure_with(
            &dest,
            &tree,
            &res,
            SizeOptions {
                extra: &[],
                strip: Some("strip"),
                upx: false,
            },
        )
        .unwrap();
        assert!(report.stripped);
        assert_eq!(fs::read(under(&dest, &conf)).unwrap(), b"listen = 8080\n");
        let entry = report
            .entries
            .iter()
            .find(|e| e.path == conf.display().to_string())
            .expect("the data file is still measured");
        assert_eq!((entry.before, entry.after), (14, 14));
    }

    // A fake strip at `dir/strip`: it logs each call's file arguments as one line to
    // `dir/calls`, runs `body`, then shrinks each file to the byte `s`.
    fn fake_strip(dir: &Path, body: &str) -> (String, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let log = dir.join("calls");
        let program = dir.join("strip");
        let script = format!(
            "#!/bin/sh\n[ \"$1\" = --strip-unneeded ] || exit 9\nshift\n\
             echo \"$*\" >> '{}'\n{body}\nfor f; do printf s > \"$f\"; done\n",
            log.display()
        );
        fs::write(&program, script).unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        // Another test thread's fork can still hold our write fd (ETXTBSY). Once one exec
        // works, no writer is left. With no arguments the script exits before it logs.
        while let Err(e) = Command::new(&program).status() {
            assert_eq!(e.kind(), std::io::ErrorKind::ExecutableFileBusy, "{e}");
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        (program.display().to_string(), log)
    }

    fn calls(log: &Path) -> Vec<String> {
        fs::read_to_string(log)
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    // A binary, three ELF libraries (the middle one named `libbad`) and a data include, staged.
    fn strip_fixture(tmp: &Path) -> (PathBuf, StagedTree, Resolution, Vec<PathBuf>) {
        let dest = tmp.join("dest");
        let binary = make_file(&tmp.join("src/app"), b"\x7fELF app");
        let mut res = Resolution::default();
        for (name, bytes) in [
            ("liba.so.1", &b"\x7fELF a"[..]),
            ("libbad.so.1", b"\x7fELF bad"),
            ("libc.so.1", b"\x7fELF c"),
            ("app.conf", b"listen = 8080\n"),
        ] {
            res.libs.push(ResolvedLib {
                soname: name.into(),
                path: make_file(&tmp.join("src/lib").join(name), bytes),
            });
        }
        let tree = stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
        let mut elves = vec![under(&dest, &binary)];
        elves.extend(res.libs[..3].iter().map(|l| under(&dest, &l.path)));
        (dest, tree, res, elves)
    }

    fn joined(paths: &[PathBuf]) -> String {
        let shown: Vec<_> = paths.iter().map(|p| p.display().to_string()).collect();
        shown.join(" ")
    }

    #[test]
    fn strip_runs_once_for_every_elf_target() {
        let tmp = tempfile::tempdir().unwrap();
        let (dest, tree, res, elves) = strip_fixture(tmp.path());
        let (program, log) = fake_strip(tmp.path(), "");

        let report = strip_and_measure_with(
            &dest,
            &tree,
            &res,
            SizeOptions {
                extra: &[],
                strip: Some(&program),
                upx: false,
            },
        )
        .unwrap();

        // One call, every ELF file in target order, and never the data include.
        assert_eq!(calls(&log), [joined(&elves)]);
        let conf = &res.libs[3].path;
        assert_eq!(fs::read(under(&dest, conf)).unwrap(), b"listen = 8080\n");
        // `before` is measured before the strip, `after` after it, in the same order.
        let rows: Vec<_> = report
            .entries
            .iter()
            .map(|e| (e.path.as_str(), e.before, e.after))
            .collect();
        let label = |p: &Path| p.display().to_string();
        let libs: Vec<_> = res.libs.iter().map(|l| label(&l.path)).collect();
        assert_eq!(
            rows,
            [
                (tree.entrypoint.to_str().unwrap(), 8, 1),
                (libs[0].as_str(), 6, 1),
                (libs[1].as_str(), 8, 1),
                (libs[2].as_str(), 6, 1),
                (libs[3].as_str(), 14, 14),
            ]
        );
        assert_eq!((report.total_before, report.total_after), (42, 18));
    }

    #[test]
    fn a_failed_batch_strip_names_the_first_bad_file() {
        let tmp = tempfile::tempdir().unwrap();
        let (dest, tree, res, elves) = strip_fixture(tmp.path());
        let body = "case \"$*\" in *libbad*) echo \"cannot read $*\" >&2; exit 1;; esac";
        let (program, log) = fake_strip(tmp.path(), body);

        let err = strip_and_measure_with(
            &dest,
            &tree,
            &res,
            SizeOptions {
                extra: &[],
                strip: Some(&program),
                upx: false,
            },
        )
        .unwrap_err();

        // The batch, then one call per file in order, stopping at the file that fails.
        assert_eq!(
            calls(&log),
            [
                joined(&elves),
                joined(&elves[..1]),
                joined(&elves[1..2]),
                joined(&elves[2..3]),
            ]
        );
        let bad = elves[2].display();
        assert_eq!(
            format!("{err:#}"),
            format!("{program} failed on {bad}: cannot read {bad}")
        );
    }

    #[test]
    fn a_batch_that_fails_only_as_a_batch_still_packs() {
        let tmp = tempfile::tempdir().unwrap();
        let (dest, tree, res, elves) = strip_fixture(tmp.path());
        let (program, log) = fake_strip(tmp.path(), "[ $# -gt 1 ] && exit 1");

        let report = strip_and_measure_with(
            &dest,
            &tree,
            &res,
            SizeOptions {
                extra: &[],
                strip: Some(&program),
                upx: false,
            },
        )
        .unwrap();

        let mut want = vec![joined(&elves)];
        want.extend(elves.iter().map(|e| joined(std::slice::from_ref(e))));
        assert_eq!(calls(&log), want);
        assert_eq!(report.total_after, 4 + 14);
    }

    #[test]
    fn a_batch_strip_killed_by_a_signal_fails_with_no_rerun() {
        let tmp = tempfile::tempdir().unwrap();
        let (dest, tree, res, elves) = strip_fixture(tmp.path());
        // As a killed GNU strip does, leave a temp file beside the first target.
        let body = "[ $# -gt 1 ] && { echo dying >&2; : > \"${1%/*}/stFAKEtmp\"; kill -9 $$; }";
        let (program, log) = fake_strip(tmp.path(), body);

        let err = strip_and_measure_with(
            &dest,
            &tree,
            &res,
            SizeOptions {
                extra: &[],
                strip: Some(&program),
                upx: false,
            },
        )
        .unwrap_err();

        assert!(elves[0].with_file_name("stFAKEtmp").exists());
        assert_eq!(calls(&log), [joined(&elves)], "no per-file rerun");
        assert_eq!(
            format!("{err:#}"),
            format!(
                "{program} was killed by signal 9 on {} and 3 more: dying",
                elves[0].display()
            )
        );
    }

    #[test]
    fn a_batch_strip_that_exits_137_and_leaves_a_file_fails_with_no_rerun() {
        let tmp = tempfile::tempdir().unwrap();
        let (dest, tree, res, elves) = strip_fixture(tmp.path());
        // A wrapper that maps strip's SIGKILL to 128+9 after strip left its temp file, whose
        // name carries a control byte that must reach the error escaped.
        let body = "[ $# -gt 1 ] && { echo dying >&2; : > \"${1%/*}/$(printf 'st\\033[2Jtmp')\"; exit 137; }";
        let (program, log) = fake_strip(tmp.path(), body);

        let err = strip_and_measure_with(
            &dest,
            &tree,
            &res,
            SizeOptions {
                extra: &[],
                strip: Some(&program),
                upx: false,
            },
        )
        .unwrap_err();

        assert_eq!(calls(&log), [joined(&elves)], "no per-file rerun");
        assert_eq!(
            format!("{err:#}"),
            format!(
                "{program} failed (exit status: 137) on {} and 3 more and left {}/st\\u{{1b}}[2Jtmp behind: dying",
                elves[0].display(),
                elves[0].parent().unwrap().display()
            )
        );
    }

    #[test]
    fn a_file_a_failed_strip_leaves_in_the_second_folder_is_seen_too() {
        let tmp = tempfile::tempdir().unwrap();
        let (_, _, _, elves) = strip_fixture(tmp.path());
        let body = "[ $# -gt 1 ] && { : > \"${2%/*}/stFAKEtmp\"; exit 137; }";
        let (program, log) = fake_strip(tmp.path(), body);
        assert_ne!(elves[0].parent(), elves[1].parent());
        let targets: Vec<&Path> = elves.iter().map(PathBuf::as_path).collect();

        let err = strip_all(&program, &targets, usize::MAX).unwrap_err();

        assert_eq!(calls(&log), [joined(&elves)], "no per-file rerun");
        let left = elves[1].with_file_name("stFAKEtmp");
        let said = format!("and left {} behind", left.display());
        assert!(err.to_string().contains(&said), "{err}");
    }

    #[test]
    fn a_strip_target_in_a_missing_folder_fails_before_strip_runs() {
        let tmp = tempfile::tempdir().unwrap();
        let (program, log) = fake_strip(tmp.path(), "");
        let gone = tmp.path().join("gone");

        let err = strip_all(&program, &[&gone.join("app")], 1).unwrap_err();

        assert_eq!(err.to_string(), format!("listing {}", gone.display()));
        assert_eq!(calls(&log), [] as [String; 0]);
    }

    #[test]
    fn a_missing_strip_is_reported_once_with_the_install_hint() {
        let tmp = tempfile::tempdir().unwrap();
        let (dest, tree, res, _) = strip_fixture(tmp.path());
        let program = tmp.path().join("no-such-strip").display().to_string();

        let err = strip_and_measure_with(
            &dest,
            &tree,
            &res,
            SizeOptions {
                extra: &[],
                strip: Some(&program),
                upx: false,
            },
        )
        .unwrap_err();

        let err = format!("{err:#}");
        let hint = format!("running {program} (install binutils?)");
        assert!(err.starts_with(&hint), "{err}");
        assert_eq!(err.matches(&hint).count(), 1, "{err}");
    }

    // TASK-692. The environment cannot grow here without a race, so an argument list over the
    // kernel's highest limit (6 MiB) gives the same E2BIG.
    #[test]
    fn a_strip_too_large_to_start_blames_the_environment_and_gives_no_install_hint() {
        let tmp = tempfile::tempdir().unwrap();
        let (program, log) = fake_strip(tmp.path(), "");
        // One long argument, well under the limit for one, many times.
        let target = tmp.path().join("x".repeat(4000));
        let paths = vec![target.as_path(); 2000];

        let err = strip_all(&program, &paths, usize::MAX).unwrap_err();

        let err = format!("{err:#}");
        let rest = err
            .strip_prefix(&format!("running {program} ("))
            .expect(&err);
        let (why, cause) = rest.split_once("): ").expect(&err);
        assert!(why.contains("the environment is too large"), "{why}");
        assert!(!why.contains("install"), "{why}");
        assert!(cause.contains("os error 7"), "{cause}");
        assert_eq!(calls(&log), [] as [String; 0]);
    }

    #[test]
    fn a_long_target_list_is_split_by_argument_size() {
        let tmp = tempfile::tempdir().unwrap();
        let (_, _, _, elves) = strip_fixture(tmp.path());
        let (program, log) = fake_strip(tmp.path(), "");
        let paths: Vec<&Path> = elves.iter().map(PathBuf::as_path).collect();
        let cost = |p: &PathBuf| p.as_os_str().len() + 1 + std::mem::size_of::<usize>();

        // Room for two of these paths a call, never three. A path over the budget goes alone.
        let budget = 2 * elves.iter().map(cost).max().unwrap();
        assert!(elves.iter().map(cost).min().unwrap() * 3 > budget);
        strip_all(&program, &paths, budget).unwrap();
        strip_all(&program, &paths[..1], 1).unwrap();

        assert_eq!(
            calls(&log),
            [
                joined(&elves[..2]),
                joined(&elves[2..]),
                joined(&elves[..1])
            ]
        );
    }

    #[test]
    fn an_absolute_staged_link_keeps_every_write_inside_the_root() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        let binary = make_file(&tmp.path().join("src/app"), b"binary");
        let real = make_file(&tmp.path().join("src/lib/libfoo.so.1.2.3"), b"FOO");
        // A directory the library's image path passes through is a link to a HOST path, as
        // an `--add-file` or `--symlinks preserve` link staged earlier in the pack can be.
        let src_dir = real.parent().unwrap().parent().unwrap();
        let link = under(&dest, src_dir);
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&outside, &link).unwrap();

        let res = with_lib("libfoo.so.1", &real);
        let tree = stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
        let report = strip_and_measure_with(
            &dest,
            &tree,
            &res,
            SizeOptions {
                extra: &[],
                strip: None,
                upx: false,
            },
        )
        .unwrap();

        // In the image, the link names `outside` under the root, so the library lands there.
        let staged = under(&dest, &outside).join("lib/libfoo.so.1.2.3");
        assert_eq!(fs::read(&staged).unwrap(), b"FOO");
        assert_eq!(
            fs::read_link(staged.with_file_name("libfoo.so.1")).unwrap(),
            Path::new("libfoo.so.1.2.3")
        );
        // Measured where it landed, labelled by the library's own path.
        let entry = report
            .entries
            .iter()
            .find(|e| e.after == 3)
            .expect("the library entry");
        assert_eq!(
            entry.path,
            real.display().to_string(),
            "{:?}",
            report.entries
        );
        assert_eq!(
            fs::read_dir(&outside).unwrap().count(),
            0,
            "wrote through the link"
        );
    }

    #[test]
    fn generated_files_never_go_through_a_staged_link() {
        let (tmp, res, dest) = nss_fixture();
        let outside = tmp.path().join("outside");
        fs::create_dir_all(outside.join("etc")).unwrap();
        fs::write(outside.join("passwd"), b"HOST").unwrap();
        fs::create_dir_all(&dest).unwrap();
        // `/etc` is an absolute link to a host directory, and `/etc/passwd` is a link
        // to a host file once `/etc` is read in the image.
        std::os::unix::fs::symlink(outside.join("etc"), dest.join("etc")).unwrap();
        let etc = under(&dest, &outside.join("etc"));
        fs::create_dir_all(&etc).unwrap();
        std::os::unix::fs::symlink(outside.join("passwd"), etc.join("passwd")).unwrap();

        stage_default_includes(&res, &dest, &NssSelection::default()).unwrap();
        generate_ld_cache(&dest, &res).unwrap();

        assert!(etc.join("nsswitch.conf").is_file());
        assert!(etc.join("ld.so.conf").is_file());
        // The link at the final name was replaced, not written through.
        assert!(etc.join("passwd").symlink_metadata().unwrap().is_file());
        assert_eq!(fs::read(outside.join("passwd")).unwrap(), b"HOST");
        assert_eq!(
            fs::read_dir(outside.join("etc")).unwrap().count(),
            0,
            "wrote through the link"
        );
    }

    #[test]
    fn binary_is_staged_as_the_entrypoint() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        let binary = make_file(&tmp.path().join("opt/tool/run"), b"binary");

        let res = Resolution::default();
        let tree = stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();

        assert_eq!(tree.entrypoint, binary);
        assert!(under(&dest, &binary).exists(), "binary must be staged");
    }

    #[test]
    fn unresolved_dependencies_refuse_to_stage() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        let binary = make_file(&tmp.path().join("app"), b"binary");

        let res = Resolution {
            missing: vec!["libmissing.so".into()],
            ..Resolution::default()
        };
        let err = stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap_err();
        assert!(err.to_string().contains("libmissing.so"));
    }

    #[test]
    fn default_includes_stage_nsswitch_nss_and_passwd() {
        let tmp = tempfile::tempdir().unwrap();
        let libdir = tmp.path().join("usr/lib/x86_64-linux-gnu");
        let dest = tmp.path().join("dest");
        // libc and its version-matched NSS modules share a directory.
        let libc = make_file(&libdir.join("libc.so.6"), &tiny_so(62));
        for m in ["libnss_files.so.2", "libnss_dns.so.2", "libresolv.so.2"] {
            make_file(&libdir.join(m), &tiny_so(62));
        }

        let res = Resolution {
            libs: vec![ResolvedLib {
                soname: "libc.so.6".into(),
                path: libc,
            }],
            ..Resolution::default()
        };
        let report = stage_default_includes(&res, &dest, &NssSelection::default()).unwrap();

        // Minimal nsswitch avoids systemd NSS modules: files + dns only.
        let nsswitch = std::fs::read_to_string(dest.join("etc/nsswitch.conf")).unwrap();
        assert!(nsswitch.contains("files dns"), "want files+dns: {nsswitch}");
        assert!(
            !nsswitch.contains("mymachines"),
            "must avoid systemd NSS: {nsswitch}"
        );
        // NSS modules mirror their real (temp) source dir, so compute from that.
        let dir = res.libs[0].path.parent().unwrap();
        assert!(under(&dest, &dir.join("libnss_dns.so.2")).exists());
        assert!(under(&dest, &dir.join("libresolv.so.2")).exists());
        // passwd: files needs a passwd database, or startup getpwuid() gets null.
        let passwd = std::fs::read_to_string(dest.join("etc/passwd")).unwrap();
        assert!(passwd.contains("root:x:0:0"), "{passwd}");
        assert!(dest.join("etc/group").exists());
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    }

    // F1: an NSS module's name is fixed, but the file at it can be a link to any host file.
    // Each module that is not a shared object of libc's class and machine refuses the pack,
    // and nothing of it reaches the image.
    #[test]
    fn an_nss_module_that_glibc_cannot_load_refuses_the_pack() {
        type Plant = fn(&Path, &Path);
        let secret = b"{\"auths\":{\"registry\":{\"auth\":\"SECRET\"}}}";
        let cases: [(&str, Plant, &str); 6] = [
            (
                "a link to a host secret",
                |module, outside| {
                    std::os::unix::fs::symlink(outside.join("config.json"), module).unwrap();
                },
                "that file is not an ELF",
            ),
            (
                "a FIFO",
                |module, _| {
                    rustix::fs::mknodat(
                        rustix::fs::CWD,
                        module,
                        rustix::fs::FileType::Fifo,
                        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
                        0,
                    )
                    .unwrap();
                },
                "that is not a regular file",
            ),
            (
                "a directory",
                |module, _| fs::create_dir(module).unwrap(),
                "that is not a regular file",
            ),
            (
                "an executable",
                |module, _| fs::write(module, tiny_elf(None)).unwrap(),
                "that file is an executable (ET_EXEC), not a shared object",
            ),
            (
                "a shared object for another machine",
                |module, _| fs::write(module, tiny_so(183)).unwrap(),
                "built for another ELF class or machine than libc",
            ),
            (
                "a truncated ELF",
                |module, _| fs::write(module, b"\x7fELF\x02\x01").unwrap(),
                "that file cannot be parsed as an ELF",
            ),
        ];
        for (what, plant, want) in cases {
            let (tmp, res, dest) = nss_fixture();
            let outside = tmp.path().join("outside");
            fs::create_dir_all(&outside).unwrap();
            fs::write(outside.join("config.json"), secret).unwrap();
            let module = res.libs[0].path.parent().unwrap().join("libnss_dns.so.2");
            fs::remove_file(&module).unwrap();
            plant(&module, &outside);

            let err = stage_default_includes(&res, &dest, &NssSelection::default())
                .expect_err(what)
                .to_string();
            assert!(err.contains("`libnss_dns.so.2`"), "{what}: {err}");
            assert!(err.contains(want), "{what}: {err}");
            assert!(!under(&dest, &module).exists(), "{what}: staged");
            let staged = walk_files(&dest);
            assert!(
                staged.iter().all(|f| fs::read(f).unwrap() != secret),
                "{what}: the secret shipped"
            );
        }
    }

    // Every regular file under `root`, links not followed.
    fn walk_files(root: &Path) -> Vec<PathBuf> {
        let mut files = Vec::new();
        let mut todo = vec![root.to_path_buf()];
        while let Some(dir) = todo.pop() {
            for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
                let kind = entry.file_type().unwrap();
                match (kind.is_dir(), kind.is_file()) {
                    (true, _) => todo.push(entry.path()),
                    (_, true) => files.push(entry.path()),
                    _ => {}
                }
            }
        }
        files
    }

    // F4: the host's ldconfig makes a link named for a library's DT_SONAME. With `..` in it,
    // glibc 2.39's ldconfig put that link at the root of the image (and an older one may walk
    // out of it). The soname is refused before ldconfig runs, so no link is made.
    #[test]
    fn a_soname_with_a_dotdot_part_is_refused_before_ldconfig_runs() {
        use crate::ldcache::tests::tiny_dso_bytes;
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        let lib = "/usr/lib/libfoo.so.1.0";
        let res = Resolution {
            libs: vec![ResolvedLib {
                soname: "libfoo.so.1".into(),
                path: PathBuf::from(lib),
            }],
            ..Default::default()
        };
        for soname in [&b"../../../ESCAPED.so"[..], b"..", b"sub/../../\x1b[2Jx.so"] {
            let _ = fs::remove_dir_all(&dest);
            make_file(
                &under(&dest, Path::new(lib)),
                &tiny_dso_bytes(62, Some(soname)),
            );
            let err = format!("{:#}", generate_ld_cache(&dest, &res).unwrap_err());
            assert!(
                err.contains("/usr/lib/libfoo.so.1.0 has the soname"),
                "{err}"
            );
            assert!(!err.contains('\x1b'), "{err}");
            assert!(fs::symlink_metadata(dest.join("ESCAPED.so")).is_err());
        }
        // A soname with no NUL before the end of the file, which ldconfig reads to the end.
        let _ = fs::remove_dir_all(&dest);
        let whole = tiny_dso_bytes(62, Some(b"../../ESCAPED.so"));
        make_file(&under(&dest, Path::new(lib)), &whole[..whole.len() - 1]);
        let err = format!("{:#}", generate_ld_cache(&dest, &res).unwrap_err());
        assert!(err.contains("has the soname ../../ESCAPED.so,"), "{err}");
        // A long soname shows only its first SONAME_SHOWN_MAX bytes, then what was cut.
        let _ = fs::remove_dir_all(&dest);
        let long = [&b"../"[..], &b"a".repeat(100_000)].concat();
        let whole = tiny_dso_bytes(62, Some(&long));
        make_file(&under(&dest, Path::new(lib)), &whole[..whole.len() - 1]);
        let err = format!("{:#}", generate_ld_cache(&dest, &res).unwrap_err());
        let shown = format!(
            "has the soname ../{}…(+{} bytes), and",
            "a".repeat(SONAME_SHOWN_MAX - 3),
            long.len() - SONAME_SHOWN_MAX
        );
        assert!(err.contains(&shown), "{err}");
        assert!(err.len() < 1024, "{err}");
        // A plain soname, and one that holds `/` but no `..`, still build the cache.
        for soname in [&b"libfoo.so.1"[..], b"/opt/lib/libfoo.so.1"] {
            let _ = fs::remove_dir_all(&dest);
            make_file(
                &under(&dest, Path::new(lib)),
                &tiny_dso_bytes(62, Some(soname)),
            );
            refuse_climbing_sonames(&dest).unwrap();
        }
    }

    // TASK-605: a file with more DT_SONAME entries than the soname check holds is refused, by
    // its path in the image, with what to do.
    #[test]
    fn a_library_with_too_many_sonames_is_refused_before_ldconfig_runs() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        let lib = "/usr/lib/libfoo.so.1.0";
        let res = Resolution {
            libs: vec![ResolvedLib {
                soname: "libfoo.so.1".into(),
                path: PathBuf::from(lib),
            }],
            ..Default::default()
        };
        let sonames = std::iter::repeat_n((14, 0), (1 << 16) + 1); // DT_SONAME
        let bytes = crate::test_support::dso_bytes(62, sonames, b"libfoo.so.1\0".to_vec());
        make_file(&under(&dest, Path::new(lib)), &bytes);
        let err = format!("{:#}", generate_ld_cache(&dest, &res).unwrap_err());
        assert_eq!(
            err,
            "/usr/lib/libfoo.so.1.0 has more than 65536 DT_SONAME entries to check, where a \
             library has one DT_SONAME entry. Refusing it as a crafted file. Leave the file out \
             of the image."
        );
    }

    // A file this user may not read is skipped, as in 2.6.1: ldconfig, run as the same user,
    // cannot read it either. Its soname would fail the check if the file were read.
    #[test]
    fn a_staged_file_this_user_may_not_read_is_skipped_as_ldconfig_skips_it() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("lib/libx.so");
        let bytes = crate::ldcache::tests::tiny_dso_bytes(62, Some(b"../../ESCAPED.so"));
        make_file(&file, &bytes);
        assert!(
            refuse_climbing_sonames(tmp.path()).is_err(),
            "readable, it is refused"
        );
        fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
        let unreadable = fs::File::open(&file).is_err().then_some(());
        let result = refuse_climbing_sonames(tmp.path());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        required!(unreadable, "cannot make it unreadable (running as root?)");
        result.unwrap();
    }

    // F65: a soname link that cannot be made names the soname and the path on the way, and both
    // come from the soname, so its control characters are escaped.
    #[test]
    fn a_failed_soname_link_escapes_its_path() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        let binary = make_file(&tmp.path().join("app"), b"binary");
        let real = make_file(&tmp.path().join("libx.so.1.0"), b"X");
        // A file sits where the soname needs a directory.
        let gap = "gap\x1b[2J";
        make_file(&under(&dest, &tmp.path().join(gap)), b"");
        let res = with_lib(&format!("{gap}/libx.so.1"), &real);
        let err = stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap_err();
        let err = format!("{err:#}");
        assert!(err.contains("soname gap"), "{err}");
        assert!(!err.contains('\x1b'), "{err}");
    }

    // Only glibc's own `libc.so.6` names the NSS directory. A library whose name merely starts
    // `libc.so` is any file a search path reached, and the modules beside it are not staged.
    #[test]
    fn a_library_named_like_libc_gives_no_nss_directory() {
        let (_tmp, mut res, dest) = nss_fixture();
        res.libs[0].soname = "libc.so.evil".into();
        let report = stage_default_includes(&res, &dest, &NssSelection::default()).unwrap();
        let dir = res.libs[0].path.parent().unwrap();
        assert!(!under(&dest, &dir.join("libnss_dns.so.2")).exists());
        assert!(
            report.warnings.iter().any(|w| w.contains("links no libc")),
            "{:?}",
            report.warnings
        );
    }

    // TASK-405. An NSS module that is also a library of the binary (libresolv here) is
    // staged to the same image path as the library, so it copies from the same pin: a
    // same-type file swapped in at the path afterwards does not replace the pinned copy.
    #[test]
    fn an_nss_module_the_resolver_pinned_stages_what_it_read() {
        use crate::resolver::LinkInfoSource;
        let (_tmp, mut res, dest) = nss_fixture();
        let dir = res.libs[0].path.parent().unwrap().to_path_buf();
        let resolv = std::fs::canonicalize(dir.join("libresolv.so.2")).unwrap();
        let original = fs::read(&resolv).unwrap();
        let (info, pin) = crate::resolver::GoblinSource.read_pinned(&resolv).unwrap();
        assert!(pin.is_some(), "a regular file is held open");
        res.elf_types.insert(resolv.clone(), info.unwrap().e_type);
        res.pins.insert(resolv.clone(), pin);
        let mut swapped = original.clone();
        swapped.push(0);
        fs::remove_file(&resolv).unwrap();
        fs::write(&resolv, &swapped).unwrap();
        stage_default_includes(&res, &dest, &NssSelection::default()).unwrap();
        assert_eq!(
            fs::read(under(&dest, &dir.join("libresolv.so.2"))).unwrap(),
            original
        );
    }

    // TASK-574. The same held module truncated in place after its check: the write reaches the
    // pin, so its copy is refused by the stamp of the resolver's read.
    #[test]
    fn an_nss_module_the_resolver_pinned_truncated_after_its_check_is_refused() {
        use crate::resolver::LinkInfoSource;
        fn truncate(real: &Path) {
            if real.file_name() == Some("libresolv.so.2".as_ref()) {
                let file = fs::OpenOptions::new().write(true).open(real).unwrap();
                file.set_len(16).unwrap();
            }
        }
        let (_tmp, mut res, dest) = nss_fixture();
        let dir = res.libs[0].path.parent().unwrap().to_path_buf();
        let resolv = std::fs::canonicalize(dir.join("libresolv.so.2")).unwrap();
        let (info, pin) = crate::resolver::GoblinSource.read_pinned(&resolv).unwrap();
        assert!(pin.is_some(), "a regular file is held open");
        res.elf_types.insert(resolv.clone(), info.unwrap().e_type);
        res.pins.insert(resolv.clone(), pin);
        let mut hooks = NssHooks {
            after_walk: |_: &Path| {},
            after_check: truncate,
        };
        let result = stage_default_includes_with(&res, &dest, NssSelection::default(), &mut hooks);
        let msg = format!("{:#}", result.unwrap_err());
        assert!(
            msg.contains("changed in place since scratchsmith read it")
                && msg.contains("bytes read")
                && msg.contains(&resolv.display().to_string()),
            "{msg}"
        );
        let staged = under(&dest, &dir.join("libresolv.so.2"));
        assert!(!staged.exists(), "the refused copy stays");
        let left: Vec<_> = fs::read_dir(staged.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .filter(|name| name.to_string_lossy().starts_with(".scratchsmith-"))
            .collect();
        assert!(left.is_empty(), "{left:?} stays");
    }

    // TASK-410, TASK-562. An NSS module the binary does not link copies from the file its check
    // read, never from its path again: a same-type file swapped in between does not ship.
    #[test]
    fn an_unlinked_nss_module_swapped_after_its_check_stages_what_it_checked() {
        fn swap(real: &Path) {
            let mut bytes = fs::read(real).unwrap();
            bytes.push(0);
            fs::remove_file(real).unwrap();
            fs::write(real, bytes).unwrap();
        }
        let (_tmp, res, dest) = nss_fixture();
        let mut hooks = NssHooks {
            after_walk: |_: &Path| {},
            after_check: swap,
        };
        let result = stage_default_includes_with(&res, &dest, NssSelection::default(), &mut hooks);
        result.unwrap();
        let dir = res.libs[0].path.parent().unwrap();
        assert_eq!(
            fs::read(under(&dest, &dir.join("libnss_files.so.2"))).unwrap(),
            tiny_so(62)
        );
        // The swap ran, so the check above is not vacuous.
        let mut swapped = tiny_so(62);
        swapped.push(0);
        assert_eq!(fs::read(dir.join("libnss_files.so.2")).unwrap(), swapped);
    }

    // A module changed in place after its check reaches the copy through the same open file,
    // so the copy is still compared with the bytes checked, and refused (TASK-410).
    #[test]
    fn an_unlinked_nss_module_written_in_place_after_its_check_is_refused() {
        fn write_in_place(real: &Path) {
            let mut bytes = fs::read(real).unwrap();
            bytes.push(0);
            fs::write(real, bytes).unwrap();
        }
        let (_tmp, res, dest) = nss_fixture();
        let mut hooks = NssHooks {
            after_walk: |_: &Path| {},
            after_check: write_in_place,
        };
        let result = stage_default_includes_with(&res, &dest, NssSelection::default(), &mut hooks);
        let msg = format!("{:#}", result.unwrap_err());
        assert!(
            msg.contains("changed while scratchsmith packed it"),
            "{msg}"
        );
        let dir = res.libs[0].path.parent().unwrap();
        assert!(!under(&dest, &dir.join("libnss_files.so.2")).exists());
    }

    // TASK-562. Under --sysroot, the modules' directory swapped for a link to a host directory
    // after the walk in the root: the open stays in the root, through openat2 and its fallback
    // walk, so no host module is read or shipped.
    #[test]
    fn an_nss_dir_swapped_for_a_host_link_after_the_walk_reads_no_host_byte() {
        // `<base>/root/usr/lib/x86_64-linux-gnu` becomes a link to `<base>/host`, once.
        fn swap(real: &Path) {
            let dir = real.parent().unwrap();
            if dir.symlink_metadata().unwrap().is_symlink() {
                return;
            }
            let base = dir.ancestors().nth(4).unwrap();
            crate::resolver::tests::swap_dir(dir, &base.join("host"));
        }
        for walk in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let base = fs::canonicalize(tmp.path()).unwrap();
            let libdir = base.join("root/usr/lib/x86_64-linux-gnu");
            let mut secret = tiny_so(62);
            secret.extend(b"HOST SECRET");
            for m in ["libnss_files.so.2", "libnss_dns.so.2", "libresolv.so.2"] {
                make_file(&libdir.join(m), &tiny_so(62));
                make_file(&base.join("host").join(m), &secret);
            }
            let res = Resolution {
                sysroot: crate::resolver::Root::new(base.join("root")),
                libs: vec![ResolvedLib {
                    soname: "libc.so.6".into(),
                    path: make_file(&libdir.join("libc.so.6"), &tiny_so(62)),
                }],
                ..Default::default()
            };
            let dest = base.join("dest");
            crate::resolver::FORCE_WALK.with(|force| force.set(walk));
            let mut hooks = NssHooks {
                after_walk: swap,
                after_check: |_: &Path| {},
            };
            let result =
                stage_default_includes_with(&res, &dest, NssSelection::default(), &mut hooks);
            crate::resolver::FORCE_WALK.with(|force| force.set(false));
            assert!(
                walk_files(&dest)
                    .iter()
                    .all(|f| fs::read(f).unwrap() != secret),
                "walk: {walk}: a host module shipped: {result:?}"
            );
            // The walk found the module, so its absence at the open is the root changing.
            let msg = format!("{:#}", result.expect_err("the root changed mid-pack"));
            let module = base.join("root/usr/lib/x86_64-linux-gnu/libnss_files.so.2");
            let want = format!(
                "{} changed while scratchsmith packed it: it was there when its links were \
                 walked, and not when it was opened",
                module.display()
            );
            assert!(msg.starts_with(&want), "walk: {walk}: {msg}");
        }
    }

    // A sysroot that holds only the loader, and a binary outside it whose `$ORIGIN/lib` holds only
    // libc.so.6: libc is a host path outside the root, and its missing modules warn, as before.
    #[test]
    fn missing_nss_modules_beside_a_libc_outside_the_sysroot_warn() {
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let root = base.join("root");
        let loader = make_file(&root.join("lib64/ld-linux-x86-64.so.2"), &tiny_so(62));
        let libc = make_file(&base.join("app/lib/libc.so.6"), &tiny_so(62));
        let res = Resolution {
            sysroot: crate::resolver::Root::new(root),
            interpreter: Some(crate::resolver::ResolvedInterp {
                image_path: PathBuf::from("/lib64/ld-linux-x86-64.so.2"),
                source: loader,
            }),
            libs: vec![ResolvedLib {
                soname: "libc.so.6".into(),
                path: libc,
            }],
            ..Default::default()
        };
        let report = stage_default_includes(&res, &base.join("dest"), &NssSelection::default())
            .expect("a missing module only warns");
        for name in ["libnss_files.so.2", "libnss_dns.so.2"] {
            let want = format!("NSS module not found: {name}");
            assert!(report.warnings.contains(&want), "{:?}", report.warnings);
        }
    }

    // A module that is a link to glibc's own module elsewhere still stages, from its real path.
    #[test]
    fn an_nss_module_link_to_a_shared_object_stages() {
        let (tmp, res, dest) = nss_fixture();
        let real = make_file(&tmp.path().join("opt/glibc/libnss_dns.so.2"), &tiny_so(62));
        let module = res.libs[0].path.parent().unwrap().join("libnss_dns.so.2");
        fs::remove_file(&module).unwrap();
        std::os::unix::fs::symlink(&real, &module).unwrap();
        let report = stage_default_includes(&res, &dest, &NssSelection::default()).unwrap();
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(fs::read(under(&dest, &module)).unwrap(), tiny_so(62));
    }

    #[test]
    fn missing_nss_modules_warn_but_do_not_fail() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        // libc with no NSS modules beside it.
        let libc = make_file(&tmp.path().join("usr/lib/libc.so.6"), &tiny_so(62));

        let res = Resolution {
            libs: vec![ResolvedLib {
                soname: "libc.so.6".into(),
                path: libc,
            }],
            ..Resolution::default()
        };
        let report = stage_default_includes(&res, &dest, &NssSelection::default()).unwrap();

        // nsswitch/passwd are always written; absent NSS modules become warnings.
        assert!(dest.join("etc/nsswitch.conf").exists());
        assert!(dest.join("etc/passwd").exists());
        assert!(report.warnings.iter().any(|w| w.contains("libnss_files")));
    }

    // Build a resolution whose libc sits beside the three NSS modules, staged under a
    // fresh temp dir. Returns (tempdir, resolution, dest) for a `--nss` staging test.
    fn nss_fixture() -> (tempfile::TempDir, Resolution, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let libdir = tmp.path().join("usr/lib/x86_64-linux-gnu");
        let dest = tmp.path().join("dest");
        let libc = make_file(&libdir.join("libc.so.6"), &tiny_so(62));
        for m in ["libnss_files.so.2", "libnss_dns.so.2", "libresolv.so.2"] {
            make_file(&libdir.join(m), &tiny_so(62));
        }
        let res = Resolution {
            libs: vec![ResolvedLib {
                soname: "libc.so.6".into(),
                path: libc,
            }],
            ..Resolution::default()
        };
        (tmp, res, dest)
    }

    #[test]
    fn nss_files_only_drops_dns_module_and_resolv() {
        let (_tmp, res, dest) = nss_fixture();
        let sel = NssSelection {
            files: true,
            dns: false,
        };
        stage_default_includes(&res, &dest, &sel).unwrap();

        let nsswitch = std::fs::read_to_string(dest.join("etc/nsswitch.conf")).unwrap();
        assert!(nsswitch.contains("hosts:          files\n"), "{nsswitch}");
        assert!(!nsswitch.contains("dns"), "dns must be gone: {nsswitch}");
        let dir = res.libs[0].path.parent().unwrap();
        assert!(under(&dest, &dir.join("libnss_files.so.2")).exists());
        assert!(!under(&dest, &dir.join("libnss_dns.so.2")).exists());
        assert!(!under(&dest, &dir.join("libresolv.so.2")).exists());
    }

    #[test]
    fn nss_none_writes_no_nsswitch_and_no_modules() {
        let (_tmp, res, dest) = nss_fixture();
        stage_default_includes(&res, &dest, &NssSelection::NONE).unwrap();

        assert!(!dest.join("etc/nsswitch.conf").exists());
        let dir = res.libs[0].path.parent().unwrap();
        assert!(!under(&dest, &dir.join("libnss_files.so.2")).exists());
        // Without libnss_files, glibc cannot read passwd/group, so they are not shipped.
        assert!(!dest.join("etc/passwd").exists());
        assert!(!dest.join("etc/group").exists());
    }

    #[test]
    fn nss_dns_only_omits_file_databases() {
        let (_tmp, res, dest) = nss_fixture();
        let sel = NssSelection {
            files: false,
            dns: true,
        };
        stage_default_includes(&res, &dest, &sel).unwrap();

        let nsswitch = std::fs::read_to_string(dest.join("etc/nsswitch.conf")).unwrap();
        assert!(nsswitch.contains("hosts:          dns\n"), "{nsswitch}");
        assert!(!nsswitch.contains("passwd:"), "file dbs gone: {nsswitch}");
        let dir = res.libs[0].path.parent().unwrap();
        assert!(under(&dest, &dir.join("libnss_dns.so.2")).exists());
        assert!(under(&dest, &dir.join("libresolv.so.2")).exists());
        assert!(!under(&dest, &dir.join("libnss_files.so.2")).exists());
        // dns-only drops the file databases, so the unreadable passwd/group are not shipped.
        assert!(!dest.join("etc/passwd").exists());
    }

    #[test]
    fn nss_from_modules_maps_values_and_rejects_none_mix() {
        assert_eq!(
            NssSelection::from_modules(&[]).unwrap(),
            NssSelection::default()
        );
        assert_eq!(
            NssSelection::from_modules(&[NssModule::None]).unwrap(),
            NssSelection::NONE
        );
        assert_eq!(
            NssSelection::from_modules(&[NssModule::Files]).unwrap(),
            NssSelection {
                files: true,
                dns: false
            }
        );
        let err = NssSelection::from_modules(&[NssModule::None, NssModule::Files]).unwrap_err();
        assert!(err.to_string().contains("cannot be combined"), "{err}");
    }

    #[test]
    fn size_report_escapes_a_line_breaking_path() {
        // The file name is the DT_NEEDED soname, a raw string out of the packed binary.
        for stripped in [true, false] {
            let report = SizeReport {
                entries: vec![SizeEntry {
                    path: "/lib/x.so\nerror: forged\x1b[2J".into(),
                    before: 100,
                    after: 40,
                }],
                total_before: 100,
                total_after: 40,
                stripped,
                upx: false,
            };
            let text = report.to_string();
            assert!(!text.contains('\x1b'), "{text:?}");
            assert!(text.contains("x.so\\nerror: forged"), "{text}");
        }
    }

    #[test]
    fn size_report_renders_entries_stripped_and_plain() {
        let stripped = SizeReport {
            entries: vec![SizeEntry {
                path: "/lib/x.so".into(),
                before: 100,
                after: 40,
            }],
            total_before: 100,
            total_after: 40,
            stripped: true,
            upx: false,
        };
        let text = stripped.to_string();
        assert!(text.contains("100"), "before size missing: {text}");
        assert!(text.contains("/lib/x.so"), "path missing: {text}");
        assert!(text.contains("saved"), "savings summary missing: {text}");

        let plain = SizeReport {
            entries: vec![SizeEntry {
                path: "/lib/x.so".into(),
                before: 40,
                after: 40,
            }],
            total_before: 40,
            total_after: 40,
            stripped: false,
            upx: false,
        };
        assert!(plain.to_string().contains("/lib/x.so"));

        // UPX (even without strip) shows the before -> after delta and a savings total.
        let compressed = SizeReport {
            entries: vec![SizeEntry {
                path: "/app".into(),
                before: 200,
                after: 80,
            }],
            total_before: 200,
            total_after: 80,
            stripped: false,
            upx: true,
        };
        let text = compressed.to_string();
        assert!(text.contains("200"), "before size missing: {text}");
        assert!(
            text.contains("saved"),
            "upx savings summary missing: {text}"
        );
    }

    #[test]
    fn add_file_spec_parses_both_forms() {
        let relocated = AddFile::parse("./app.conf:/etc/app.conf").unwrap();
        assert_eq!(relocated.src, PathBuf::from("./app.conf"));
        assert_eq!(relocated.dst, PathBuf::from("/etc/app.conf"));

        // Bare SRC mirrors the host path, so /etc/motd lands at /etc/motd.
        let mirrored = AddFile::parse("/etc/motd").unwrap();
        assert_eq!(mirrored.src, PathBuf::from("/etc/motd"));
        assert_eq!(mirrored.dst, PathBuf::from("/etc/motd"));

        // The split is on the LAST colon, so a colon in the source survives.
        let odd = AddFile::parse("./od:d.conf:/etc/app.conf").unwrap();
        assert_eq!(odd.src, PathBuf::from("./od:d.conf"));
        assert_eq!(odd.dst, PathBuf::from("/etc/app.conf"));
    }

    #[test]
    fn add_file_spec_rejects_bad_destinations() {
        // A relative image path would land somewhere the caller never named.
        let err = AddFile::parse("./app.conf:etc/app.conf")
            .unwrap_err()
            .to_string();
        assert!(err.contains("must be absolute"), "{err}");

        // A bare relative SRC is the same mistake: it is its own destination.
        assert!(AddFile::parse("./app.conf").is_err());

        // A colon inside a BARE src splits the spec in a way the user never meant, so the
        // error names both halves rather than only complaining about the image path.
        let err = AddFile::parse("/etc/my:file").unwrap_err().to_string();
        assert!(err.contains("read '/etc/my' as the source"), "{err}");
        assert!(err.contains("'file' as the image path"), "{err}");

        // `..` would escape the staging root once joined under it.
        let err = AddFile::parse("./app.conf:/etc/../../outside")
            .unwrap_err()
            .to_string();
        assert!(err.contains(".."), "{err}");

        assert!(AddFile::parse(":/etc/app.conf").is_err());
        assert!(AddFile::parse("./app.conf:").is_err());
    }

    #[test]
    fn add_file_copies_sources_and_creates_parents() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        let src = make_file(&tmp.path().join("src/app.conf"), b"tuning");

        let files = vec![AddFile {
            src: src.clone(),
            dst: PathBuf::from("/etc/app/deep/app.conf"),
        }];
        stage_added_files(&dest, &files, SymlinkMode::CopyAll).unwrap();

        let landed = dest.join("etc/app/deep/app.conf");
        assert_eq!(fs::read(&landed).unwrap(), b"tuning");
    }

    // A symlinked source plus a staged target, so every mode has both a safe and an unsafe
    // case to answer. `safe.conf` is in the image; `gone.conf` never is.
    fn symlink_fixture() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        make_file(&dest.join("etc/safe.conf"), b"already staged");
        make_file(&tmp.path().join("src/real.conf"), b"content");
        std::os::unix::fs::symlink("/etc/safe.conf", tmp.path().join("src/to-safe")).unwrap();
        std::os::unix::fs::symlink("/etc/gone.conf", tmp.path().join("src/to-gone")).unwrap();
        (tmp, dest)
    }

    fn add_link(dest: &Path, src: PathBuf, at: &str, mode: SymlinkMode) -> Result<Vec<String>> {
        stage_added_files(
            dest,
            &[AddFile {
                src,
                dst: PathBuf::from(at),
            }],
            mode,
        )
    }

    #[test]
    fn copy_all_keeps_flattening_a_symlinked_source() {
        // The default must behave exactly as every release before this one did. The link has
        // to name a HOST path here, because copy-all follows it on the host.
        let (tmp, dest) = symlink_fixture();
        std::os::unix::fs::symlink(
            tmp.path().join("src/real.conf"),
            tmp.path().join("src/to-real"),
        )
        .unwrap();
        let warnings = add_link(
            &dest,
            tmp.path().join("src/to-real"),
            "/etc/app.conf",
            SymlinkMode::CopyAll,
        )
        .unwrap();
        assert_eq!(warnings, [] as [String; 0]);
        let landed = dest.join("etc/app.conf");
        assert!(!landed.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(fs::read(&landed).unwrap(), b"content");
    }

    #[test]
    fn copy_all_still_fails_loudly_on_a_link_the_host_cannot_follow() {
        // /etc/safe.conf exists in the IMAGE, not on the host, so following it is impossible.
        // That is an error rather than a silent empty file.
        let (tmp, dest) = symlink_fixture();
        let err = add_link(
            &dest,
            tmp.path().join("src/to-safe"),
            "/etc/app.conf",
            SymlinkMode::CopyAll,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("cannot read"), "{err}");
    }

    // TASK-587: the tree names the path the user gave, as the image sees it, and says whether
    // it is a link there. `pack` warns from it.
    #[test]
    fn the_tree_names_a_linked_binary_path_and_whether_the_link_is_in_the_image() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap().join("root");
        let real = make_file(&root.join("usr/bin/busybox"), b"binary");
        let link = root.join("usr/bin/id");
        std::os::unix::fs::symlink("busybox", &link).unwrap();
        let res = Resolution::default();
        for (mode, linked) in [
            (SymlinkMode::CopyAll, false),
            (SymlinkMode::CopyUnsafe, true),
        ] {
            let dest = tmp.path().join(format!("{mode:?}"));
            let tree = stage_files(&link, &res, &dest, mode).unwrap();
            assert_eq!(tree.named.as_deref(), Some(link.as_path()), "{mode:?}");
            assert_eq!(tree.named_linked, linked, "{mode:?}");
            assert_eq!(under(&dest, &link).is_symlink(), linked, "{mode:?}");
        }
        // The real path itself names nothing else.
        let tree = stage_files(
            &real,
            &res,
            &tmp.path().join("real"),
            SymlinkMode::CopyUnsafe,
        );
        assert_eq!(tree.unwrap().named, None);
        // Under `--sysroot` the name is the image's, without the root.
        let res = Resolution {
            sysroot: crate::resolver::Root::new(root.clone()),
            ..Default::default()
        };
        let dest = tmp.path().join("sysroot");
        let place = Placement {
            symlinks: SymlinkMode::CopyAll,
            at: None,
            named: Some(&link),
        };
        let tree = stage_files_at(&real, &res, &dest, place);
        assert_eq!(
            tree.unwrap().named.as_deref(),
            Some(Path::new("/usr/bin/id"))
        );
    }

    #[test]
    fn the_named_binary_path_drops_dotdot_and_keeps_a_plain_name_as_given() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        make_file(&root.join("real/app"), b"binary");
        fs::create_dir_all(root.join("build")).unwrap();
        // A directory link, as /bin is on a merged-/usr host.
        std::os::unix::fs::symlink("real", root.join("alias")).unwrap();

        // No `..`: the name stays as given, link directory included.
        let plain = root.join("alias/app");
        assert_eq!(named_binary_path(&plain).unwrap(), plain);
        // A `..` is walked the way the kernel walks it, through the real directories.
        assert_eq!(
            named_binary_path(&root.join("build/../alias/app")).unwrap(),
            root.join("real/app")
        );
        assert_eq!(
            named_binary_path(&root.join("alias/../build/../real/app")).unwrap(),
            root.join("real/app")
        );
    }

    #[test]
    fn preserve_keeps_the_link_even_when_it_dangles() {
        let (tmp, dest) = symlink_fixture();
        // Safe: the target is in the image, so the link resolves and nothing is said.
        let warnings = add_link(
            &dest,
            tmp.path().join("src/to-safe"),
            "/etc/safe-link",
            SymlinkMode::Preserve,
        )
        .unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        let link = dest.join("etc/safe-link");
        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(fs::read_link(&link).unwrap(), Path::new("/etc/safe.conf"));

        // Unsafe: the link is still created, because that is what preserve means, but the
        // dangle is named rather than left for the user to discover at runtime.
        let warnings = add_link(
            &dest,
            tmp.path().join("src/to-gone"),
            "/etc/gone-link",
            SymlinkMode::Preserve,
        )
        .unwrap();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("will dangle"), "{warnings:?}");
        assert!(dest
            .join("etc/gone-link")
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink());
    }

    #[test]
    fn a_failed_tool_s_messages_cannot_forge_a_line() {
        // TASK-378 (F82). `sh -c` runs the "path" as a script that fails the way a tool would.
        let script = Path::new("printf 'bad\\n::error::forged\\033[2J\\n' >&2; exit 1");
        let err = format!(
            "{:#}",
            run_in_place("sh", "-c", script, "hint").unwrap_err()
        );
        assert!(
            err.ends_with(":\n  | bad\n  | ::error::forged\\u{1b}[2J"),
            "{err:?}"
        );
        assert!(!err.contains('\x1b'), "{err:?}");
    }

    #[test]
    fn untrusted_paths_in_stager_messages_cannot_break_a_line() {
        // TASK-334, TASK-338, TASK-340 (F21, F45, F47). A link value and a source path are
        // names from the user's tree or a --sysroot root. Each warning and error quotes them
        // escaped, so a newline or a terminal escape cannot forge a line.
        let (tmp, dest) = symlink_fixture();
        let src = tmp.path().join("src/forged-link");
        std::os::unix::fs::symlink("/gone\nerror: forged\x1b[2J", &src).unwrap();
        for mode in [SymlinkMode::Preserve, SymlinkMode::SkipUnsafe] {
            let warnings = add_link(&dest, src.clone(), "/etc/forged", mode).unwrap();
            assert_eq!(warnings.len(), 1, "{warnings:?}");
            assert!(
                warnings[0].contains("/gone\\nerror: forged\\u{1b}[2J"),
                "{warnings:?}"
            );
            assert!(!warnings[0].chars().any(char::is_control), "{warnings:?}");
            let _ = fs::remove_file(dest.join("etc/forged"));
        }
        // A source that is not a regular file, and one that cannot be read.
        let odd = tmp.path().join("odd\ndir");
        fs::create_dir_all(&odd).unwrap();
        for src in [odd.clone(), odd.join("gone\x1b")] {
            let err = format!(
                "{:#}",
                copy_into(&src, Path::new("/"), &dest, Path::new("/x")).unwrap_err()
            );
            assert!(err.contains("odd\\ndir"), "{err}");
            assert!(!err.chars().any(char::is_control), "{err}");
        }
    }

    #[test]
    fn a_failed_locale_file_copy_escapes_both_paths() {
        // TASK-341 (S-F90). The copy of one locale file fails, and the error names the file in
        // the root and its staged copy. Both names come from the --sysroot tree. A directory
        // already at the staged name makes the copy fail, for root as for anyone, where
        // `stage_locales_with_host` cannot be made to fail there: it refuses a staged locale.
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("root\nx/C.utf8");
        make_file(&src.join("LC_\x1b[2JCTYPE"), b"ctype");
        let target = tmp.path().join("dest\ny/C.utf8");
        fs::create_dir_all(target.join("LC_\x1b[2JCTYPE")).unwrap();
        let err = format!(
            "{:#}",
            copy_dir_into(Path::new("/"), &src, &target).unwrap_err()
        );
        assert!(err.starts_with("copying "), "{err}");
        assert!(err.contains("root\\nx/C.utf8/LC_\\u{1b}[2JCTYPE"), "{err}");
        assert!(err.contains("dest\\ny/C.utf8/LC_\\u{1b}[2JCTYPE"), "{err}");
        assert!(!err.chars().any(char::is_control), "{err}");
    }

    #[test]
    fn locale_tini_image_dir_and_loader_messages_cannot_break_a_line() {
        // TASK-335, TASK-337, TASK-341, TASK-369, TASK-373 (F22, F24, F48, F73, F77).
        let clean = |s: &str| {
            assert!(s.contains("\\n"), "{s}");
            assert!(!s.chars().any(char::is_control), "{s}");
        };
        let tmp = tempfile::tempdir().unwrap();
        // F24: a dynamic tini found under a --sysroot root, named by that root.
        let tini = make_file(
            &tmp.path().join("bin\ntini"),
            &tiny_elf(Some("/lib64/ld.so")),
        );
        clean(
            &pick_tini(Path::new("/"), [tini])
                .unwrap()
                .1
                .expect("a dynamic tini warns"),
        );
        // F22 and F48: a locale directory in the root holds an entry that is not a file.
        let root = tmp.path().join("root\nx");
        let locale = root.join("usr/lib/locale/C.utf8");
        fs::create_dir_all(&locale).unwrap();
        std::os::unix::fs::symlink("gone", locale.join("odd\nentry")).unwrap();
        let dest = tmp.path().join("dest");
        let err =
            stage_locales_with_host(&dest, &["C.utf8".into()], &root, Path::new("/")).unwrap_err();
        clean(&format!("{err:#}"));
        assert!(format!("{err:#}").contains("odd\\nentry"), "{err:#}");
        // F73: the image root cannot be made, because a file sits on its path.
        let file = make_file(&tmp.path().join("file\nx"), b"");
        clean(&format!(
            "{:#}",
            image_dir(&file.join("dest"), Path::new("/lib"), true).unwrap_err()
        ));
        // F77: a directory sits where the loader's alias goes.
        let dest = tmp.path().join("loader-dest");
        fs::create_dir_all(dest.join("lib/ld\nalias.so")).unwrap();
        clean(&format!(
            "{:#}",
            link_to_loader(
                &dest,
                Path::new("/lib/ld\nalias.so"),
                Path::new("/lib/ld.so")
            )
            .unwrap_err()
        ));
    }

    #[test]
    fn copy_unsafe_links_when_it_can_and_copies_when_it_cannot() {
        let (tmp, dest) = symlink_fixture();
        add_link(
            &dest,
            tmp.path().join("src/to-safe"),
            "/etc/safe-link",
            SymlinkMode::CopyUnsafe,
        )
        .unwrap();
        assert!(dest
            .join("etc/safe-link")
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink());

        // The target is not in the image, so this one falls back to a copy of the content.
        let real = tmp.path().join("src/real.conf");
        std::os::unix::fs::symlink(&real, tmp.path().join("src/to-real")).unwrap();
        add_link(
            &dest,
            tmp.path().join("src/to-real"),
            "/etc/copied.conf",
            SymlinkMode::CopyUnsafe,
        )
        .unwrap();
        let landed = dest.join("etc/copied.conf");
        assert!(!landed.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(fs::read(&landed).unwrap(), b"content");
    }

    #[test]
    fn skip_unsafe_stages_nothing_for_a_link_it_cannot_honor() {
        let (tmp, dest) = symlink_fixture();
        let warnings = add_link(
            &dest,
            tmp.path().join("src/to-gone"),
            "/etc/gone-link",
            SymlinkMode::SkipUnsafe,
        )
        .unwrap();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("skipped"), "{warnings:?}");
        assert!(
            dest.join("etc/gone-link").symlink_metadata().is_err(),
            "skip-unsafe must leave nothing behind, not an empty file"
        );
    }

    #[test]
    fn a_relative_link_resolves_against_its_own_directory() {
        // The value is kept verbatim, so it must be judged the way the image will read it:
        // relative to the link's own directory, not to the process working directory.
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        // The target sits beside the link INSIDE the image, which is what makes it safe.
        make_file(&dest.join("opt/app/real.conf"), b"content");
        make_file(&tmp.path().join("host/real.conf"), b"content");
        std::os::unix::fs::symlink("real.conf", tmp.path().join("host/link.conf")).unwrap();

        let warnings = add_link(
            &dest,
            tmp.path().join("host/link.conf"),
            "/opt/app/link.conf",
            SymlinkMode::SkipUnsafe,
        )
        .unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        let link = dest.join("opt/app/link.conf");
        assert_eq!(fs::read_link(&link).unwrap(), Path::new("real.conf"));
    }

    #[test]
    fn a_link_value_is_resolved_lexically_and_cannot_leave_the_root() {
        // `..` must be answered by path arithmetic, never by walking the host filesystem.
        assert_eq!(
            lexical_image_path(Path::new("/etc"), Path::new("../usr/lib/x.so")),
            Path::new("/usr/lib/x.so")
        );
        // More `..` than there are components stops at the root rather than climbing out.
        assert_eq!(
            lexical_image_path(Path::new("/etc"), Path::new("../../../../usr/lib/x.so")),
            Path::new("/usr/lib/x.so")
        );
        // An absolute value ignores the base, and `.` is a no-op.
        assert_eq!(
            lexical_image_path(Path::new("/etc"), Path::new("/opt/./app")),
            Path::new("/opt/app")
        );
        // A leading `.` is the one `Path::components` keeps.
        assert_eq!(
            lexical_image_path(Path::new("/etc"), Path::new("./x.conf")),
            Path::new("/etc/x.conf")
        );
    }

    #[test]
    fn a_traversing_link_value_is_judged_inside_the_image_only() {
        // /etc/passwd exists on the host but NOT in this image, so the answer must be "no".
        // Before the lexical fix, the `..` chain escaped the staging root and the host said
        // yes.
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        make_file(&dest.join("etc/keep"), b"x");
        std::os::unix::fs::symlink("../../../../etc/passwd", tmp.path().join("escape")).unwrap();
        let warnings = add_link(
            &dest,
            tmp.path().join("escape"),
            "/etc/escape",
            SymlinkMode::Preserve,
        )
        .unwrap();
        assert_eq!(warnings.len(), 1, "an escaping value must read as unsafe");
        assert!(warnings[0].contains("will dangle"), "{warnings:?}");
    }

    #[test]
    fn a_relative_link_value_points_inside_the_staged_tree() {
        assert_eq!(
            relative_link_value(Path::new("/usr/bin"), Path::new("/usr/bin/python3.13")),
            Path::new("python3.13")
        );
        // Different trees still resolve without ever naming the root.
        assert_eq!(
            relative_link_value(Path::new("/usr/bin"), Path::new("/opt/app/bin/real")),
            Path::new("../../opt/app/bin/real")
        );
    }

    #[test]
    fn a_preserved_link_still_cannot_replace_a_staged_file() {
        // The collision rule outranks every mode: a link must not quietly take the place of
        // something already in the image.
        let (tmp, dest) = symlink_fixture();
        let err = add_link(
            &dest,
            tmp.path().join("src/to-safe"),
            "/etc/safe.conf",
            SymlinkMode::Preserve,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("already in the image"), "{err}");
    }

    #[test]
    fn a_copy_replaces_a_staged_file_and_never_writes_into_it() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        let src = make_file(&tmp.path().join("src/ca.pem"), b"new");
        // A file already in the tree: read-only, with a second name on the same inode.
        // The second name fails this test for root too, who can write into a read-only file.
        let staged = make_file(&dest.join("etc/ca.pem"), b"old");
        let other_name = tmp.path().join("other-name");
        fs::hard_link(&staged, &other_name).unwrap();
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o444)).unwrap();

        copy_into(&src, Path::new("/"), &dest, Path::new("/etc/ca.pem")).unwrap();

        assert_eq!(fs::read(&staged).unwrap(), b"new");
        assert_eq!(fs::read(&other_name).unwrap(), b"old");
    }

    #[test]
    fn add_file_refuses_to_replace_something_already_staged() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        let a = make_file(&tmp.path().join("src/a.conf"), b"first");
        let b = make_file(&tmp.path().join("src/b.conf"), b"second");

        // Two entries for one image path: without the check the first would vanish silently.
        let err = stage_added_files(
            &dest,
            &[
                AddFile {
                    src: a,
                    dst: PathBuf::from("/etc/app.conf"),
                },
                AddFile {
                    src: b.clone(),
                    dst: PathBuf::from("/etc/app.conf"),
                },
            ],
            SymlinkMode::CopyAll,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("already in the image"), "{err}");
        // The first write stands; the pack aborts rather than truncating it.
        assert_eq!(fs::read(dest.join("etc/app.conf")).unwrap(), b"first");

        // A soname symlink is the dangerous case: fs::copy follows it and overwrites the real
        // library. symlink_metadata sees the link, so this is refused too.
        let libdir = dest.join("lib");
        fs::create_dir_all(&libdir).unwrap();
        fs::write(libdir.join("libc.so.6.real"), b"REAL").unwrap();
        std::os::unix::fs::symlink("libc.so.6.real", libdir.join("libc.so.6")).unwrap();
        let err = stage_added_files(
            &dest,
            &[AddFile {
                src: b,
                dst: PathBuf::from("/lib/libc.so.6"),
            }],
            SymlinkMode::CopyAll,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("already in the image"), "{err}");
        assert_eq!(fs::read(libdir.join("libc.so.6.real")).unwrap(), b"REAL");
    }

    #[test]
    fn add_file_fails_loud_on_a_directory_or_a_missing_source() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");

        let dir = tmp.path().join("src/etc");
        fs::create_dir_all(&dir).unwrap();
        let err = stage_added_files(
            &dest,
            &[AddFile {
                src: dir,
                dst: PathBuf::from("/etc"),
            }],
            SymlinkMode::CopyAll,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("is a directory"), "{err}");

        let err = stage_added_files(
            &dest,
            &[AddFile {
                src: PathBuf::from("/dev/null"),
                dst: PathBuf::from("/etc/null"),
            }],
            SymlinkMode::CopyAll,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("is not a regular file"), "{err}");

        // An explicitly named file that is not there is an error, never a warning: the
        // image would otherwise ship silently without it.
        let err = stage_added_files(
            &dest,
            &[AddFile {
                src: tmp.path().join("nope.conf"),
                dst: PathBuf::from("/etc/nope.conf"),
            }],
            SymlinkMode::CopyAll,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("cannot read"), "{err}");
    }

    #[test]
    fn locale_name_must_not_be_a_path() {
        // The name is joined under the staging root, so a traversal must never reach disk.
        for bad in [
            "",
            "..",
            "../../etc",
            "en_US.UTF-8/../../root",
            "/etc/passwd",
        ] {
            assert!(
                validate_locale_name(bad, None).is_err(),
                "{bad:?} must be refused"
            );
        }
        assert_eq!(
            validate_locale_name("en_US.UTF-8", None).unwrap(),
            "en_US.UTF-8"
        );
    }

    #[test]
    fn locale_name_splits_into_localedef_arguments() {
        assert_eq!(
            localedef_input("en_US.UTF-8").unwrap(),
            ("en_US".to_string(), "UTF-8".to_string())
        );
        // The modifier belongs to the source locale (-i), not the character map (-f).
        assert_eq!(
            localedef_input("de_DE.UTF-8@euro").unwrap(),
            ("de_DE@euro".to_string(), "UTF-8".to_string())
        );
        // Without a character map there is nothing to pass to -f, so say which one is missing.
        let err = localedef_input("de_DE").unwrap_err().to_string();
        assert!(err.contains("as in de_DE.UTF-8"), "{err}");
        // The suggestion has to be a name that works: the character map goes BEFORE the
        // modifier, so `de_DE@euro.UTF-8` would send the user straight back here.
        let err = localedef_input("de_DE@euro").unwrap_err().to_string();
        assert!(err.contains("as in de_DE.UTF-8@euro"), "{err}");
        assert!(localedef_input("de_DE.UTF-8@euro").is_ok());
    }

    #[test]
    fn locale_staging_copies_a_host_directory_whole() {
        // A locale directory carries LC_MESSAGES as a subdirectory, so the copy recurses.
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("xx_XX.UTF-8");
        make_file(&src.join("LC_CTYPE"), b"ctype");
        make_file(&src.join("LC_MESSAGES/SYS_LC_MESSAGES"), b"messages");
        let dest = tmp.path().join("dest");

        copy_dir_into(
            Path::new("/"),
            &src,
            &dest.join("usr/lib/locale/xx_XX.UTF-8"),
        )
        .unwrap();

        let staged = dest.join("usr/lib/locale/xx_XX.UTF-8");
        assert_eq!(fs::read(staged.join("LC_CTYPE")).unwrap(), b"ctype");
        assert_eq!(
            fs::read(staged.join("LC_MESSAGES/SYS_LC_MESSAGES")).unwrap(),
            b"messages"
        );
    }

    #[test]
    fn locale_reports_a_missing_localedef_by_name() {
        let tmp = tempfile::tempdir().unwrap();
        let err = compile_locale_with(
            "scratchsmith-no-such-localedef",
            "en_US.UTF-8",
            &tmp.path().join("usr/lib/locale/en_US.UTF-8"),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("could not run localedef"), "{err}");
    }

    #[test]
    fn locale_surfaces_what_localedef_printed() {
        // A locale with no source definition: localedef exits non-zero and says why, and that
        // reason belongs in the pack error rather than a bare exit code.
        if !Path::new("/usr/bin/localedef").exists() {
            crate::test_support::skip_required("no localedef on this host");
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let err = compile_locale(
            "zz_ZZ.UTF-8",
            &tmp.path().join("usr/lib/locale/zz_ZZ.UTF-8"),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("localedef -i zz_ZZ -f UTF-8 failed"), "{err}");
    }

    #[test]
    fn locale_compiles_one_locale_when_the_host_has_no_directory_for_it() {
        // The compile path is what a host with only a locale-archive takes.
        if !Path::new("/usr/bin/localedef").exists()
            || !Path::new("/usr/share/i18n/locales/en_US").exists()
        {
            crate::test_support::skip_optional("no localedef or no glibc locale sources");
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("usr/lib/locale/en_US.UTF-8");
        compile_locale("en_US.UTF-8", &target).unwrap();
        assert!(target.join("LC_CTYPE").exists(), "no LC_CTYPE compiled");
    }

    #[test]
    fn locale_copy_refuses_anything_that_is_not_a_file_or_a_directory() {
        // A symlink is the case that matters: following one would copy a file from outside
        // the locale directory, so name it instead.
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("xx_XX.UTF-8");
        make_file(&src.join("LC_CTYPE"), b"ctype");
        std::os::unix::fs::symlink("/etc/passwd", src.join("LC_TIME")).unwrap();
        let err = copy_dir_into(Path::new("/"), &src, &tmp.path().join("dest"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("neither a file nor a directory"), "{err}");
    }

    #[test]
    fn locale_falls_back_to_compiling_when_the_host_has_no_directory() {
        if !Path::new("/usr/bin/localedef").exists()
            || !Path::new("/usr/share/i18n/locales/en_US").exists()
            || Path::new("/usr/lib/locale/en_US.UTF-8").is_dir()
        {
            crate::test_support::skip_optional("host cannot compile, or already has the directory");
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        stage_locales(&dest, &["en_US.UTF-8".to_string()]).unwrap();
        assert!(dest.join("usr/lib/locale/en_US.UTF-8/LC_CTYPE").exists());
    }

    #[test]
    fn locale_refuses_to_replace_a_staged_locale() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        make_file(&dest.join("usr/lib/locale/en_US.UTF-8/LC_CTYPE"), b"ctype");
        let err = stage_locales(&dest, &["en_US.UTF-8".to_string()]).unwrap_err();
        assert!(err.to_string().contains("already in the image"), "{err}");
        assert!(!crate::error::is_usage(&err), "{err}");
    }

    #[test]
    fn a_locale_name_cannot_forge_a_line() {
        // TASK-683. Only `/`, `.` and `..` are refused, so any other name reaches these messages.
        let name = "zz\nerror: forged";
        let full = format!("{name}.UTF\n8");
        let tmp = tempfile::tempdir().unwrap();
        let clean = |what: &str, err: anyhow::Error| {
            let err = format!("{err:#}");
            assert!(err.contains("zz\\nerror: forged"), "{what}: {err:?}");
            assert!(!err.contains('\n'), "{what}: {err:?}");
        };
        clean(
            "a path",
            validate_locale_name(&format!("{name}/"), None).unwrap_err(),
        );
        clean("no character map", localedef_input(name).unwrap_err());
        clean(
            "no localedef",
            compile_locale_with("scratchsmith-no-such-localedef", &full, tmp.path()).unwrap_err(),
        );
        // `false` prints nothing, so the whole error is scratchsmith's own text.
        clean(
            "localedef failed",
            compile_locale_with("false", &full, &tmp.path().join("out")).unwrap_err(),
        );
        // Already staged, then a copy that fails, from the root and from the host.
        let dest = tmp.path().join("staged");
        fs::create_dir_all(dest.join("usr/lib/locale").join(name)).unwrap();
        clean(
            "already staged",
            stage_locales(&dest, &[name.to_string()]).unwrap_err(),
        );
        let root = tmp.path().join("root");
        let locale = root.join("usr/lib/locale").join(name);
        fs::create_dir_all(&locale).unwrap();
        std::os::unix::fs::symlink("gone", locale.join("LC_CTYPE")).unwrap();
        for (what, from, host) in [
            ("from the root", root.as_path(), Path::new("/")),
            ("from the host", Path::new("/"), root.as_path()),
        ] {
            let dest = tmp.path().join(what);
            let err = stage_locales_with_host(&dest, &[name.into()], from, host).unwrap_err();
            assert!(err.to_string().starts_with("--locale: staging"), "{err}");
            clean(what, err);
        }
    }
}
