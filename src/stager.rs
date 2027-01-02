//! Stage a resolved binary into a rootfs: place the loader, libraries, and binary
//! at the paths the runtime expects, recreate soname symlinks, and regenerate the
//! loader cache. Consumes the [`Resolution`] produced by [`crate::resolver`].

use crate::display::printable;
use crate::error::{tool_failed, ToolMissing};
use crate::resolver::{
    advice_on, forget_unread, meta_of, note_unread, root_option, tell_unread, DepEdge, MuslSearch,
    Pin, Resolution, ResolvedLib, StartFile, Unread,
};
use anyhow::{anyhow, bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The CPU that an ELF header names: the `e_machine`, the class and the byte order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Machine {
    pub number: u16,
    pub is_64: bool,
    pub big_endian: bool,
}

impl From<&crate::resolver::ElfInfo> for Machine {
    fn from(info: &crate::resolver::ElfInfo) -> Self {
        Self {
            number: info.machine,
            is_64: info.is_64,
            big_endian: info.big_endian,
        }
    }
}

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
    /// What the packed binary's ELF header says of its CPU, which names the image's architecture.
    /// `None` when it could not be read; the image then takes the host's.
    pub machine: Option<Machine>,
    /// The path the user named, in the image, when it is not `entrypoint`: a link to the
    /// binary on the host. `None` for a binary placed at a fixed path (`pack go`, `pack github`).
    pub named: Option<PathBuf>,
    /// `named` is in the image (any `--symlinks` but `copy-all`): a link to the entrypoint,
    /// unless something is staged at `named` already. Then no link is made, and that stays.
    pub named_linked: bool,
}

/// The paths in the image of the program, of the link by the name that the user gave, of the loader, and of
/// each library and the links to it, with the last file that took each one.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Starts {
    watched: Vec<Watched>,
    // Their paths, as a program can have thousands of libraries.
    places: HashSet<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Watched {
    what: Start,
    image: PathBuf,
    // The file on the host that it is from, or that the link leads to.
    source: PathBuf,
    // The digest of `source`, before any strip (`watch` names an exception). If `watch` does not read
    // it, `take` sets it when the first other file comes.
    digest: Option<[u8; 32]>,
    // The last file that took the path, as a warning names it, and its digest.
    taken: Option<(String, Option<[u8; 32]>)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Start {
    Program,
    ProgramLink,
    Loader,
    Library,
    LibraryLink,
}

impl Starts {
    // Call it right after the copy of `source` to `image`, or the link there.
    fn watch(&mut self, dest: &Path, what: Start, source: &Path, image: &Path) {
        // The extras come after the strip, and another file can replace the program that a link leads to, so
        // read these paths now. One case stays wrong: a library link here whose library another file
        // replaced before gets the digest of that file. It matters only if the extra equals one of the two.
        let is_place = [TINI, LOCALTIME, CA_BUNDLE].map(Path::new).contains(&image);
        let reads_now = is_place || what == Start::ProgramLink;
        self.places.insert(image.to_path_buf());
        self.watched.push(Watched {
            what,
            image: image.to_path_buf(),
            source: source.to_path_buf(),
            digest: reads_now.then(|| staged_digest(dest, image)).flatten(),
            taken: None,
        });
    }

    // Run `copy`, which puts `last` at `image`.
    fn replace<T>(
        &mut self,
        dest: &Path,
        last: &Path,
        image: &Path,
        copy: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        if !self.places.contains(image) {
            return copy();
        }
        let before = staged_digest(dest, image);
        let copied = copy()?;
        let after = staged_digest(dest, image);
        self.take(image, before, &printable(last), after);
        Ok(copied)
    }

    // Run `write`, which can write each of `images` with a content of its own.
    fn generate<T>(
        &mut self,
        dest: &Path,
        images: &[&Path],
        write: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let images = images.iter().filter(|image| self.places.contains(**image));
        let before: Vec<_> = images
            .map(|image| (*image, staged_digest(dest, image)))
            .collect();
        let written = write()?;
        for (image, before) in before {
            let after = staged_digest(dest, image);
            // `write` can leave one as it is. `take` would tell of it if its mode hides what it has.
            if before != after {
                let last = format!("the generated {}", printable(image));
                self.take(image, before, &last, after);
            }
        }
        Ok(written)
    }

    fn take(
        &mut self,
        image: &Path,
        before: Option<[u8; 32]>,
        last: &str,
        after: Option<[u8; 32]>,
    ) {
        for at in 0..self.watched.len() {
            let watched = &self.watched[at];
            if watched.image != image {
                continue;
            }
            let digest = if watched.digest.is_some() || watched.taken.is_some() {
                watched.digest
            } else {
                // Another file can have replaced the library of a link, and `before` is then of that one.
                let is_link = watched.what == Start::LibraryLink;
                let replaced = self.watched.iter().find(|lib| {
                    is_link
                        && lib.what == Start::Library
                        && lib.source == watched.source
                        && lib.taken.is_some()
                });
                replaced.map_or(before, |lib| lib.digest)
            };
            let watched = &mut self.watched[at];
            watched.digest = digest;
            watched.taken = Some((last.to_string(), after));
        }
    }

    // A warning for each of them that another file has replaced for good. For use after the last copy, as a
    // later one can put the first file back.
    fn warnings(&self) -> impl Iterator<Item = String> + '_ {
        self.lost().map(|(watched, last)| {
            let (source, image) = (printable(&watched.source), printable(&watched.image));
            let (what, then) = match watched.what {
                Start::Library => {
                    return format!(
                        "the image does not have {source}: {last} has the same path there, {image}, \
                         and replaced it. A program that needs the first one gets the other one"
                    )
                }
                // The library can still be at its own path.
                Start::LibraryLink => {
                    return format!(
                        "in the image, {image} is {last}, which replaced a link there to {source}. A \
                         program that needs the library of that link gets the other one"
                    )
                }
                Start::Program => ("program", "Running that path does not start the program"),
                Start::ProgramLink => (
                    "link to the program",
                    "Running that path does not start the program",
                ),
                Start::Loader => (
                    "loader",
                    "A program with that path as its loader does not get that loader",
                ),
            };
            format!(
                "{last} replaced the {what} {source} in the image, because both have the path {image} \
                 there. {then}"
            )
        })
    }

    // Each of them that another file has replaced for good, and that file.
    fn lost(&self) -> impl Iterator<Item = (&Watched, &str)> {
        self.watched.iter().filter_map(|watched| {
            let (last, digest) = watched.taken.as_ref()?;
            let is_back = watched.digest.is_some() && watched.digest == *digest;
            (!is_back).then_some((watched, last.as_str()))
        })
    }
}

/// Optional runtime files a user can inject. Unlike the always-on NSS includes, these
/// are opt-in, and an explicit request that can't be satisfied is an error (the user
/// asked for it), not a warning.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // each is one flag, and they combine freely
pub struct RuntimeExtras {
    /// TLS CA bundle at /etc/ssl/certs/ca-certificates.crt, linked from the paths where the TLS
    /// clients of other distributions look.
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
    /// The warning for a dynamic tini, which holds unless the image has what that tini loads. `pack`
    /// adds what is missing, and shows the warning if it cannot.
    pub dynamic_tini: Option<String>,
    /// Best-effort notes for the pack report, such as a file that came from this host.
    pub warnings: Vec<String>,
    /// The host files that were copied in, as `(host path, image path)`, for the package
    /// lookup. The CA bundle is not here: on Debian it is generated and no package owns it, so
    /// `ca-certificates` is named for it by convention.
    pub copied: Vec<(PathBuf, PathBuf)>,
    /// Where the CA bundle was read: under `--sysroot`, or the host's.
    pub ca_source: Option<PathBuf>,
    /// The real path of each library whose place in the image another file took.
    pub(crate) lost_libs: HashSet<PathBuf>,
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
        let file = is_regular(&real);
        if file {
            after_walk(&real);
        }
        file.then_some(real)
    }

    // Under `--sysroot`, the line that says a file came from this host instead.
    fn host_note(&self, flag: &str, image: &str) -> Option<String> {
        self.sysroot().then(|| {
            format!(
                "{flag}: {} has no {image}, so this host's is staged",
                root_option(self.root)
            )
        })
    }

    // The line on `src` in place of a file that an error hides. `host_note` would say that the root has
    // none.
    fn unread_note(&self, flag: &str, unread: &Unread, src: &Path) -> String {
        let whose = if self.sysroot() && !src.starts_with(self.root) {
            "this host's "
        } else {
            ""
        };
        format!("{flag}: {unread}, so {whose}{} is staged", printable(src))
    }

    // The image is for another machine than this host's.
    fn foreign(&self) -> Option<u16> {
        self.machine
            .filter(|&m| m != crate::resolver::host_machine())
    }
}

fn is_regular(path: &Path) -> bool {
    meta_of(path).is_some_and(|meta| meta.is_file())
}

/// Where `--ca-certs` stages the CA bundle, and the first path it is read from.
pub const CA_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";

// Where `--tz` and `--init` stage their files.
const LOCALTIME: &str = "/etc/localtime";
const TINI: &str = "/tini";

// Where `--ca-certs` looks for the bundle, in order: the Debian path, the RHEL family's, then
// openSUSE's.
const CA_BUNDLE_SOURCES: [&str; 4] = [
    CA_BUNDLE,
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
];

// Where TLS clients look for the CA bundle when not at `CA_BUNDLE`. `--ca-certs` links each.
const CA_BUNDLE_LINKS: [&str; 6] = [
    // Alpine's OpenSSL and curl.
    "/etc/ssl/cert.pem",
    // The RHEL family: Rocky 9's curl, the OpenSSL of Rocky and Fedora, and Fedora 45's curl.
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/pki/tls/cert.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    // openSUSE: its link in /etc, and the file that its OpenSSL reads.
    "/etc/ssl/ca-bundle.pem",
    "/var/lib/ca-certificates/ca-bundle.pem",
];

/// Link each path where a TLS client may look to the staged bundle, by a relative value. Returns
/// a warning for each link that was not made.
///
/// Run after `--add-file` and `--add-binary`, so what the user put at such a path, or above it, is
/// kept and no link is made. Those packs worked before the links existed, and still do.
///
/// # Errors
///
/// Fails when a link or its directory cannot be made.
pub fn stage_ca_bundle_links(dest: &Path) -> Result<Vec<String>> {
    let bundle = resolved(dest, Path::new(CA_BUNDLE))?;
    let mut warnings = Vec::new();
    let mut made = Vec::new();
    for link in CA_BUNDLE_LINKS {
        let skipped =
            |why: &str| format!("--ca-certs: {link} is not linked to the CA bundle: {why}");
        // Dry first: a file above the link is the user's, and no reason to fail.
        let at = match resolved(dest, Path::new(link)) {
            Ok(at) => at,
            Err(err) => {
                warnings.push(skipped(&format!("{err:#}")));
                continue;
            }
        };
        // A staged directory link can lead two of the paths to one place.
        if made.contains(&at) {
            continue;
        }
        if is_staged(dest, &at) {
            warnings.push(skipped("the image already has that path"));
            continue;
        }
        let dir = at.parent().context("the CA link has no directory")?;
        place_symlink(dest, &at, &relative_link_value(dir, &bundle))?;
        made.push(at);
    }
    Ok(warnings)
}

// `image` with each staged link in its directory followed. The final name is not.
fn resolved(dest: &Path, image: &Path) -> Result<PathBuf> {
    let name = image.file_name().context("the path names no file")?;
    let dir = image.parent().unwrap_or(Path::new("/"));
    Ok(image_dir(dest, dir, false)?.join(name))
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
    stage_runtime_extras_over(dest, *extras, from, &mut Starts::default())
}

/// [`stage_runtime_extras_in`], with a warning for each of `starts` that an extra or an earlier copy replaced.
/// No later step replaces one of them.
pub(crate) fn stage_runtime_extras_over(
    dest: &Path,
    extras: RuntimeExtras,
    from: ExtrasFrom,
    starts: &mut Starts,
) -> Result<RuntimeResult> {
    let mut result = stage_runtime_extras_with(dest, extras, from, starts, &mut |_: &Path| {})?;
    result.warnings.extend(starts.warnings());
    let libs = starts
        .lost()
        .filter(|(lost, _)| lost.what == Start::Library);
    result.lost_libs = libs.map(|(lost, _)| lost.source.clone()).collect();
    Ok(result)
}

// `after_walk` runs where the race tests swap an extra found in the root (TASK-563). Every
// non-test caller passes a no-op.
fn stage_runtime_extras_with(
    dest: &Path,
    extras: RuntimeExtras,
    from: ExtrasFrom,
    starts: &mut Starts,
    after_walk: &mut impl FnMut(&Path),
) -> Result<RuntimeResult> {
    let mut result = RuntimeResult::default();
    let mut copy = |src: &Path, image: &Path| {
        starts.replace(dest, src, image, || copy_into(src, from.root, dest, image))
    };

    if extras.ca_certs {
        let (src, warning) = find_ca_bundle(from, Path::new("/"), after_walk)?;
        result.warnings.extend(warning);
        copy(&src, Path::new(CA_BUNDLE))?;
        result.ca_source = Some(src);
    }

    if extras.tz {
        // /etc/localtime is usually a symlink into the zoneinfo DB; copy the resolved
        // zone file so the container's local time is correct without the whole DB.
        let localtime = Path::new(LOCALTIME);
        let (in_root, unread) = note_unread(|| from.file(LOCALTIME, after_walk));
        let real = if let Some(real) = in_root {
            real
        } else {
            let real = std::fs::canonicalize(localtime).context("resolving /etc/localtime")?;
            result.warnings.extend(match unread {
                Some(unread) => Some(from.unread_note("--tz", &unread, &real)),
                None => from.host_note("--tz", LOCALTIME),
            });
            real
        };
        copy(&real, localtime)?;
        result.copied.push((real, localtime.to_path_buf()));
    }

    if extras.init {
        let (tini, note, dynamic) = find_tini_in(from, after_walk)?;
        result.warnings.extend(note);
        result.dynamic_tini = dynamic;
        copy(&tini, Path::new(TINI))?;
        result.tini_image_path = Some(TINI.to_string());
        result.copied.push((tini, PathBuf::from(TINI)));
    }

    if extras.tmp {
        stage_tmp(dest)?;
    }

    Ok(result)
}

// The CA bundle to stage: the `--sysroot` root's first, then the host's with a warning. With no root, the
// host's. An I/O error on an earlier bundle, in the root or on the host, gives a warning too. The host
// root is a parameter so a test can stand in a fake one.
fn find_ca_bundle(
    from: ExtrasFrom,
    host: &Path,
    after_walk: &mut impl FnMut(&Path),
) -> Result<(PathBuf, Option<String>)> {
    let (found, unread) = note_unread(|| {
        let mut sources = CA_BUNDLE_SOURCES.iter();
        if let Some(src) = sources.find_map(|image| from.file(image, after_walk)) {
            return Some((src, None));
        }
        let on_host = CA_BUNDLE_SOURCES.map(|image| under(host, Path::new(image)));
        let src = on_host.into_iter().find(|src| is_regular(src))?;
        Some((src, from.host_note("--ca-certs", "CA bundle")))
    });
    let Some((src, note)) = found else {
        let [first, second, third, fourth] = CA_BUNDLE_SOURCES;
        let tried = if from.sysroot() {
            format!(", in {} or on this host", root_option(from.root))
        } else {
            String::new()
        };
        bail!(
            "--ca-certs: CA bundle not found at {first}, {second}, {third} or \
             {fourth}{tried}. Install ca-certificates, or drop --ca-certs and use --add-file \
             BUNDLE:{CA_BUNDLE}"
        );
    };
    let unread = unread.map(|unread| from.unread_note("--ca-certs", &unread, &src));
    Ok((src, unread.or(note)))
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

// The tini for an image read `from` a root. A `--sysroot` root's tini comes first, and
// a foreign-arch image takes only that one or is refused, also a 386 one on amd64. Without
// `--sysroot`, the host's is staged, with a warning unless `tini_starts_beside`. Returns the path,
// a note of where it comes from, and the warning for a dynamic one.
fn find_tini_in(
    from: ExtrasFrom,
    after_walk: &mut impl FnMut(&Path),
) -> Result<(PathBuf, Option<String>, Option<String>)> {
    let not_found = "--init: tini not found; install tini";
    let mut unread = None;
    if from.sysroot() {
        let in_root = TINI_CANDIDATES
            .iter()
            .filter_map(|c| from.file(c, after_walk));
        let (picked, hidden) = note_unread(|| pick_tini(from.root, in_root));
        if let Ok((tini, dynamic)) = picked {
            let note = hidden.map(|unread| from.unread_note("--init", &unread, &tini));
            return Ok((tini, note, dynamic));
        }
        unread = hidden;
        if let Some(machine) = from.foreign() {
            let why = unread.map_or_else(
                || format!("{} has no tini", root_option(from.root)),
                |unread| unread.to_string(),
            );
            let text = format!(
                "--init: {why}, and this host's tini is built for {}, not \
                 {}. Install tini in the root, or drop --init",
                goblin::elf::header::machine_to_str(crate::resolver::host_machine()),
                goblin::elf::header::machine_to_str(machine),
            );
            bail!(crate::error::UsageError(advice_on(from.root, text)));
        }
    }
    let (picked, hidden) = note_unread(find_tini);
    let (tini, dynamic) = picked.context(not_found)?;
    let host = match unread.or(hidden) {
        Some(unread) => Some(from.unread_note("--init", &unread, &tini)),
        None => from.host_note("--init", "tini"),
    };
    let foreign = from.foreign().and_then(|machine| {
        let theirs = crate::resolver::read_elf_info(&tini).ok()?.machine;
        (!tini_starts_beside(theirs, machine)).then(|| {
            format!(
                "--init: {} is built for {}, and the image is {}, so /tini will not start. Pack \
                 with --sysroot and a root that has tini",
                printable(&tini),
                goblin::elf::header::machine_to_str(theirs),
                goblin::elf::header::machine_to_str(machine),
            )
        })
    });
    let note = host.into_iter().chain(foreign).reduce(|a, b| a + "; " + &b);
    Ok((tini, note, dynamic))
}

// Whether `/tini` and the program of the image both start on one host. An amd64 kernel runs a 386
// program and an amd64 tini. Only some arm64 CPUs run a 32-bit ARM program, so that pair still warns.
fn tini_starts_beside(tini: u16, program: u16) -> bool {
    use goblin::elf::header::{EM_386, EM_X86_64};
    tini == program || (tini, program) == (EM_X86_64, EM_386)
}

// Pick a tini to stage: the first static one, else the first one found, with a warning.
// A static tini needs nothing from the image. A dynamic one starts only if the image holds its
// loader and libraries, which `pack` adds where it can (`pack::init_libs`). Each candidate is read
// inside `root`.
fn pick_tini(
    root: &Path,
    candidates: impl IntoIterator<Item = PathBuf>,
) -> Result<(PathBuf, Option<String>)> {
    let mut dynamic = None;
    // A regular file only: reading a FIFO at a candidate path would block the pack.
    for path in candidates.into_iter().filter(|p| is_regular(p)) {
        if is_static_elf(root, &path) {
            return Ok((path, None));
        }
        dynamic.get_or_insert(path);
    }
    let Some(path) = dynamic else {
        bail!("no tini binary found")
    };
    // Else a note says that it cannot be read, so that it is staged.
    forget_unread(&path);
    let warning = format!(
        "--init: {} is not a static binary, so it starts only if the image holds its loader \
         and libraries; install tini-static for an init that needs nothing from the image",
        printable(&path)
    );
    let warning = advice_on(&path, warning);
    Ok((path, Some(warning)))
}

// Static means no PT_INTERP and no DT_NEEDED. A file that does not parse is not static.
fn is_static_elf(root: &Path, path: &Path) -> bool {
    let info = crate::resolver::read_elf_info_in(root, path).inspect_err(|err| {
        if let Some(e) = err.chain().find_map(|cause| cause.downcast_ref()) {
            tell_unread(path, e);
        }
    });
    info.is_ok_and(|info| info.interpreter.is_none() && info.needed.is_empty())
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
    /// The spec named no `DST`, so `dst` is `src`.
    pub bare: bool,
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
        let named = spec.rsplit_once(':');
        let (src, dst) = named.unwrap_or((spec, spec));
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
            bare: named.is_none(),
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
/// warnings of skipped entries, and of copies that could not become their link. `dangling_links`
/// gives those of the kept links.
///
/// Entries are processed in order, and "is the target in the image" is asked at that moment,
/// so `CopyUnsafe` and `SkipUnsafe` see an earlier `--add-file` as a target but not a later one.
/// A link that leads to nothing by then, but whose target seems staged by its text, stays a link.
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
    let root = Path::new("/");
    let (mut warnings, misjudged) = stage_added_files_in(dest, files, mode, flag, root)?;
    warnings.extend(correct_links(dest, mode, flag, &misjudged, |_| false));
    Ok(warnings)
}

/// The entries staged as a copy or skipped, with the value of the link that each should be. In the order
/// of the entries, so a link comes after each one that it goes through.
pub type Misjudged = Vec<(AddFile, PathBuf)>;

// Links that are not in the tree yet, or have a copy in their place: the value of each by its place in
// the image, with no link on the way to it.
type Links = std::collections::BTreeMap<PathBuf, PathBuf>;

/// [`stage_added_files_as`] with the `--sysroot` root: a source under `root` that is copied
/// through a link is followed as the root sees it, so a link in the root cannot copy a host
/// file into the image (TASK-331). It judges a link by the text of its value, as 2.7.7 did, and
/// returns the links that this copies or skips by mistake, for `correct_links`.
///
/// # Errors
///
/// As [`stage_added_files`]. A link that is followed in `root` to a target not in `root` counts as a
/// source that cannot be read. With `CopyUnsafe`, a source that cannot be copied is no error if its link
/// leads to something in the image: the link is placed. `Preserve` and `SkipUnsafe` follow no source link.
pub fn stage_added_files_in(
    dest: &Path,
    files: &[AddFile],
    mode: SymlinkMode,
    flag: &str,
    root: &Path,
) -> Result<(Vec<String>, Misjudged)> {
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
) -> Result<(Vec<String>, Misjudged)> {
    let (mut warnings, mut misjudged) = (Vec::new(), Vec::new());
    let mut later = Links::new();
    for file in files {
        // The source's own name, its directory walked in a `--sysroot` root, so the lstat and
        // readlink below see the root's entry, not one the host's walk reaches.
        // A source under the root that its walk cannot name keeps its spelling from the root,
        // never the host's, even through a host alias of the root (TASK-563).
        let named = if crate::resolver::is_host(root) {
            None
        } else {
            crate::resolver::named_in(root, &file.src)
                .or_else(|| crate::resolver::entry_under_root(root, &file.src))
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
                format!(": {}", crate::resolver::not_in_root(root))
            } else {
                String::new()
            };
            anyhow::Error::new(e).context(format!(
                "{flag}: cannot read {}{hint}",
                printable(&file.src)
            ))
        })?;

        let mut to_link = None;
        if let Some(value) = link.filter(|_| mode != SymlinkMode::CopyAll) {
            // A link must not take the place of a staged file either. The copy path checks
            // this too, further down, where it also reports a bad SOURCE first: "you named a
            // directory" is more useful to the user than "the destination is taken".
            ensure_not_staged(dest, &file.dst, flag)?;
            let safe = link_target_in_image(dest, &file.dst, &value);
            let judged = !safe && mode != SymlinkMode::Preserve;
            let leads = judged && would_lead(dest, &file.dst, &value, &mut later);
            match mode {
                SymlinkMode::Preserve => {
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
                    } else if leads {
                        misjudged.push((file.clone(), value));
                    } else {
                        warnings.push(skipped_link(flag, file, &value));
                    }
                    continue;
                }
                // CopyUnsafe with an unsafe target falls through to the copy below, which is
                // what the mode name promises. CopyAll never reaches this match (the
                // `mode != SymlinkMode::CopyAll` check above gates on it) and is named only for
                // exhaustiveness, so a new SymlinkMode is a compile error here instead of a silent
                // copy.
                SymlinkMode::CopyAll | SymlinkMode::CopyUnsafe => {
                    to_link = leads.then_some(value);
                }
            }
        }

        let copied = copy_added(dest, file, flag, root, hooks);
        // The file has the path now, not the skipped link of an earlier entry.
        if mode == SymlinkMode::SkipUnsafe && copied.is_ok() {
            later.remove(&resolved(dest, &file.dst)?);
        }
        match to_link {
            Some(value) if copied.is_ok() => misjudged.push((file.clone(), value)),
            // The link needs no source that can be copied. 2.7.7 failed here.
            Some(value) => place_symlink(dest, &file.dst, &value)?,
            None => copied?,
        }
    }
    Ok((warnings, misjudged))
}

fn copy_added(
    dest: &Path,
    file: &AddFile,
    flag: &str,
    root: &Path,
    hooks: &mut AddFileHooks<impl FnMut(&Path), impl FnMut(&Path), impl FnMut(&Path)>,
) -> Result<()> {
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
    Ok(())
}

fn skipped_link(flag: &str, file: &AddFile, value: &Path) -> String {
    format!(
        "{flag}: skipped {}: it is a symlink to {}, which is not in the image",
        printable(&file.dst),
        printable(value)
    )
}

/// Make each entry of `misjudged` the link that it should be (TASK-947). Returns a warning for each one
/// that stays skipped, or a copy although its link would work. Call it once all files are staged: a
/// later one can lie at or below its path, so a link there before it could fail a pack that 2.7.7
/// accepts. A skipped link does not go to a place that `taken` names. A copy there becomes its link.
pub(crate) fn correct_links(
    dest: &Path,
    mode: SymlinkMode,
    flag: &str,
    misjudged: &[(AddFile, PathBuf)],
    taken: impl Fn(&Path) -> bool,
) -> Vec<String> {
    let mut warnings = Vec::new();
    for (file, value) in misjudged {
        let skips = mode == SymlinkMode::SkipUnsafe;
        // It can go through one that could not be placed.
        if !would_lead(dest, &file.dst, value, &mut Links::new()) {
            warnings.extend(skips.then(|| skipped_link(flag, file, value)));
            continue;
        }
        let linked = if skips {
            place_skipped_link(dest, &file.dst, value, &taken)
        } else {
            replace_with_link(dest, &file.dst, value)
        };
        if let Err(e) = linked {
            warnings.push(format!(
                "{flag}: cannot keep {} as a symlink to {}: {e:#}",
                printable(&file.dst),
                printable(value)
            ));
        }
    }
    warnings
}

fn place_skipped_link(
    dest: &Path,
    image: &Path,
    value: &Path,
    taken: impl Fn(&Path) -> bool,
) -> Result<()> {
    if is_staged(dest, image) {
        bail!("the image has something else at that path");
    }
    let at = resolved(dest, image)?;
    if taken(&at) {
        bail!("the package records need that path");
    }
    place_symlink(dest, &at, value)
}

fn replace_with_link(dest: &Path, image: &Path, value: &Path) -> Result<()> {
    let at = staged_path(dest, image, false)?;
    let mut names = tempfile::Builder::new();
    make_sibling(&at, names.prefix(".scratchsmith-"), |names, dir| {
        names.make_in(dir, |tmp| std::os::unix::fs::symlink(value, tmp))
    })?
    .persist(&at)?;
    note_cleared(&at, 0);
    Ok(())
}

/// The warnings for the `--add-file` links in the tree that lead to nothing there. Ask once all
/// files are staged, because any of them can be a link's target.
pub(crate) fn dangling_links(dest: &Path, files: &[AddFile]) -> Vec<String> {
    let warning = |file: &AddFile| {
        let value = std::fs::read_link(staged_path(dest, &file.dst, false).ok()?).ok()?;
        if leads_somewhere(dest, &file.dst, &Links::new()) {
            return None;
        }
        let dir = file.dst.parent().unwrap_or(Path::new("/"));
        // The target can be a link that dangles itself.
        let why = if is_staged(dest, &dir.join(&value)) {
            "leads to nothing in the image"
        } else {
            "is not in the image"
        };
        Some(format!(
            "--add-file: {} is a symlink to {}, which {why}, so it will dangle",
            printable(&file.dst),
            printable(&value)
        ))
    };
    files.iter().filter_map(warning).collect()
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

// Whether a link at `image` with this value would lead to something in the tree, read as the image reads
// it, with `later` in the tree too. If so, it joins them.
fn would_lead(dest: &Path, image: &Path, value: &Path, later: &mut Links) -> bool {
    let (Some(dir), Some(name)) = (image.parent(), image.file_name()) else {
        return false;
    };
    let Ok(dir) = image_dir_with(dest, dir, None, later, &mut 0) else {
        return false;
    };
    let at = dir.join(name);
    let first = later.insert(at.clone(), value.to_path_buf());
    let leads = leads_somewhere(dest, &at, later);
    match first {
        // The first entry of a path takes it.
        Some(first) => {
            later.insert(at, first);
        }
        None if !leads => {
            later.remove(&at);
        }
        None => {}
    }
    leads
}

// Resolve a link value the way the image will read it, LEXICALLY: `.` drops and `..` pops,
// and a pop at the root stays at the root. Joining without this leaves the `..` for the
// kernel, so `../../../../usr/lib/x.so` walks out of the staging root and the "is it in the
// image" probe gets answered by the HOST filesystem. A staging decision must never read
// host state that way. The inverse matters too: `/etc/../usr/x` must answer for `/usr/x`,
// not miss because `dest/etc` does not exist yet.
pub(crate) fn lexical_image_path(base_dir: &Path, value: &Path) -> PathBuf {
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
pub(crate) fn relative_link_value(from_dir: &Path, target: &Path) -> PathBuf {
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

/// The value that leads from the staged link at `image`, in a directory reached through no link, to
/// the place where the image's own value leads. It is relative and goes through no other link on the
/// way, so the host reads it as the image does. `None` if the directory of that place is not in the
/// image.
///
/// Public for the `ld_cache` fuzz target, not a stable API.
#[doc(hidden)]
#[must_use]
pub fn link_value_inside(dest: &Path, image: &Path) -> Option<PathBuf> {
    let dir = image.parent()?;
    let value = std::fs::read_link(under(dest, image)).ok()?;
    let target = staged_path(dest, &dir.join(value), false).ok()?;
    if target != dest && !target.parent()?.is_dir() {
        return None;
    }
    let target = Path::new("/").join(target.strip_prefix(dest).ok()?);
    let value = relative_link_value(dir, &target);
    // A link has no empty value.
    Some(if value.as_os_str().is_empty() {
        ".".into()
    } else {
        value
    })
}

// Create a symlink at an image path, carrying the value verbatim so a relative link stays
// relative (an absolute one would break the moment the image root moves). A value that
// `relative_link_value` did not make can lead a tool on the host out of the tree. So a new call with
// one must count in `kept_links` of `src/pack/view.rs`, or syft and grype can read files of the host.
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
            // else in the tree, such as an --add-file. Not usage.
            bail!(
                "--locale: {shown} is already in the image; --locale will not replace what is \
                 staged there"
            );
        }
        let target = staged_path(dest, &image, true)?;
        let is_dir = |path: &Path| meta_of(path).is_some_and(|meta| meta.is_dir());
        if !crate::resolver::is_host(root) {
            let at = root.join(image.strip_prefix("/").unwrap_or(&image));
            let (dir, unread) =
                note_unread(|| crate::resolver::canonical_in(root, &at).filter(|dir| is_dir(dir)));
            if let Some(dir) = dir {
                copy_dir_into(root, &dir, &target).with_context(|| {
                    format!("--locale: staging {shown} from {}", printable(&dir))
                })?;
                continue;
            }
            let why = unread.map_or_else(
                || format!("{} has no {LOCALE_ROOT}/{shown}", root_option(root)),
                |unread| unread.to_string(),
            );
            let text = format!(
                "--locale {shown}: {why}, so it comes from this host, and the root's libc may not \
                 read it. Compile it in the root to match"
            );
            warnings.push(advice_on(root, text));
        }
        let host_dir = host.join(LOCALE_ROOT.trim_start_matches('/')).join(name);
        let (there, unread) = note_unread(|| is_dir(&host_dir));
        if there {
            copy_dir_into(Path::new("/"), &host_dir, &target).with_context(|| {
                format!("--locale: staging {shown} from {}", printable(&host_dir))
            })?;
            continue;
        }
        warnings.extend(
            unread.map(|unread| {
                format!("--locale {shown}: {unread}, so localedef compiles the locale")
            }),
        );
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
    let out = crate::proc::tool(program)
        .arg("--no-archive")
        .arg("-i")
        .arg(&input)
        .arg("-f")
        .arg(&charmap)
        // The path starts with `-` for a stage in place in such an `--output`.
        .arg("--")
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
            out.set_permissions(staged_mode(meta.mode()))
                .with_context(copying)?;
            note_cleared(&to, meta.mode());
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
    /// How many of `warnings` are the line of every static program (`no NSS modules staged`). Only
    /// that one does not keep a refused smoke run at exit 0.
    pub(crate) routine: usize,
    /// For the warnings of [`stage_runtime_extras_over`], from [`stage_with_includes`] only.
    pub(crate) starts: Starts,
    // What the check of each NSS module read.
    nss_modules: Vec<(String, crate::resolver::ElfInfo)>,
}

impl IncludeReport {
    // A warning for each NSS module that does not fit the program `binary`. Not against libc, which can be the
    // one that does not fit.
    pub(crate) fn print_nss_misfits(&self, binary: &Path, main: &crate::resolver::ElfInfo) {
        for (name, module) in &self.nss_modules {
            if let Some(warning) = crate::resolver::nss_misfit(name, module, binary, main) {
                crate::stderr::once(format_args!("warning: {warning}"));
            }
        }
    }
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
    // This entry point has no report for the warnings.
    let _ = configure_loader(dest, resolution)?;
    Ok(tree)
}

/// Where the binary and its link land in the image. Named fields, so `at` and `named` cannot
/// be swapped by position.
#[derive(Debug, Clone, Copy)]
pub struct Placement<'a> {
    /// How links among the resolved files are kept (`--symlinks`).
    pub symlinks: SymlinkMode,
    /// Places the binary at this image path instead of its own, for a program in a
    /// temporary directory (`pack go`, `pack github`). Its libraries are already resolved from there.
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
    let (tree, starts) = stage_files_at(binary, resolution, dest, opts.place)?;
    let mut hooks = NssHooks::none();
    let mut includes =
        stage_default_includes_with(resolution, dest, *opts.nss, starts, &mut hooks)?;
    let configs: Vec<&Path> = match &resolution.musl {
        Some(search) => search.path_files().map(|(path, _)| path).collect(),
        None => LOADER_FILES.map(Path::new).to_vec(),
    };
    let configure = || configure_loader(dest, resolution);
    let unlisted = includes.starts.generate(dest, &configs, configure)?;
    includes.warnings.extend(unlisted);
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
    let mut hooks = NssHooks::none();
    stage_default_includes_with(resolution, dest, *nss, Starts::default(), &mut hooks)
}

// Where the race tests swap or rewrite an NSS module (TASK-410, TASK-562). Non-test callers
// pass no-ops.
struct NssHooks<W, C> {
    // Between the walk of a module's links and its open.
    after_walk: W,
    // Between a module's check and its copy.
    after_check: C,
}

impl NssHooks<fn(&Path), fn(&Path)> {
    fn none() -> Self {
        NssHooks {
            after_walk: |_| {},
            after_check: |_| {},
        }
    }
}

fn stage_default_includes_with(
    resolution: &Resolution,
    dest: &Path,
    nss: NssSelection,
    starts: Starts,
    hooks: &mut NssHooks<impl FnMut(&Path), impl FnMut(&Path)>,
) -> Result<IncludeReport> {
    let mut report = IncludeReport {
        starts,
        ..IncludeReport::default()
    };

    // musl has no NSS and reads passwd and group itself, so a musl image gets the two files
    // and nothing else here, whatever `nss` selects.
    if resolution.musl.is_some() {
        write_user_db(dest, &mut report)?;
        return Ok(report);
    }

    if let Some(body) = nss.nsswitch() {
        let at = Path::new("/etc/nsswitch.conf");
        let write = || write_into(dest, at, body.as_bytes());
        report.starts.generate(dest, &[at], write)?;
        crate::verbose::line(|| "wrote /etc/nsswitch.conf".to_string());
        report.staged.push(PathBuf::from("/etc/nsswitch.conf"));
    }

    // NSS modules live beside libc; without libc (a static binary) there is nothing
    // to match against, so there is nothing to do here.
    let modules = nss.modules();
    if !modules.is_empty() {
        if let Some(libc) = glibc(resolution) {
            stage_nss_modules(resolution, dest, libc, &modules, &mut report, hooks)?;
        } else {
            // Said plainly, not as a fault: a default `pack go` program is static.
            report.warnings.push(
                "no NSS modules staged: the binary links no libc, as a static program such as a \
                 Go program built without cgo does"
                    .into(),
            );
            // The line is about every static program and says nothing about a start, so it does not keep the
            // smoke-run of a refused program at exit 0 (`pack::to_engine`).
            report.routine += 1;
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
    let (opened, unread) = note_unread(|| open_nss_module(resolution, src, &mut hooks.after_walk));
    let Some((file, real)) = opened? else {
        report.warnings.push(unread.map_or_else(
            || format!("NSS module not found: {name}"),
            |unread| format!("the NSS module {name} is not staged: {unread}"),
        ));
        return Ok(());
    };
    let (checked, info) = check_nss_module(name, &real, &file, libc_info)?;
    report.nss_modules.push((name.to_string(), info));
    (hooks.after_check)(&real);
    let image = resolution.image_path(src);
    // Before glibc 2.34, `libresolv.so.2` is a link to `libresolv-2.27.so`. If that is a library of the
    // binary, it is staged at its own path, and the module is a link to it (TASK-1103).
    if let Some(staged) = link_to_library(resolution, dest, &image, &real)? {
        check_staged_nss(name, &real, &staged, libc_info)?;
        crate::verbose::line(|| format!("the NSS module {} is staged", src.display()));
        report.staged.push(src.to_path_buf());
        return Ok(());
    }
    // A module that is also a library of the binary (libresolv, or a libnss_*
    // in its DT_NEEDED) can land on the same image path as that library, so it
    // copies from the same pin, or this copy would replace the pinned one
    // (TASK-405). Any other copies from the file just checked, never opened
    // again by name.
    let pin = resolution.pins.get(&real);
    let starts = &mut report.starts;
    let staged = starts.replace(dest, &real, &image, || match pin {
        Some(pin) => copy_pinned(&real, Some(pin), root, dest, &image),
        None => copy_from_handle(&real, &file, None, dest, &image),
    })?;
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

// Make `image` lead to the library `real` of the binary, staged at another path. Returns the staged file,
// or `None` if there is no such library, another one replaced it (see `stage_libs`), or something else is
// at `image`.
fn link_to_library(
    resolution: &Resolution,
    dest: &Path,
    image: &Path,
    real: &Path,
) -> Result<Option<PathBuf>> {
    let library = resolution.image_path(real);
    let mut libs = resolution.libs.iter().rev();
    let last = libs.find(|lib| resolution.image_path(&lib.path) == library);
    if library == image || last.is_none_or(|lib| lib.path != real) {
        return Ok(None);
    }
    link_found_path(dest, image, &library)?;
    let staged = opened_file(dest, image);
    Ok(staged.filter(|staged| opened_file(dest, &library).as_ref() == Some(staged)))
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
        crate::resolver::real_of(src)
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
        let at = Path::new(path);
        let write = || write_into(dest, at, body.as_bytes());
        report.starts.generate(dest, &[at], write)?;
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

impl SizeReport {
    /// Add `entries` to the list and to the totals.
    pub(crate) fn add(&mut self, entries: Vec<SizeEntry>) {
        for entry in &entries {
            self.total_before += entry.before;
            self.total_after += entry.after;
        }
        self.entries.extend(entries);
    }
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
    let sizes_before = measure_and_strip(&targets, strip)?;
    // Strip first (a smaller input compresses better), then UPX the executable.
    if upx {
        run_upx(&binary).map_err(|e| tool_failed(Some("upx"), e))?;
    }
    report.add(size_entries(targets, sizes_before)?);
    Ok(report)
}

// The size of each target before the strip.
fn measure_and_strip(targets: &[(PathBuf, String)], strip: Option<&str>) -> Result<Vec<u64>> {
    // Measure everything before any strip, so one batched strip call serves all files.
    let mut sizes_before = Vec::with_capacity(targets.len());
    let mut elves = Vec::new();
    for (path, _) in targets {
        sizes_before.push(std::fs::metadata(path)?.len());
        // A non-ELF `--include` (a plugin's data file) is in `libs` by design. strip rejects
        // it ("file format not recognized"), so it ships byte-identical instead.
        if strip.is_some() && is_elf(path)? {
            elves.push(path.as_path());
        }
    }
    if let Some(program) = strip {
        strip_all(program, &elves, crate::proc::exec_args_budget())
            .map_err(|e| tool_failed(Some(program), e))?;
    }
    Ok(sizes_before)
}

fn size_entries(targets: Vec<(PathBuf, String)>, sizes_before: Vec<u64>) -> Result<Vec<SizeEntry>> {
    let sizes = targets.into_iter().zip(sizes_before);
    let entries = sizes.map(|((at, path), before)| {
        let after = std::fs::metadata(&at)?.len();
        Ok(SizeEntry {
            path,
            before,
            after,
        })
    });
    entries.collect()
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
    let mut targets = vec![(binary.to_path_buf(), display_image_path(dest, binary))];
    targets.extend(lib_targets(dest, tree.loader.as_deref(), resolution)?);
    for module in extra {
        if is_shared_object_name(module) {
            let image = resolution.image_path(module);
            let staged = staged_path(dest, &image, false)?;
            // A link leads to a library counted above.
            if !staged.is_symlink() {
                targets.push((staged, display_image_path(dest, &under(dest, &image))));
            }
        }
    }
    // A module can be a library too, and under `--sysroot` one file can replace another in the image.
    let mut seen = BTreeSet::new();
    targets.retain(|(staged, _)| seen.insert(staged.clone()));
    Ok(targets)
}

// The targets of `size_targets` for the loader, staged at `loader`, and the libraries.
fn lib_targets(
    dest: &Path,
    loader: Option<&Path>,
    resolution: &Resolution,
) -> Result<Vec<(PathBuf, String)>> {
    let mut targets = Vec::new();
    // Measure the loader where stage_loader put it (strip rewrites in place, so never the
    // raw join), but keep reporting it by its PT_INTERP string, as `interpreter` does.
    match (loader, &resolution.interpreter) {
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
        if loader.is_some() && is_loader_alias(resolution, lib) {
            continue;
        }
        let image = resolution.image_path(&lib.path);
        let staged = staged_path(dest, &image, false)?;
        targets.push((staged, display_image_path(dest, &under(dest, &image))));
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
        let out = crate::proc::tool(program)
            // The `--` as in `compile_locale_with`.
            .args(["--strip-unneeded", "--"])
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

/// Run `program flag -- path`, rewriting the file in place, and fail loudly either way.
///
/// Both tools are absent on many hosts, so a spawn failure carries `hint` rather than a bare
/// "No such file or directory", and a non-zero exit carries the tool's own stderr rather than
/// a panic. The two call sites differ only in the program, the flag and that hint.
fn run_in_place(program: &str, flag: &str, path: &Path, hint: &str) -> Result<()> {
    let out = crate::proc::tool(program)
        .args([flag, "--"])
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
    note_cleared(staged, 0);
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
// not hold the module open, and what it read.
// `file` is `real`, open. Nothing here opens a path.
fn check_nss_module(
    name: &str,
    real: &Path,
    file: &std::fs::File,
    libc: &crate::resolver::ElfInfo,
) -> Result<([u8; 32], crate::resolver::ElfInfo)> {
    use std::io::Read;
    let refuse = |what: &str| {
        let text = format!(
            "the NSS module `{name}` beside libc resolved to {}, and {what}. Refusing it, \
             because that name can point at any host file. Put glibc's own module there, or \
             leave it out with `--nss`.",
            printable(real)
        );
        anyhow::anyhow!(advice_on(real, text))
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
    let info = crate::resolver::parse_elf_info(&bytes).map_err(|e| {
        if e.is::<crate::resolver::TwoReadings>() {
            refuse(&format!(
                "the loader can read that file in another way: {e:#}"
            ))
        } else {
            refuse(&format!("that file cannot be parsed as an ELF ({e:#})"))
        }
    })?;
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
    Ok((crate::resolver::sha256(&bytes), info))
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
    stage_files_at(binary, resolution, dest, place).map(|(tree, ..)| tree)
}

// With what this and a later copy can replace.
fn stage_files_at(
    binary: &Path,
    resolution: &Resolution,
    dest: &Path,
    place: Placement,
) -> Result<(StagedTree, Starts)> {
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

    let (binary_host, binary_real) = stage_binary(binary, resolution, dest, at)?;
    let mut starts = Starts::default();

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
        if stage_name_link(dest, named, &binary_real)? {
            starts.watch(dest, Start::ProgramLink, &binary_host, named);
        }
    }
    starts.watch(dest, Start::Program, &binary_host, &binary_real);

    let loader = stage_loader_and_libs(resolution, dest, &mut starts)?;

    Ok((
        StagedTree {
            root: dest.to_path_buf(),
            entrypoint: binary_real,
            loader,
            // `pack` sets it from the ELF read it already did, so a read error there fails loud.
            machine: None,
            named,
            named_linked,
        },
        starts,
    ))
}

// The loader, the libraries and the paths that the loader opens them by. Returns where the loader is.
// `starts` gets each of them.
fn stage_loader_and_libs(
    resolution: &Resolution,
    dest: &Path,
    starts: &mut Starts,
) -> Result<Option<PathBuf>> {
    let loader = stage_loader(resolution, dest, starts)?;
    stage_libs(resolution, dest, loader.as_deref(), starts)?;
    for (edge, at, real) in resolution.opened_paths() {
        link_library(resolution, dest, &resolution.image_path(&at), real, starts)
            .with_context(|| soname_context(&edge.soname))?;
    }
    if let Some(search) = &resolution.musl {
        for (at, real) in &search.links {
            link_library(resolution, dest, &resolution.image_path(at), real, starts)?;
        }
    }
    Ok(loader)
}

// `link_found_path` to the library `real`. `starts` gets the link.
fn link_library(
    resolution: &Resolution,
    dest: &Path,
    at: &Path,
    real: &Path,
    starts: &mut Starts,
) -> Result<()> {
    if link_found_path(dest, at, &resolution.image_path(real))? {
        // `at` can have a `..`, and a later copy names the place without it.
        let place = staged_path(dest, at, false)?;
        let place = Path::new("/").join(place.strip_prefix(dest)?);
        starts.watch(dest, Start::LibraryLink, real, &place);
    }
    Ok(())
}

/// Stage what `resolution`, for `machine`, loads and the cache of glibc's loader under `dest`, an empty
/// directory, but not the program itself, and strip it with the program `strip`. The image `image`
/// keeps an `ld.so.cache` that it has. Returns the sizes, by the paths that the report shows, and the
/// warnings for the report.
pub(crate) fn stage_without_program(
    resolution: &Resolution,
    machine: u16,
    dest: &Path,
    image: &Path,
    strip: Option<&str>,
) -> Result<(Vec<SizeEntry>, Vec<String>)> {
    // No library of tini replaces another: all come from the root, where `resolve_tini` places it.
    let loader = stage_loader_and_libs(resolution, dest, &mut Starts::default())?;
    let mut warnings = Vec::new();
    // For musl, `MuslLate` joins the path file with that of the program.
    if resolution.musl.is_none() && !is_staged(image, Path::new("/etc/ld.so.cache")) {
        // `resolution` has no loader if the image has it, so that cannot name the machine.
        let foreign = (machine != crate::resolver::host_machine()).then_some(machine);
        warnings = generate_ld_cache_for(dest, resolution, foreign)?;
    }
    let targets = lib_targets(dest, loader.as_deref(), resolution)?;
    let sizes_before = measure_and_strip(&targets, strip)?;
    Ok((size_entries(targets, sizes_before)?, warnings))
}

/// What [`stage_absent`] and [`MuslLate::stage`] made, in that order.
#[derive(Default)]
pub(crate) struct Made(Vec<MadeEntry>);

struct MadeEntry {
    at: PathBuf,
    // Its device and inode.
    id: (u64, u64),
    // The bytes of the file that it replaced.
    before: Option<Vec<u8>>,
}

impl Made {
    fn note(&mut self, at: PathBuf) {
        self.note_replaced(at, None);
    }

    fn note_replaced(&mut self, at: PathBuf, before: Option<Vec<u8>>) {
        if let Ok(meta) = at.symlink_metadata() {
            let id = (meta.dev(), meta.ino());
            self.0.push(MadeEntry { at, id, before });
        }
    }

    /// Remove it again, or put back what it replaced. What another process put there stays, and so do the
    /// directories above that.
    pub(crate) fn undo(self) -> Result<()> {
        use std::io::ErrorKind::{AlreadyExists, DirectoryNotEmpty, NotADirectory, NotFound};
        for MadeEntry { at, id, before } in self.0.into_iter().rev() {
            note_cleared(&at, 0);
            let removed = at.symlink_metadata().and_then(|meta| {
                if (meta.dev(), meta.ino()) != id {
                    Ok(())
                } else if let Some(before) = before {
                    std::fs::write(&at, before)
                } else if meta.is_dir() {
                    std::fs::remove_dir(&at)
                } else {
                    std::fs::remove_file(&at)
                }
            });
            match removed {
                // Some file systems say that a full directory exists.
                Err(e)
                    if [AlreadyExists, DirectoryNotEmpty, NotADirectory, NotFound]
                        .contains(&e.kind()) => {}
                removed => removed.with_context(|| format!("removing {}", printable(&at)))?,
            }
        }
        Ok(())
    }
}

// `staged_path` with `create`, which notes the directories that it makes, also before an error.
fn make_way(dest: &Path, image: &Path, made: &mut Made) -> Result<PathBuf> {
    let name = image
        .file_name()
        .context("a staged path has no file name")?;
    let dir = image.parent().unwrap_or(Path::new("/"));
    let mut new = Vec::new();
    let dir = image_dir_with(dest, dir, Some(&mut new), &Links::new(), &mut 0);
    for dir in new {
        made.note(dir);
    }
    Ok(under(dest, &dir?.join(name)))
}

/// Put each file and link of the tree `from` in the tree `dest`, and replace nothing. This makes the
/// missing directories on the way, which can change where a link of the user leads. So it checks the
/// result. Each path but those of `config` must then lead to the file that this put there. A file of
/// `config` that is there stays. The kernel opens the loader at `interp`, which can have a `..`.
/// `made` gets what this makes, also before an error.
pub(crate) fn stage_absent(
    from: &Path,
    dest: &Path,
    interp: Option<&Path>,
    config: &[&Path],
    made: &mut Made,
) -> Result<()> {
    let (mut added, mut links) = (BTreeMap::new(), Vec::new());
    // Sorted, so an error names the same path each time.
    for entry in crate::walk(from).sort_by_file_name() {
        let entry = entry.map_err(crate::walk_error)?;
        let kind = entry.file_type();
        if kind.is_dir() {
            continue;
        }
        let image = Path::new("/").join(entry.path().strip_prefix(from)?);
        if kind.is_symlink() {
            links.push(image);
            continue;
        }
        let at = make_way(dest, &image, made)?;
        let is_free = at.symlink_metadata().is_err();
        if is_free {
            made.note(copy_into(entry.path(), from, dest, &image)?);
            // This copy has the cleared mode. The first one, in `from`, read the source.
            let cleared = CLEARED.with_borrow(|modes| modes.get(entry.path()).copied());
            note_cleared(&at, cleared.unwrap_or(0));
        }
        if !config.contains(&image.as_path()) {
            added.insert(image, is_free.then_some(at));
        }
    }
    links.extend(interp.map(Path::to_path_buf));
    // After each file that one can lead to. A directory of `dest` can be a link, so the value is new.
    for image in links {
        let real = end_of_links(from, &image).context("a staged link leads nowhere")?;
        let real = Path::new("/").join(real.strip_prefix(from)?);
        // With its directories there, a `..` shows what the image has at it.
        let link = make_way(dest, &image, made)?;
        if link_found_path(dest, &image, &real)? {
            made.note(link);
        }
        let at = added.get(&real).cloned().flatten();
        added.insert(image, at);
    }
    for (image, at) in added {
        if at.is_none() || opened_file(dest, &image) != at {
            let image = printable(&image);
            bail!("the image has something else at {image}, the path of one of its files");
        }
    }
    Ok(())
}

// Mirror the binary at its real path so any $ORIGIN-relative RPATH still resolves;
// that same absolute path is the default entrypoint. Returns the real path and that image path.
fn stage_binary(
    binary: &Path,
    resolution: &Resolution,
    dest: &Path,
    at: Option<&Path>,
) -> Result<(PathBuf, PathBuf)> {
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
    Ok((binary_host, binary_real))
}

// Link the name the user gave to the staged binary, unless that path is staged already. Returns whether it
// made the link.
fn stage_name_link(dest: &Path, named: &Path, binary_real: &Path) -> Result<bool> {
    let is_free = !is_staged(dest, named);
    if is_free {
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
    Ok(is_free)
}

// The kernel execs PT_INTERP verbatim, so the loader must live where that path resolves.
// Returns where it was staged. `starts` gets it too.
fn stage_loader(
    resolution: &Resolution,
    dest: &Path,
    starts: &mut Starts,
) -> Result<Option<PathBuf>> {
    let loader = match &resolution.interpreter {
        Some(interp) => {
            let target = interp_target(dest, &interp.image_path)?;
            let pin = resolution.pins.get(&interp.source);
            let staged = starts.replace(dest, &interp.source, &target, || {
                copy_pinned(&interp.source, pin, resolution.root(), dest, &target)
            })?;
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
            starts.watch(dest, Start::Loader, &interp.source, &target);
            Some(target)
        }
        None => None,
    };
    Ok(loader)
}

// Each library: place the real file, then recreate the soname symlink the loader
// looks up when the real file name differs (the versioned-soname case). `libs` keeps one name
// per file, so `stage_files_at` links the paths that every other name opens. Under `--sysroot`, a
// library of the root and one outside it can have one path in the image. The last one stays. `starts`
// notes each library and its link, and one that takes the path of another file.
fn stage_libs(
    resolution: &Resolution,
    dest: &Path,
    loader: Option<&Path>,
    starts: &mut Starts,
) -> Result<()> {
    for lib in &resolution.libs {
        let image = resolution.image_path(&lib.path);
        starts.replace(dest, &lib.path, &image, || {
            stage_lib(resolution, dest, lib, &image, loader)
        })?;
        starts.watch(dest, Start::Library, &lib.path, &image);
        // `./libx.so` too: ld.so.cache can then answer the bare name of a file with no DT_SONAME.
        let bare = lib.soname.strip_prefix("./").unwrap_or(&lib.soname);
        if crate::resolver::is_bare(bare) {
            let dir = image.parent().context("library has no parent dir")?;
            link_library(resolution, dest, &dir.join(bare), &lib.path, starts)
                .with_context(|| soname_context(&lib.soname))?;
        }
    }
    Ok(())
}

// `None` if the staged copy cannot be read, which its mode can cause.
fn staged_digest(dest: &Path, image: &Path) -> Option<[u8; 32]> {
    let bytes = std::fs::read(staged_path(dest, image, false).ok()?).ok()?;
    Some(crate::resolver::sha256(&bytes))
}

fn stage_lib(
    resolution: &Resolution,
    dest: &Path,
    lib: &ResolvedLib,
    image: &Path,
    loader: Option<&Path>,
) -> Result<()> {
    // On a merged-/usr host the loader has two names: PT_INTERP (`/lib64/...`) and the
    // real path libc's DT_NEEDED resolves to. One host file stays one file in the image.
    if let Some(loader) = loader.filter(|_| is_loader_alias(resolution, lib)) {
        link_to_loader(dest, image, loader)?;
        crate::verbose::line(|| format!("linked {} to the interpreter", lib.path.display()));
    } else {
        let pin = resolution.pins.get(&lib.path);
        let staged = copy_pinned(&lib.path, pin, resolution.root(), dest, image)?;
        let digest = resolution.pins.digest(&lib.path);
        check_staged_digest(&lib.path, &staged, digest)?;
        if !resolution.pins.holds(&lib.path) {
            let e_type = resolution.elf_types.get(&lib.path).copied();
            check_staged_copy(&lib.path, &staged, e_type)?;
        }
        crate::verbose::line(|| format!("staged {}", lib.path.display()));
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
    let mut made = Vec::new();
    image_dir_with(
        dest,
        dir,
        create.then_some(&mut made),
        &Links::new(),
        &mut 0,
    )
}

// The value in `later` of the link at `place`, unless a later entry put a directory or a link there. A
// regular file there is the link's own copy.
fn later_value(dest: &Path, later: &Links, place: &Path) -> Option<PathBuf> {
    let value = later.get(place)?;
    let meta = under(dest, place).symlink_metadata();
    meta.map_or(true, |meta| meta.is_file())
        .then(|| value.clone())
}

// `image_dir`, with `later` and their directories in the tree too. `links` counts the links on the way.
// `create` gets the host path of each directory that this makes.
fn image_dir_with(
    dest: &Path,
    dir: &Path,
    mut create: Option<&mut Vec<PathBuf>>,
    later: &Links,
    links: &mut usize,
) -> Result<PathBuf> {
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
    if create.is_some() {
        std::fs::create_dir_all(dest).with_context(|| format!("creating {}", printable(dest)))?;
    }
    let mut todo = Vec::new();
    push(&mut todo, dir);
    let mut at = PathBuf::from("/");
    let mut missing = false;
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
                let value = later_value(dest, later, &next);
                match host.symlink_metadata() {
                    meta if value.is_some()
                        || meta.as_ref().is_ok_and(std::fs::Metadata::is_symlink) =>
                    {
                        *links += 1;
                        if *links > MAX_LINKS {
                            bail!("{}: too many levels of links", shown(&next));
                        }
                        let value = value
                            .map_or_else(|| std::fs::read_link(&host), Ok)
                            .with_context(|| format!("reading the link {}", printable(&host)))?;
                        // A relative value resolves against `at`, the link's own directory.
                        push(&mut todo, &value);
                    }
                    Ok(m) if m.is_dir() => at = next,
                    Ok(_) => bail!("{} is not a directory in the image", shown(&next)),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        if let Some(made) = &mut create {
                            std::fs::create_dir(&host)
                                .with_context(|| format!("creating {}", printable(&host)))?;
                            made.push(host);
                        } else {
                            missing = !later.keys().any(|at| at.starts_with(&next));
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
// packs. Returns warnings for the report.
fn configure_loader(dest: &Path, resolution: &Resolution) -> Result<Vec<String>> {
    match &resolution.musl {
        Some(search) => {
            let mut warnings = Vec::new();
            for (path_file, dirs, _) in search.image_lists().filter(|(.., before)| *before) {
                warnings.extend(write_musl_path_file(dest, path_file, dirs)?);
            }
            Ok(warnings)
        }
        None if is_static(resolution) => {
            crate::verbose::line(|| "no loader cache: the binary is static".to_string());
            Ok(Vec::new())
        }
        None => generate_ld_cache(dest, resolution),
    }
}

// No loader and no library to load, the packed binary's or an `--add-binary` one's.
fn is_static(resolution: &Resolution) -> bool {
    resolution.interpreter.is_none() && resolution.libs.is_empty()
}

// `dirs` without those whose name holds a line break, and these. A list holds one directory per
// line, so such a name would add lines of its own, and glibc's ldconfig reads an `include` line there
// as an instruction.
fn listable(dirs: impl IntoIterator<Item = PathBuf>) -> (Vec<PathBuf>, Vec<PathBuf>) {
    dirs.into_iter()
        .partition(|dir| !dir.as_os_str().as_bytes().contains(&b'\n'))
}

// A warning for each directory that `list` leaves out, and its deprecation, on standard error like
// every other.
fn left_out_warnings(left_out: &[PathBuf], list: &Path) -> Vec<String> {
    let warning = |dir: &PathBuf| {
        let dir = printable(dir);
        crate::stderr::once(format_args!(
            "warning: a library directory whose name holds a line break is deprecated, and 3.0 will \
             refuse it. Rename the directory {dir}"
        ));
        format!(
            "the name of the directory {dir} holds a line break, so {} leaves it out, and the \
             loader may not find a library there. Rename the directory.",
            printable(list)
        )
    };
    left_out.iter().map(warning).collect()
}

// `dirs` as the body of a list, one per line. The raw bytes, as the loader and ldconfig read them:
// `display()` would turn a non-UTF-8 name into U+FFFD.
fn lines(dirs: &[PathBuf]) -> Vec<u8> {
    dirs.iter()
        .flat_map(|d| d.as_os_str().as_bytes().iter().chain(b"\n"))
        .copied()
        .collect()
}

/// What comes after the files of the user: `MuslSearch::late_links`, each link to the loader that the image
/// still lacks, and each path file of `MuslSearch::image_lists`. A file of the user stays. A path file that `pack` wrote, also an early one that
/// `image_lists` flags, is replaced if tini adds directories: the loader reads that one file for the program
/// and for tini. A failure is only a warning, so that no pack fails that did not with 2.11.0.
///
/// A link whose name another file of the image has is left out. The loader could open the link in place of
/// that file, by a path file of the user, `LD_LIBRARY_PATH` or the search path of another program. So this
/// comes after the files of the user and those of tini.
#[derive(Default)]
pub(crate) struct MuslLate {
    links: Vec<(PathBuf, PathBuf)>,
    search: Option<MuslSearch>,
    // The path files in the image that are not the user's, because `configure_loader` wrote them.
    own: HashSet<PathBuf>,
}

impl MuslLate {
    pub(crate) fn of(resolution: &Resolution) -> Self {
        let Some(search) = &resolution.musl else {
            return Self::default();
        };
        // The image can have the loader only at the path of PT_INTERP.
        let interp = resolution.interpreter.as_ref();
        let is_loader = |real: &PathBuf| interp.is_some_and(|interp| interp.source == *real);
        let in_image = |real: &PathBuf| match interp {
            Some(interp) if is_loader(real) => Path::new("/").join(&interp.image_path),
            _ => resolution.image_path(real),
        };
        // A link to the loader comes here too if the image does not have it where its real file is, or tini
        // needs it.
        let opened = resolution.opened_paths();
        let opened: Vec<_> = opened.map(|(_, at, real)| (at, real.into())).collect();
        let early = search.links.iter().chain(&opened);
        let links = (search.late_links.iter()).chain(early.filter(|(_, real)| is_loader(real)));
        let own = search.image_lists().filter(|(.., before)| *before);
        Self {
            links: links
                .map(|(at, real)| (resolution.image_path(at), in_image(real)))
                .collect(),
            own: own.map(|(file, ..)| file.into()).collect(),
            search: Some(search.clone()),
        }
    }

    /// The links of both, and one value for each path file from both searches. The loader reads that file for
    /// the program and for tini.
    pub(crate) fn with_tini(&self, tini: &Resolution) -> Self {
        let mut both = Resolution {
            musl: self.search.clone().or_else(|| tini.musl.clone()),
            ..Resolution::default()
        };
        both.merge(tini.clone());
        Self {
            links: [self.links.clone(), Self::of(tini).links].concat(),
            search: both.musl,
            own: self.own.clone(),
        }
    }

    /// `made` gets what this makes. Returns the warnings.
    pub(crate) fn stage(&self, dest: &Path, made: &mut Made) -> Vec<String> {
        let lacks = |at: &Path, is_own: bool, error: &anyhow::Error| {
            let (at, error) = (printable(at), format!("{error:#}"));
            let what = if is_own {
                format!("{at} in the image does not list the directories of tini, so tini")
            } else {
                format!("the image has no {at}, so a program that needs it")
            };
            format!(
                "{what} may not start, or can load another copy of a library than here: {}",
                crate::display::escape_if_line_breaking(&error)
            )
        };
        let mut warnings = Vec::new();
        // One walk of the image for all links, and none without one.
        let mut named = None;
        for (at, to) in &self.links {
            if is_staged(dest, at) || !is_staged(dest, to) {
                continue;
            }
            let mut link = || {
                let named = named.get_or_insert_with(|| paths_by_name(dest));
                let named = named.as_mut().map_err(|error| anyhow!("{error:#}"))?;
                let name = at.file_name().context("a link has no file name")?;
                let named = named.entry(name.into()).or_default();
                let to_opened = opened_file(dest, to);
                let is_other = |other: &&PathBuf| {
                    let opened = opened_file(dest, other);
                    opened.is_some() && opened != to_opened
                };
                if let Some(other) = named.iter().find(is_other) {
                    bail!("it has another file of that name, at {}", printable(other));
                }
                let link = make_way(dest, at, made)?;
                if link_found_path(dest, at, to)? {
                    made.note(link);
                    // The next link can have the same name.
                    named.push(at.clone());
                }
                Ok(())
            };
            if let Err(error) = link() {
                // Two programs can need one link.
                let warning = lacks(at, false, &error);
                if !warnings.contains(&warning) {
                    warnings.push(warning);
                }
            }
        }
        let lists = self.search.iter().flat_map(MuslSearch::image_lists);
        for (file, dirs, _) in lists {
            let is_own = self.own.contains(file);
            if !is_own && is_staged(dest, file) {
                continue;
            }
            let written = make_way(dest, file, made).and_then(|at| {
                let read =
                    || std::fs::read(&at).with_context(|| format!("reading {}", printable(file)));
                let before = is_own.then(read).transpose()?;
                if before.as_ref() == Some(&lines(&listable(dirs.clone()).0)) {
                    return Ok(Vec::new());
                }
                let warnings = write_musl_path_file(dest, file, dirs)?;
                made.note_replaced(at, before);
                Ok(warnings)
            });
            warnings.extend(written.unwrap_or_else(|error| vec![lacks(file, is_own, &error)]));
        }
        warnings
    }
}

/// Each path in the image by its file name. Sorted, so a warning names the same path each time.
pub(crate) fn paths_by_name(dest: &Path) -> Result<HashMap<OsString, Vec<PathBuf>>> {
    let mut named: HashMap<_, Vec<_>> = HashMap::new();
    for entry in crate::walk(dest).sort_by_file_name() {
        let entry = entry.map_err(crate::walk_error)?;
        let at = Path::new("/").join(entry.path().strip_prefix(dest)?);
        let name = entry.file_name().to_os_string();
        named.entry(name).or_default().push(at);
    }
    Ok(named)
}

// Write musl's search path file with `dirs`, one per line. A library found through the
// binary's own search path needs no entry, because that search path works in the image too.
fn write_musl_path_file(dest: &Path, path_file: &Path, dirs: Vec<PathBuf>) -> Result<Vec<String>> {
    let (dirs, left_out) = listable(dirs);
    let warnings = left_out_warnings(&left_out, path_file);
    write_into(dest, path_file, &lines(&dirs))?;
    crate::verbose::line(|| {
        format!(
            "wrote {} for {}",
            path_file.display(),
            dirs.iter()
                .map(|d| d.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )
    });
    Ok(warnings)
}

// What `generate_ld_cache` writes.
const LOADER_FILES: [&str; 2] = ["/etc/ld.so.conf", "/etc/ld.so.cache"];

// Regenerate /etc/ld.so.cache inside the staged root. A fresh root has no
// ld.so.conf, so make the soname links, write one listing every dir we staged into, then let
// ldconfig (which knows the glibc cache format) build the cache against that root. The host's
// ldconfig skips libraries of another architecture, so for a loader of another
// architecture the cache is built in Rust instead (`ldcache`). So it is with `--sysroot`, where the
// image must not depend on the host's ldconfig (`writes_own_cache`). The dirs are sorted, unless a
// `glibc-hwcaps` copy could then hide its baseline (`hwcaps_order`), or the loader would take
// another copy of a library than the resolver (`ldcache::search_order`).
fn generate_ld_cache(dest: &Path, resolution: &Resolution) -> Result<Vec<String>> {
    generate_ld_cache_for(dest, resolution, foreign_loader(resolution))
}

// The same with the loader's machine given, if it is not this host's.
fn generate_ld_cache_for(
    dest: &Path,
    resolution: &Resolution,
    foreign: Option<u16>,
) -> Result<Vec<String>> {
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

    let needs = cache_needs(dest, resolution);
    let wishes = needs.iter().map(|(e, dir)| (&e.soname[..], dir.as_path()));
    let needed = |name: &[u8]| needs.iter().any(|(e, _)| e.soname.as_bytes() == name);
    let [conf, cache] = LOADER_FILES.map(Path::new);
    let (cached, copies, mut warnings) = if let Some(machine) = foreign {
        // The cache written here has no mark for a CPU level.
        let by_cpu = hwcaps_order(resolution, dirs, |_| false);
        let all = by_cpu.dirs;
        let wishes = wishes.chain(by_cpu.wishes.iter().map(|(name, dir)| (&name[..], &**dir)));
        let mut entries = crate::ldcache::scan(dest, &all, machine)?;
        let ordered = crate::ldcache::search_order(&all, &entries, machine, wishes);
        crate::ldcache::reorder(&mut entries, &ordered, machine);
        // This cache takes a directory of any name, so the loader misses nothing.
        let (listed, _) = listable(ordered.clone());
        write_into(dest, conf, &lines(&listed))?;
        write_into(dest, cache, &crate::ldcache::encode(&entries)?)?;
        (ordered, by_cpu.copies, Vec::new())
    } else {
        let (listed, mut left_out) = listable(dirs);
        let by_cpu = hwcaps_order(resolution, listed.into_iter().collect(), |n| !needed(n));
        // A directory that holds `glibc-hwcaps` is new in the list, and its name can hold a line break.
        let (listed, unlisted) = listable(by_cpu.dirs);
        left_out.extend(unlisted);
        left_out.sort();
        left_out.dedup();
        let warnings = left_out_warnings(&left_out, conf);
        let wishes = wishes.chain(by_cpu.wishes.iter().map(|(name, dir)| (&name[..], &**dir)));
        refuse_climbing_sonames(dest)?;
        let host = crate::resolver::host_machine();
        let mut scan = crate::ldcache::link_sonames(dest, &listed, host)?;
        let own = writes_own_cache(resolution, host);
        if own {
            // The file is no library for this loader, which refuses it. Before `reorder`, which counts
            // the entries.
            scan.entries.retain(|e| e.flags != 0);
        }
        let ordered = crate::ldcache::search_order(&listed, &scan.entries, host, wishes);
        crate::ldcache::reorder(&mut scan.entries, &ordered, host);
        write_into(dest, conf, &lines(&ordered))?;
        // The order says which level directories get a mark, so this needs another scan.
        if own && has_levels(dest) {
            scan.entries = crate::ldcache::scan_levels(dest, &ordered, host)?;
        }
        if own {
            write_into(dest, cache, &crate::ldcache::encode(&scan.entries)?)?;
        } else if scan.needs_rewrite() {
            // `rewrite` reads the new format only, which is not the default before glibc 2.32.
            run_ldconfig(dest, &["-c", "new"], LDCONFIG_LIMIT)?;
            let at = staged_path(dest, cache, false)?;
            let mut body =
                std::fs::read(&at).with_context(|| format!("reading {}", printable(&at)))?;
            crate::ldcache::rewrite(&mut body, &scan.entries, host, scan.mixed)?;
            write_into(dest, cache, &body)?;
        } else {
            run_ldconfig(dest, &[], LDCONFIG_LIMIT)?;
        }
        (ordered, by_cpu.copies, warnings)
    };

    let cache = staged_path(dest, cache, false)?;
    if !cache.exists() {
        bail!("ldconfig produced no cache at {}", printable(&cache));
    }
    if let Ok(body) = std::fs::read(&cache) {
        let machine = foreign.unwrap_or_else(crate::resolver::host_machine);
        let real = |path: &[u8]| {
            let path = Path::new(std::ffi::OsStr::from_bytes(path));
            crate::resolver::canonical_in(dest, &under(dest, path))
        };
        let one_file = |a: &[u8], b: &[u8]| real(a).is_some_and(|a| Some(a) == real(b));
        let missed = crate::ldcache::missed(&body, machine, one_file);
        warnings.extend(missed_warnings(&missed));
        let copies: BTreeMap<_, _> = copies
            .iter()
            .filter_map(|(staged, at)| Some((real(staged.as_os_str().as_bytes())?, at)))
            .collect();
        let taken = crate::ldcache::without_level(&body, machine);
        let taken = taken.iter().filter_map(|(name, (path, only_level))| {
            let quoted = |text: &OsStr| crate::display::quoted(&text.to_string_lossy());
            let copy = real(path).and_then(|file| Some(copies.get(&file)?.as_os_str()));
            // With only marked entries, the file can be the baseline, by a link in the level directory.
            let path = copy.or_else(|| only_level.then(|| OsStr::from_bytes(path)))?;
            Some(format!(
                "{} for {}",
                quoted(path),
                quoted(OsStr::from_bytes(name))
            ))
        });
        warnings.extend(level_warning(&taken.collect::<Vec<_>>()));
    }
    crate::verbose::line(|| {
        let shown: Vec<_> = cached.iter().map(|d| d.display().to_string()).collect();
        format!("built /etc/ld.so.cache for {}", shown.join(", "))
    });
    Ok(warnings)
}

// Whether the image's cache is written here although its loader is for the architecture of this
// `host`. ldconfig puts its version into the file, so the same `--sysroot` root gave another digest
// on another host.
fn writes_own_cache(resolution: &Resolution, host: u16) -> bool {
    !resolution.sysroot.is_host() && crate::ldcache::has_types(host)
}

// Whether the image can hold a library for a CPU level.
fn has_levels(dest: &Path) -> bool {
    // `refuse_climbing_sonames` failed on an error of this walk.
    let mut staged = crate::walk(dest).into_iter().flatten();
    staged.any(|entry| entry.file_name() == "glibc-hwcaps")
}

// What `hwcaps_order` finds.
struct HwcapsOrder {
    dirs: Vec<PathBuf>,
    // Each name of a level copy that a baseline has too, and the first directory with one. A name that
    // is not UTF-8 is skipped.
    wishes: Vec<(String, PathBuf)>,
    // Where each level copy is in the image, and its path in the level directory.
    copies: Vec<(PathBuf, PathBuf)>,
}

// A library for a CPU level.
struct LevelCopy<'a> {
    // The names that the cache holds for it, in its own directory.
    names: Vec<&'a [u8]>,
    // Its path in the level directory.
    at: PathBuf,
}

// `dirs`, sorted, but a directory goes last if it holds a copy for a CPU level (`level_copy`) and
// sorts before the baseline of it: a CPU without the level would get the copy.
//
// If each name of such copies in the directory has a baseline and `by_level` takes it, the directory that
// holds `glibc-hwcaps` goes before it. The ldconfig of glibc 2.33 and later, and `ldcache::scan_levels`,
// then mark the copies with their level, and a loader as new takes them on a CPU that has it. A copy with no baseline is no
// reason to list that directory, as an older loader does not find a marked copy. If the directory is
// listed anyway, the copies get the mark.
fn hwcaps_order(
    resolution: &Resolution,
    mut dirs: BTreeSet<PathBuf>,
    by_level: impl Fn(&[u8]) -> bool,
) -> HwcapsOrder {
    // For each library, the paths that lead to it, and those at which the image gets a link.
    let mut opened: BTreeMap<&Path, (Vec<PathBuf>, Vec<PathBuf>)> = BTreeMap::new();
    for (edge, at, real) in resolution.opened_paths() {
        let (paths, links) = opened.entry(real).or_default();
        paths.push(edge.searched.clone().unwrap_or_else(|| at.clone()));
        links.push(at);
    }
    // The first directory with each baseline, and the copies in each directory.
    let mut baselines: BTreeMap<&[u8], PathBuf> = BTreeMap::new();
    let mut levels: BTreeMap<PathBuf, Vec<LevelCopy>> = BTreeMap::new();
    let mut staged = Vec::new();
    for lib in &resolution.libs {
        let at = resolution.image_path(&lib.path);
        let Some(dir) = at.parent().filter(|dir| dirs.contains(*dir)) else {
            continue;
        };
        let object = resolution.objects.get(&lib.path);
        let soname = object.and_then(|object| object.info.soname.as_deref());
        let soname = soname.map(str::as_bytes);
        let (paths, links) = opened
            .get(&*lib.path)
            .map_or((&[][..], &[][..]), |(paths, links)| (paths, links));
        // ldconfig can cache a link beside the library under its own name.
        let links = links
            .iter()
            .filter(|at| at.parent() == lib.path.parent() && **at != lib.path)
            .filter_map(|at| crate::ldcache::cached_name(file_name(at), soname, true));
        let mut names: Vec<_> = links.collect();
        names.push(soname.unwrap_or(file_name(&lib.path)));
        if let Some(copy) = level_copy(resolution, &lib.path, paths) {
            let copy = resolution.image_path(copy);
            staged.push((at.clone(), copy.clone()));
            let copies = levels.entry(dir.to_path_buf()).or_default();
            copies.push(LevelCopy { names, at: copy });
            continue;
        }
        for name in names {
            let first = baselines.entry(name).or_insert_with(|| dir.to_path_buf());
            if dir < first.as_path() {
                *first = dir.to_path_buf();
            }
        }
    }
    let (mut unmarked, mut marked, mut wishes) = (Vec::new(), Vec::new(), Vec::new());
    for (dir, copies) in levels {
        let names = || copies.iter().flat_map(|copy| &copy.names);
        if names().any(|name| baselines.get(name) > Some(&dir)) {
            dirs.remove(&dir);
            if names().all(|name| baselines.contains_key(name) && by_level(name)) {
                let holders = copies.iter().filter_map(|copy| copy.at.ancestors().nth(3));
                marked.extend(holders.map(Path::to_path_buf).chain([dir.clone()]));
            } else {
                unmarked.push(dir.clone());
            }
        }
        for name in names() {
            if let (Some(first), Ok(name)) = (baselines.get(name), std::str::from_utf8(name)) {
                wishes.push((name.to_owned(), first.clone()));
            }
        }
    }
    let mut order = Vec::from_iter(dirs);
    for dir in unmarked.into_iter().chain(marked) {
        if !order.contains(&dir) {
            order.push(dir);
        }
    }
    HwcapsOrder {
        dirs: order,
        wishes,
        copies: staged,
    }
}

// The path in a `glibc-hwcaps/<level>` directory of the library `real`, if it is a copy for that
// level. It can be a link there, if nothing opens the library by another one of `paths`. A link to the
// baseline is no such copy.
fn level_copy<'a>(
    resolution: &Resolution,
    real: &'a Path,
    paths: &'a [PathBuf],
) -> Option<&'a Path> {
    use crate::resolver::{canonical_in, hwcaps_baseline};
    if hwcaps_baseline(real).is_some() {
        return Some(real);
    }
    let is_copy = |at: &PathBuf| {
        hwcaps_baseline(at)
            .is_some_and(|name| canonical_in(resolution.root(), &name).as_deref() != Some(real))
    };
    paths
        .first()
        .filter(|_| paths.iter().all(is_copy))
        .map(PathBuf::as_path)
}

// `taken` has each such path with its name in the cache.
fn level_warning(taken: &[String]) -> Option<String> {
    (!taken.is_empty()).then(|| {
        format!(
            "on a CPU without the level of a `glibc-hwcaps` directory, the image's /etc/ld.so.cache leads \
             to no baseline copy for these library names, at most to the file from that directory: {}. A \
             program that opens such a name there can crash, or not find the library. Add a baseline copy \
             with that name by --include, or leave the file from that directory out",
            shown_list(taken)
        )
    })
}

fn file_name(path: &Path) -> &[u8] {
    path.file_name().unwrap_or_default().as_bytes()
}

// At most ten of `names`, and how many more there are.
fn shown_list(names: &[String]) -> String {
    const SHOWN: usize = 10;
    let more = match names.len().saturating_sub(SHOWN) {
        0 => String::new(),
        more => format!(" and {more} more"),
    };
    format!("{}{more}", names[..names.len().min(SHOWN)].join(", "))
}

// One warning for the names that the loader does not find, and two for those of which it opens another
// library: with a long number, and with zeros before a number.
fn missed_warnings(missed: &BTreeMap<Vec<u8>, Option<Vec<u8>>>) -> Vec<String> {
    let quoted = |bytes: &[u8]| crate::display::quoted(&String::from_utf8_lossy(bytes));
    let (mut absent, mut taken, mut zeros) = (Vec::new(), Vec::new(), Vec::new());
    for (name, other) in missed {
        match other {
            None => absent.push(quoted(name)),
            Some(path) => {
                let file = path.rsplit(|b| *b == b'/').next().unwrap_or_default();
                let is_long = [name, file]
                    .into_iter()
                    .any(crate::ldcache::has_long_number);
                let list = if is_long { &mut taken } else { &mut zeros };
                list.push(format!("{} for {}", quoted(path), quoted(name)));
            }
        }
    }
    let why = "It reads a number above 2147483647 in a library name as another number.";
    let then = "Use shorter numbers in the library names.";
    let mut warnings = Vec::new();
    if !absent.is_empty() {
        warnings.push(format!(
            "the loader does not find these libraries in the image's /etc/ld.so.cache: {}. {why} A \
             program that finds one of them only there cannot load it. {then}",
            shown_list(&absent)
        ));
    }
    if !taken.is_empty() {
        warnings.push(format!(
            "the loader can take another library than the one with the name from the image's \
             /etc/ld.so.cache: {}. {why} A program that finds one of these names only there can get \
             the wrong library. {then}",
            shown_list(&taken)
        ));
    }
    if !zeros.is_empty() {
        warnings.push(format!(
            "the loader can take another library than the one with the name from the image's \
             /etc/ld.so.cache: {}. Two names that differ only in zeros before a number, such as \
             lib1.so and lib01.so, are one name for it. A program that finds one of these names only \
             there can get the wrong library. Give one of the two libraries another name",
            shown_list(&zeros)
        ));
    }
    warnings
}

// Each needed name that the loader looks up in the cache, with the directory in the image from which
// it must get it. That is each name that no search entry finds in the staged tree: an entry can lead
// there over a link of the host that the image lacks. What an ELF itself needs goes before an
// `--include`.
fn cache_needs<'a>(dest: &Path, resolution: &'a Resolution) -> Vec<(&'a DepEdge, PathBuf)> {
    let staged = |host: &Path| {
        crate::resolver::canonical_in(dest, &under(dest, &resolution.image_path(host)))
    };
    let mut edges: Vec<_> = resolution.edges.iter().filter(|e| e.beside_file).collect();
    edges.sort_by_key(|e| !e.declared);
    let need = |e: &'a DepEdge| {
        let to =
            e.to.as_deref()
                .filter(|_| crate::resolver::is_bare(&e.soname))?;
        let entry = e.searched_in_image().and_then(staged);
        if entry.is_some() && entry == staged(to) {
            return None;
        }
        Some((e, resolution.image_path(to).parent()?.to_path_buf()))
    };
    edges.into_iter().filter_map(need).collect()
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
pub(crate) fn under(root: &Path, abs: &Path) -> PathBuf {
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
    opened_file(dest, image).is_some()
}

/// The regular file that the image opens at `image`, on the host and with no link on its path.
pub(crate) fn opened_file(dest: &Path, image: &Path) -> Option<PathBuf> {
    end_of_links(dest, image).filter(|end| end.is_file())
}

/// The host path of what `image` leads to, each staged link read inside the image. It is no link, and
/// there can be nothing at it. `None` for a loop, or if a directory on the way is not there.
pub(crate) fn end_of_links(dest: &Path, image: &Path) -> Option<PathBuf> {
    walk_links(dest, image, &Links::new(), false).map(|(end, _)| end)
}

// Whether the image finds something at `image`, with `later` in the tree too.
fn leads_somewhere(dest: &Path, image: &Path, later: &Links) -> bool {
    walk_links(dest, image, later, true).is_some_and(|(end, needs_dir)| {
        end.symlink_metadata()
            .is_ok_and(|meta| meta.is_dir() || !needs_dir)
            // A directory that only the link itself makes is nothing.
            || later.keys().any(|at| at != image && under(dest, at).starts_with(&end))
    })
}

// `end_of_links`, and whether the kernel needs a directory there: the value of a link on the way ends in
// a `/` or `/.`, which `Path` drops. The kernel has one count for all links of a lookup. Without
// `one_count`, each directory on the way has its own, as in 2.7.7.
fn walk_links(
    dest: &Path,
    image: &Path,
    later: &Links,
    one_count: bool,
) -> Option<(PathBuf, bool)> {
    let (mut at, mut needs_dir, mut links) = (image.to_path_buf(), false, 0);
    // The kernel follows 40 links and fails at the next one (ELOOP).
    for _ in 0..=40 {
        if !one_count {
            links = 0;
        }
        let place = match at.file_name() {
            Some(name) => image_dir_with(dest, at.parent()?, None, later, &mut links)
                .ok()?
                .join(name),
            None => image_dir_with(dest, &at, None, later, &mut links).ok()?,
        };
        let host = under(dest, &place);
        let value = later_value(dest, later, &place);
        let Some(value) = value.or_else(|| std::fs::read_link(&host).ok()) else {
            return (links <= 40).then_some((host, needs_dir));
        };
        links += 1;
        let text = value.as_os_str().as_encoded_bytes();
        needs_dir |= text.ends_with(b"/") || text.ends_with(b"/.");
        // A relative value starts at the link's own directory, which the walk resolved.
        at = place.parent().unwrap_or(Path::new("/")).join(value);
    }
    None
}

// Write a generated file at an image path, replacing whatever is there by a rename, as
// `copy_into` does, so a link at that name is swapped out rather than written through.
pub(crate) fn write_into(dest: &Path, image: &Path, body: &[u8]) -> Result<()> {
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

/// What `make` makes in the directory of `target` with a name from `names`, to rename it over `target`.
/// At the end of the longest path that the kernel takes, only a name as short as the one of `target` has
/// room, and `tempfile` would put the `./` of a relative path into the absolute one that it makes.
pub(crate) fn make_sibling<T>(
    target: &Path,
    names: &mut tempfile::Builder,
    make: impl Fn(&tempfile::Builder, &Path) -> std::io::Result<T>,
) -> std::io::Result<T> {
    let at = std::path::absolute(target)?;
    let dir = at.parent().unwrap_or(Path::new(""));
    match make(names, dir) {
        Err(e) if e.kind() == std::io::ErrorKind::InvalidFilename => {
            let room = target.file_name().map_or(0, OsStr::len);
            make(names.prefix("").suffix("").rand_bytes(room.min(6)), dir)
        }
        other => other,
    }
}

// Fill a sibling tempfile of `target` and rename it over the name, so a link or a hard link
// there is replaced, never written through. `fill` writes the bytes and sets the mode; when it
// fails, the tempfile is removed and `target` is left as it was.
fn persist_sibling(
    target: &Path,
    fill: impl FnOnce(&mut tempfile::NamedTempFile) -> Result<()>,
) -> Result<()> {
    let dir = target.parent().context("a staged file has no directory")?;
    let mut names = tempfile::Builder::new();
    let names = names.prefix(".scratchsmith-");
    let mut tmp = make_sibling(target, names, |names, dir| names.tempfile_in(dir))
        .with_context(|| format!("creating a file in {}", printable(dir)))?;
    fill(&mut tmp)?;
    tmp.persist(target)
        .with_context(|| format!("replacing {}", printable(target)))?;
    // What was at the name is gone. A copy records its own source after this.
    note_cleared(target, 0);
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
        note_cleared(&link, 0);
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

// The copy of an open file: to a sibling, renamed over the name, with the bytes and the rwx bits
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
    let mut mode = 0;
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
        mode = meta.mode();
        tmp.as_file()
            .set_permissions(staged_mode(mode))
            .with_context(copying)
    })?;
    note_cleared(&target, mode);
    Ok(target)
}

// The rwx bits of the source and no others: the staged file belongs to the user who packs, so a
// kept setuid or setgid bit would lend that user's identity to whoever can run it.
fn staged_mode(source: u32) -> std::fs::Permissions {
    std::fs::Permissions::from_mode(source & 0o777)
}

// Each staged file whose source had a setuid, setgid or sticky bit, by its host path, with the
// source's mode. Kept per thread, not returned by each copy, so that a pack that fails half-way
// can still name the files it left. By path, so a file staged twice is named once.
// Every copy must run on the thread that calls `take_cleared`.
std::thread_local!(static CLEARED: std::cell::RefCell<std::collections::BTreeMap<PathBuf, u32>> =
    const { std::cell::RefCell::new(std::collections::BTreeMap::new()) });

// `source` is the mode of the file copied to `staged`, or 0 when that copy is gone.
fn note_cleared(staged: &Path, source: u32) {
    let mode = source & 0o7777;
    CLEARED.with_borrow_mut(|cleared| {
        if mode & 0o7000 == 0 {
            cleared.remove(staged);
        } else {
            cleared.insert(staged.to_path_buf(), mode);
        }
    });
}

/// One warning for each file staged in `dest` since the last call whose source had a setuid,
/// setgid or sticky bit. Also forgets the files of any other tree.
pub(crate) fn take_cleared(dest: &Path) -> Vec<String> {
    let cleared = CLEARED.take();
    let warnings = cleared.iter().filter_map(|(staged, mode)| {
        let image = Path::new("/").join(staged.strip_prefix(dest).ok()?);
        let bits = [(0o4000, "setuid"), (0o2000, "setgid"), (0o1000, "sticky")];
        let bits = bits.iter().filter(|(bit, _)| mode & bit != 0);
        let bits: Vec<_> = bits.map(|(_, name)| *name).collect();
        Some(format!(
            "cleared the {} {} of {} (its source has mode {mode:04o}). If the deployed file \
             needs that, set its owner and mode there",
            bits.join(" and "),
            if bits.len() == 1 { "bit" } else { "bits" },
            printable(&image)
        ))
    });
    warnings.collect()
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
// so read the copy, which sits in the staging tree (private, unless `--no-build` fell back to staging
// in the output directory), and refuse it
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
// path already staged is left alone, and so is a file that was never staged. Returns whether it made a
// link.
fn link_found_path(root: &Path, at: &Path, real_abs: &Path) -> Result<bool> {
    let name = at.file_name().context("a found library has no file name")?;
    if is_staged(root, at) || !is_staged(root, real_abs) {
        return Ok(false);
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
        return Ok(false);
    }
    let target = relative_link_value(&dir, &real_image);
    let link = under(root, &dir.join(name));
    std::os::unix::fs::symlink(&target, &link)
        .with_context(|| format!("linking {} -> {}", shown(at), shown(&target)))?;
    crate::verbose::line(|| format!("linked {} to {}", at.display(), real_abs.display()));
    Ok(true)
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

// ldconfig would make a link named for each library's DT_SONAME next to the library, and does
// not check that the name stays in that directory (F4): run without root, it follows a `..` in
// the name out of the staging root too. So `ldcache` makes the links, none for a name with `/`,
// and ldconfig runs with `-X`. This check is the second guard: DT_SONAME comes from the file, so
// a name with a `..` part is refused. A build can write one with no harm meant, such as
// `../lib/libx.so`, when it gives the linker the output path as the soname. That cannot be told
// from an attack, and a plain soname fixes it. ldconfig scans more than
// the listed directories (its own system and hwcaps directories), and a library link can
// lead to a file of any name, so every ELF in the tree is checked.
// Each ELF is read in 4 KiB blocks, only the blocks that `raw_sonames`' model of ldconfig
// touches (TASK-554), with at most a few blocks, 65536 name starts (all readings together)
// and the first 256 bytes of a refused name held at a time (TASK-584, TASK-605), and in time
// linear in the file size, however many DT_SONAME entries share a string (TASK-579). A file
// with more starts is refused.
fn refuse_climbing_sonames(root: &Path) -> Result<()> {
    use crate::ldcache::TooManySonames;
    use std::os::unix::fs::FileExt;
    for entry in crate::walk(root) {
        let entry = entry
            .map_err(crate::walk_error)
            .with_context(|| format!("reading {}", printable(root)))?;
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
        let reading = || format!("reading {}", printable(path));
        match file.read_exact_at(&mut magic, 0) {
            Ok(()) if magic == ELF_MAGIC => {}
            Ok(()) => continue,
            // Too short for an ELF, or refused only now, as a network file system can do.
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::PermissionDenied
                ) =>
            {
                continue
            }
            Err(e) => return Err(e).with_context(reading),
        }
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
                "{} has the soname {}{cut}, and its `..` names a file outside the library's \
                 directory. Refusing it, because the name comes from the file. \
                 Rebuild the library with a plain soname.",
                printable(&image),
                crate::display::escape_for_display(&String::from_utf8_lossy(kept))
            );
        }
    }
    Ok(())
}

// ldconfig takes less than a second for the tree of an image.
const LDCONFIG_LIMIT: Duration = Duration::from_mins(5);

// Run ldconfig against `root`. It makes no soname link (`-X`): see `refuse_climbing_sonames`.
// A genuine failure is reported, not skipped.
fn run_ldconfig(root: &Path, format: &[&str], limit: Duration) -> Result<()> {
    let hint = "install glibc tools (libc-bin) to build the loader cache";
    for mut command in crate::proc::tool_commands("ldconfig") {
        command.arg("-r").arg(root).arg("-X").args(format);
        match crate::supplychain::run_captured(command, "ldconfig", hint, limit) {
            Err(e) if e.is::<ToolMissing>() => {}
            ran => return ran.map(drop),
        }
    }
    bail!("ldconfig not found; {hint}")
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests;
