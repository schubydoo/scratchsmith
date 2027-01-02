//! Assemble the staged rootfs into a container image. Sinks: the local container engine
//! (docker, podman or nerdctl) via a docker-archive tarball, a daemonless **OCI archive**,
//! and a direct registry push. Layers are reproducible.

use crate::display::printable;
use crate::stager::{Machine, StagedTree};
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::Path;

/// User-configurable image metadata. Empty fields fall back to defaults: the entrypoint
/// defaults to the packed binary, and PATH is always present.
#[derive(Debug, Clone, Default)]
pub struct ImageConfig {
    /// Overrides the default entrypoint (the packed binary) when non-empty.
    pub entrypoint: Vec<String>,
    /// Default arguments (`Cmd`) appended to the entrypoint.
    pub cmd: Vec<String>,
    /// Extra environment entries (`KEY=VALUE`); override PATH by key if given.
    pub env: Vec<String>,
    /// Working directory inside the image.
    pub workdir: Option<String>,
    /// Image user; defaults to the non-root `nonroot` uid when unset.
    pub user: Option<String>,
    /// OCI image labels (`KEY=VALUE`), written to `config.Labels`.
    pub labels: Vec<String>,
    /// HEALTHCHECK command in exec form (empty = none). It runs inside the scratch image,
    /// so it must name an executable present there — typically the packed binary.
    pub healthcheck: Vec<String>,
}

/// The container engine (docker, podman or nerdctl) for the default sink and `--smoke` run.
/// Podman and nerdctl accept the same `load -i` / `run` invocations as Docker, except that
/// nerdctl's `load` needs `--platform` for an image of another architecture. The daemonless sinks (`--oci-archive`, `--push`) don't use a runtime at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum, serde::Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive] // may gain runtimes in a minor; not a stable exhaustive library API
pub enum Runtime {
    #[default]
    Docker,
    Podman,
    Nerdctl,
}

impl Runtime {
    /// The executable name to invoke.
    #[must_use]
    pub fn binary(self) -> &'static str {
        match self {
            Runtime::Docker => "docker",
            Runtime::Podman => "podman",
            Runtime::Nerdctl => "nerdctl",
        }
    }
}

/// Assemble `staged` into an image and load it into the local container engine as `tag`,
/// using `runtime` (`docker`/`podman`/`nerdctl`).
///
/// # Errors
///
/// Fails when the staged rootfs cannot be read, and when the engine is missing or refuses the
/// image.
///
/// `smoke_name` is a second name for the image, given in the same load. A name added after it
/// could reach an image that another pack loaded as `tag` meanwhile.
pub fn load_into_engine(
    staged: &StagedTree,
    tag: &str,
    smoke_name: Option<&str>,
    cfg: &ImageConfig,
    runtime: Runtime,
) -> Result<()> {
    let built = build_image(staged, cfg)?;
    let work = crate::tempdir::private_tempdir(".tmp").context("temp dir for image archive")?;
    let archive = work.path().join("image.tar");
    let names: Vec<&str> = std::iter::once(tag).chain(smoke_name).collect();
    write_docker_archive(&built, &names, &archive)?;
    // nerdctl leaves out an image for another platform than the host's, and fails then.
    let platform = match runtime {
        Runtime::Nerdctl => crate::smoke::smoke_platform(staged.machine),
        Runtime::Docker | Runtime::Podman => None,
    };
    load_archive(runtime, &archive, platform.as_deref(), smoke_name.is_some())?;
    Ok(())
}

// A path to standard output that is a regular file (`/dev/stdout`, or `/dev/fd/3` after `3>&1`,
// outside GitHub Actions) opened again is a new open file description: at offset 0 and truncated,
// where the stream may append. The report that follows on standard output then overwrote the
// archive's start (TASK-659). So write through standard output itself, which keeps its offset.
// A socket cannot be opened by a path at all (ENXIO), so write through the stream there too, for
// standard error as well (TASK-671). Its copy keeps a parent's O_NONBLOCK, so a slow reader can
// fail the pack (EAGAIN), but a socket has no other way.
// Only there: a pipe's copy would keep a parent's O_NONBLOCK, and a file on standard error usually
// holds a warning before the archive, which the truncation drops. With `> f 2>&1`, `/dev/stderr`
// is standard output's file too, so a warning stays before the archive.
// And only when the stream is open for writing: a copy of `1< file` cannot take the archive.
fn open_stream(out: &Path) -> std::io::Result<std::fs::File> {
    use rustix::fs::FileType;
    use std::os::fd::AsFd;
    let (stdout, stderr) = (std::io::stdout(), std::io::stderr());
    let streams = [
        (
            stdout.as_fd(),
            &[FileType::RegularFile, FileType::Socket][..],
        ),
        (stderr.as_fd(), &[FileType::Socket]),
    ];
    for (fd, kinds) in streams {
        if let (Ok(target), Ok(s)) = (rustix::fs::stat(out), rustix::fs::fstat(fd)) {
            if kinds.contains(&FileType::from_raw_mode(s.st_mode))
                && (s.st_dev, s.st_ino) == (target.st_dev, target.st_ino)
                && crate::stdout::writable(fd)
            {
                // Text that std still holds goes before the archive.
                let _ = crate::stdout::Stdout.flush();
                return Ok(std::fs::File::from(fd.try_clone_to_owned()?));
            }
        }
    }
    std::fs::File::create(out)
}

/// Write an **OCI image-layout** tarball (`oci-layout` + `index.json` + `blobs/sha256/*`)
/// with no Docker daemon. `skopeo`, `buildah`, and OCI-aware tooling read this
/// shape (as does `docker load` where the containerd image store is enabled). The config
/// and layer blobs are the exact same bytes the engine-load sink uses — so the image ID is
/// identical across sinks; the OCI manifest/index here are new artifacts this path adds.
///
/// # Errors
///
/// Fails when the staged rootfs cannot be read, or `out` cannot be written.
pub fn write_oci_archive(
    staged: &StagedTree,
    tag: &str,
    cfg: &ImageConfig,
    out: &Path,
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let built = build_image(staged, cfg)?;

    let manifest = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "config": descriptor(OCI_CONFIG, &built.config_digest, built.config_bytes.len()),
        "layers": [descriptor(OCI_LAYER_GZIP, &built.layer.digest, built.layer.gzip.len())],
    });
    let manifest_bytes = serde_json::to_vec(&manifest)?;
    let manifest_digest = hex(Sha256::digest(&manifest_bytes));

    let mut manifest_desc = descriptor(OCI_MANIFEST, &manifest_digest, manifest_bytes.len());
    manifest_desc["platform"] = serde_json::json!({
        "architecture": image_architecture(staged.machine),
        "os": "linux",
    });
    // The ref name lets `skopeo` and `podman load` tag the imported image. Docker's containerd
    // image store ignores a ref name that is a full name and reads only its own key, which must
    // be the normalized name (`docker.io/...`). Without it the loaded image has no tag.
    let mut annotations = serde_json::json!({ "org.opencontainers.image.ref.name": tag });
    if let Some(name) = containerd_name(tag) {
        annotations["io.containerd.image.name"] = name.into();
    }
    manifest_desc["annotations"] = annotations;
    let index = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": OCI_INDEX,
        "manifests": [manifest_desc],
    });

    let write = |file: &mut dyn Write| -> Result<()> {
        let mut ar = tar::Builder::new(file);
        append_bytes(&mut ar, "oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#)?;
        append_bytes(&mut ar, "index.json", &serde_json::to_vec(&index)?)?;
        // skopeo makes a directory that has no entry itself and gives it to root, which fails
        // for any other user.
        for dir in ["blobs/", "blobs/sha256/"] {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            header.set_mode(0o755);
            ar.append_data(&mut header, dir, std::io::empty())?;
        }
        append_bytes(
            &mut ar,
            &blob_path(&built.config_digest),
            &built.config_bytes,
        )?;
        append_bytes(&mut ar, &blob_path(&built.layer.digest), &built.layer.gzip)?;
        append_bytes(&mut ar, &blob_path(&manifest_digest), &manifest_bytes)?;
        ar.finish().context("finishing OCI archive")
    };

    // A destination that exists and is a stream or a link (/dev/stdout, a FIFO, a symlink)
    // is written straight into, as before: there is nothing to replace, or the link is the
    // user's own indirection to keep. A directory is not a stream, so it falls through and
    // fails at the rename with the path in the message. In GitHub Actions, standard output
    // and standard error are the output filter's pipes, which the archive must not pass
    // through.
    let existing = out.symlink_metadata().ok();
    if existing
        .as_ref()
        .is_some_and(|m| !m.is_file() && !m.is_dir())
    {
        return open_stream(out)
            .and_then(crate::actions::raw_output)
            .map_err(anyhow::Error::from)
            .and_then(|mut file| {
                write(&mut file)?;
                let unchecked = file.unchecked();
                file.finish()?;
                // After the archive, as the stream can be standard error itself.
                if unchecked {
                    crate::stderr::line(format_args!("{}", unchecked_path(out)));
                }
                Ok(())
            })
            .with_context(|| format!("writing the OCI archive {}", printable(out)));
    }

    // Otherwise write a sibling file and rename it over the destination, so a reader never
    // sees a half-written archive. `File::create(out)` truncated the old archive first and
    // then streamed the new one into it; a `skopeo copy` that ran meanwhile read a short tar.
    // The sibling shares the directory, so the rename stays on one filesystem and is atomic.
    //
    // `tempfile` gives it a random name and opens it O_EXCL, so a name planted in a shared
    // directory (a symlink to some other file) is never followed. Mode 0666 at open means the
    // umask applies, which is the mode `File::create` gave a new archive. One that replaces a file
    // starts owner-only, so no other user can open it before it has the old permission bits.
    let dir = match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let replaced = existing
        .as_ref()
        .filter(|m| m.is_file())
        .map(|m| OldAccess::of(out, m));
    let open_mode = if replaced.is_some() { 0o600 } else { 0o666 };
    let mut names = tempfile::Builder::new();
    let names = names
        .prefix(".scratchsmith-oci-")
        .suffix(".tmp")
        .permissions(std::fs::Permissions::from_mode(open_mode));
    let tmp = crate::stager::make_sibling(out, names, |names, dir| names.tempfile_in(dir))
        .with_context(|| format!("creating a temporary file in {}", printable(dir)))?;
    #[cfg(test)]
    tests::OPENED_MODE.set(Some(
        tmp.as_file().metadata()?.permissions().mode() & 0o7777,
    ));
    // A replaced archive keeps its permission bits, group and access ACL, but no setuid, setgid or
    // sticky bit. Its owner is that of a new file. The descriptor already held still writes to a
    // 0400 file.
    let mut narrowed = None;
    if let Some(old) = replaced {
        let mode = old.give_to(tmp.as_file())?;
        #[cfg(test)]
        tests::BEFORE_BITS.set(Some(tmp.as_file().metadata()?));
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(mode))?;
        narrowed = (mode != old.mode).then_some((old.mode, mode));
    }
    write(&mut tmp.as_file())?;
    // On any error above or here, dropping `tmp` removes the sibling. A signal does not: an
    // interrupted pack can leave one `.scratchsmith-oci-*.tmp` beside the archive, or a short random
    // name at the longest path.
    tmp.persist(out)
        .with_context(|| format!("moving the OCI archive into place at {}", printable(out)))?;
    if let Some((old, new)) = narrowed {
        crate::stderr::line(format_args!("{}", fewer_bits(out, old, new)));
    }
    Ok(())
}

// The warning for a replaced archive at `out` that has not all the permission bits of the old one.
fn fewer_bits(out: &Path, old: u32, new: u32) -> String {
    format!(
        "warning: could not keep the group or the ACL of the old {}, so the new archive \
         has mode {new:03o} and not {old:03o}. To let others read it, use chmod. To let only a group \
         read it, first use chgrp to give it a group that you are in",
        printable(out)
    )
}

const ACCESS_ACL: &std::ffi::CStr = c"system.posix_acl_access";

// Who could read and write the archive that a new one replaces, apart from its owner.
struct OldAccess {
    // The rwx bits. With an ACL, those of the group are its mask.
    mode: u32,
    // `None` if the number does not tell which group it is.
    gid: Option<u32>,
    // An error other than `NODATA` and `NOTSUP` hides whether there is one.
    acl: rustix::io::Result<Option<Vec<u8>>>,
}

impl OldAccess {
    fn of(path: &Path, meta: &std::fs::Metadata) -> Self {
        use rustix::io::Errno;
        use std::os::unix::fs::MetadataExt;
        // As large as an attribute can be.
        let mut acl = vec![0; 1 << 16];
        let acl = match rustix::fs::lgetxattr(path, ACCESS_ACL, &mut acl[..]) {
            Ok(len) => {
                acl.truncate(len);
                Ok(Some(acl))
            }
            Err(Errno::NODATA | Errno::NOTSUP) => Ok(None),
            Err(e) => Err(e),
        };
        let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
        let overflow = read("/proc/sys/kernel/overflowgid");
        let known = is_one_group(meta.gid(), &overflow, &read("/proc/self/gid_map"));
        Self {
            mode: meta.mode() & 0o777,
            gid: known.then_some(meta.gid()),
            acl,
        }
    }

    // Give the group and the ACL to `new`, a file of mode 0600, and return the mode that it can have.
    // The group comes first, as the ACL sets the bits too. Without one of them, whoever the old file
    // named can count as the group or as others, so both get only what all of them could do. An ACL on
    // `new` before this is the default ACL of the directory. If it stays, group bits would be its mask.
    fn give_to(&self, new: &std::fs::File) -> std::io::Result<u32> {
        use rustix::io::Errno;
        use std::os::unix::fs::MetadataExt;
        let same_group = if let Some(gid) = self.gid {
            // Some file systems refuse this also for the group that the file has, so look at the file.
            // INVAL is a group that this user namespace does not have. Then an equal number means
            // nothing.
            let given = rustix::fs::fchown(new, None, Some(rustix::fs::Gid::from_raw(gid)));
            given != Err(Errno::INVAL) && new.metadata()?.gid() == gid
        } else {
            false
        };
        // The kernel shows an entry for a user or group without a mapping with the ID -1, and refuses
        // an ACL that has one.
        if let (true, Ok(Some(acl))) = (same_group, &self.acl) {
            let flags = rustix::fs::XattrFlags::empty();
            if rustix::fs::fsetxattr(new, ACCESS_ACL, acl, flags).is_ok() {
                return Ok(self.mode);
            }
        }
        let bare = matches!(
            rustix::fs::fremovexattr(new, ACCESS_ACL),
            Ok(()) | Err(Errno::NODATA | Errno::NOTSUP)
        );
        let mode = if same_group && self.acl == Ok(None) {
            self.mode
        } else {
            let least = match &self.acl {
                Ok(None) => self.mode >> 3,
                Ok(Some(acl)) => least_access(acl).unwrap_or(0),
                Err(_) => 0,
            };
            let shared = least & self.mode & 7;
            self.mode & 0o700 | shared << 3 | shared
        };
        Ok(if bare { mode } else { mode & !0o070 })
    }
}

// What the owning group and each user and group that `acl` names could all do: the permissions that are
// in each of these entries and in the mask. `None` if it cannot be read as one, or has no owning group
// or mask.
fn least_access(acl: &[u8]) -> Option<u32> {
    // A version, then entries of a tag, permissions and an ID, all little-endian.
    let (entries, rest) = acl.strip_prefix(&[2, 0, 0, 0])?.as_chunks::<8>();
    let (mut least, mut group, mut mask) = (7, false, false);
    for entry in entries {
        match u16::from_le_bytes([entry[0], entry[1]]) {
            // The owner and the others.
            1 | 0x20 => continue,
            2 | 8 => {}
            4 => group = true,
            0x10 => mask = true,
            _ => return None,
        }
        least &= u32::from(entry[2]);
    }
    (rest.is_empty() && group && mask).then_some(least)
}

// Whether `gid`, as `stat` shows it, is one group. A user namespace shows each group that it does not
// have as the overflow gid, a number that can be a group of its own as well. `overflow` and `map` are
// the texts of `/proc/sys/kernel/overflowgid` and `/proc/self/gid_map`, empty if they cannot be read.
// Then the overflow gid is the kernel's default, and not every group has a mapping.
fn is_one_group(gid: u32, overflow: &str, map: &str) -> bool {
    let maps_every_group = map.split_whitespace().eq(["0", "0", "4294967295"]);
    maps_every_group || overflow.trim().parse().unwrap_or(65534) != gid
}

// The deprecation line for an archive that GitHub Actions' runner may read and that no check saw.
// 3.0 checks it as it does one at `/dev/stdout` (TASK-662, decision-126).
fn unchecked_path(out: &Path) -> String {
    format!(
        "warning: in GitHub Actions, --oci-archive {} leads to standard output or standard error \
         and skips the check for workflow commands. This is deprecated, and 3.0 will check the \
         archive as it does at /dev/stdout. Name a file path for --oci-archive",
        printable(out)
    )
}

// The name `docker load` gives an image on the containerd store: `app` becomes
// `docker.io/library/app:latest`, and a registry host is kept. `None` for a tag that is not a
// valid reference, which then keeps only the ref name.
fn containerd_name(tag: &str) -> Option<String> {
    tag.parse::<oci_client::Reference>().ok().map(|r| r.whole())
}

// Crate-visible, for the four `registry` sites that spell the same strings. Only one of them
// EMITS: `build_index` writes OCI_INDEX into the index it pushes. The other three describe what
// a remote registry may send — the Accept list for a manifest pull, and the fallback for a
// manifest that omits `mediaType`. Both halves are fixed by the OCI spec, so sharing one
// constant is safe; if we ever emit something else, split the emit constant from the accept
// list rather than changing this one. The tests keep their own literals on purpose, because a
// test comparing a constant against itself proves nothing.
pub(crate) const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub(crate) const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
const OCI_CONFIG: &str = "application/vnd.oci.image.config.v1+json";
const OCI_LAYER_GZIP: &str = "application/vnd.oci.image.layer.v1.tar+gzip";

// An OCI content descriptor: mediaType + sha256 digest + size, referencing a blob.
fn descriptor(media_type: &str, digest_hex: &str, size: usize) -> serde_json::Value {
    serde_json::json!({
        "mediaType": media_type,
        "digest": format!("sha256:{digest_hex}"),
        "size": size,
    })
}

fn blob_path(digest_hex: &str) -> String {
    format!("blobs/sha256/{digest_hex}")
}

/// The reusable pieces of a built image — the layer plus the config blob — shared by
/// every sink (docker-archive, OCI archive, registry push). Building it once keeps
/// the digests byte-identical across sinks.
pub(crate) struct BuiltImage {
    pub(crate) layer: Layer,
    pub(crate) config_bytes: Vec<u8>,
    pub(crate) config_digest: String,
}

pub(crate) fn build_image(staged: &StagedTree, cfg: &ImageConfig) -> Result<BuiltImage> {
    let layer = build_layer(&staged.root)?;
    let config = image_config(&staged.entrypoint, staged.machine, &layer.diff_id, cfg);
    let config_bytes = serde_json::to_vec(&config)?;
    let config_digest = hex(Sha256::digest(&config_bytes));
    Ok(BuiltImage {
        layer,
        config_bytes,
        config_digest,
    })
}

// A docker-archive is a tar of: the image config, the single rootfs layer, and a
// manifest.json tying them together. `docker load` reads exactly this shape.
fn write_docker_archive(built: &BuiltImage, names: &[&str], out: &Path) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let config_name = format!("{}.json", built.config_digest);
    // The layer file is referenced by its gzip digest; the config records the
    // uncompressed diff_id. docker sniffs the gzip so the .tar name is fine.
    let layer_name = format!("{}/layer.tar", built.layer.digest);
    let manifest = serde_json::json!([{
        "Config": config_name,
        "RepoTags": names,
        "Layers": [layer_name],
    }]);
    let manifest_bytes = serde_json::to_vec(&manifest)?;

    // Owner-only: the archive holds the whole image, private `--add-file` content included.
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(out)
        .with_context(|| format!("creating {}", printable(out)))?;
    let mut ar = tar::Builder::new(file);
    append_bytes(&mut ar, &config_name, &built.config_bytes)?;
    append_bytes(&mut ar, &layer_name, &built.layer.gzip)?;
    append_bytes(&mut ar, "manifest.json", &manifest_bytes)?;
    ar.finish().context("finishing image archive")?;
    Ok(())
}

/// A built image layer: the gzip bytes, plus the two hashes that must stay distinct.
///
/// `pub(crate)`, matching `BuiltImage` above: nothing outside this module builds a layer.
pub(crate) struct Layer {
    /// gzip-compressed layer tar (what goes in the archive / is pushed).
    pub(crate) gzip: Vec<u8>,
    /// sha256 of the UNCOMPRESSED tar — the config's `rootfs.diff_ids` entry.
    pub(crate) diff_id: String,
    /// sha256 of the GZIP blob — the manifest's `layers[].digest`.
    pub(crate) digest: String,
}

/// Build a reproducible, gzipped layer from the staged rootfs. The `diff_id` (from the
/// uncompressed tar) and the digest (from the gzip) are computed separately —
/// conflating them is the classic bug that yields unpullable images.
///
/// The tar streams through the `diff_id` hash into gzip, and the gzip through the digest hash,
/// so only the gzip is held in memory.
pub(crate) fn build_layer(root: &Path) -> Result<Layer> {
    // Deterministic gzip: fixed mtime and OS byte in the header so equal input -> equal output.
    let gz = flate2::GzBuilder::new()
        .mtime(0)
        .operating_system(255)
        .write(
            HashingWriter::new(Vec::new()),
            flate2::Compression::default(),
        );
    let (diff_id, gz) = deterministic_tar(root, HashingWriter::new(gz))?.finish();
    let (digest, gzip) = gz.finish()?.finish();
    Ok(Layer {
        gzip,
        diff_id,
        digest,
    })
}

// A writer that hashes exactly the bytes its inner writer accepted.
struct HashingWriter<W> {
    inner: W,
    hasher: Sha256,
}

impl<W> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
        }
    }

    // The hex sha256 of everything written, and the inner writer.
    fn finish(self) -> (String, W) {
        (hex(self.hasher.finalize()), self.inner)
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// The hex SHA-256 of what `from` gives, without holding it in memory.
pub(crate) fn sha256_of(mut from: impl std::io::Read) -> std::io::Result<String> {
    let mut to = HashingWriter::new(std::io::sink());
    std::io::copy(&mut from, &mut to)?;
    Ok(to.finish().0)
}

// Every path under `root`, sorted, excluding `root` itself.
//
// A walk error is PROPAGATED, never skipped. Discarding one drops that entry, or a whole
// unreadable subtree, from the layer -- and the pack then succeeds, digests and SIGNS a short
// layer, so the image fails only later, at run time, on a missing library. Failing loud here
// matches `pack::staged_size` and `diff::scan`, which already propagate.
fn sorted_entries(root: &Path) -> Result<Vec<std::path::PathBuf>> {
    let mut paths = Vec::new();
    // `crate::walk` does not follow links: the tar loop's symlink handling below depends on it.
    for entry in crate::walk(root) {
        let entry = entry.map_err(|e| {
            // Name the entry that could not be read, not just the root: walkdir reports the
            // failing path, and that is the one thing the user can act on.
            let at = e.path().map_or_else(|| printable(root), printable);
            crate::walk_error(e).context(format!("reading the staged rootfs entry {at}"))
        })?;
        let path = entry.into_path();
        if path != root {
            paths.push(path);
        }
    }
    paths.sort();
    Ok(paths)
}

// Tar the staged tree reproducibly: entries sorted by path, mtime zeroed, uid/gid 0,
// canonical modes, symlinks preserved. The same rootfs yields a byte-identical tar.
fn deterministic_tar<W: Write>(root: &Path, out: W) -> Result<W> {
    use std::os::unix::fs::PermissionsExt;

    let paths = sorted_entries(root)?;

    let mut ar = tar::Builder::new(out);
    for path in paths {
        let rel = path.strip_prefix(root)?;
        // Every read here names its path too. An entry the walk could stat but this process
        // cannot read (a restrictive mode, or one that vanishes between the walk and the read)
        // otherwise fails with a bare "Permission denied (os error 13)": loud, but with nothing
        // to act on. Nothing up the chain adds a path, so it has to be added here.
        let meta = std::fs::symlink_metadata(&path)
            .with_context(|| format!("reading the staged rootfs entry {}", printable(&path)))?;
        let mut header = tar::Header::new_gnu();
        header.set_mtime(0);
        header.set_uid(0);
        header.set_gid(0);

        if meta.file_type().is_symlink() {
            let target = std::fs::read_link(&path)
                .with_context(|| format!("reading the staged symlink {}", printable(&path)))?;
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            ar.append_link(&mut header, rel, &target)?;
        } else if meta.is_dir() {
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            // Only `--tmp` stages a sticky directory: every other directory is made with the
            // umask's mode, so keying on the bit keeps the host's umask out of the layer.
            let sticky = meta.permissions().mode() & 0o1000 != 0;
            header.set_mode(if sticky {
                crate::stager::TMP_MODE
            } else {
                0o755
            });
            ar.append_data(&mut header, rel, std::io::empty())?;
        } else {
            // A device node or FIFO is refused before it is ever opened.
            if !meta.file_type().is_file() {
                bail!("the staged file {} is not a regular file", printable(&path));
            }
            let reading = || format!("reading the staged file {}", printable(&path));
            let file = open_staged_file(&path).with_context(reading)?;
            // Size and mode come from the open handle, so they describe the bytes copied
            // below even if the path is swapped after the walk.
            let meta = file.metadata().with_context(reading)?;
            if !meta.is_file() {
                bail!("the staged file {} is not a regular file", printable(&path));
            }
            let exec = meta.permissions().mode() & 0o111 != 0;
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(meta.len());
            header.set_mode(if exec { 0o755 } else { 0o644 });
            append_exact(&mut ar, &mut header, rel, &file, meta.len(), &path)?;
        }
    }
    Ok(ar.into_inner()?)
}

// NOFOLLOW: a link swapped in since the walk fails the open (ELOOP) and is never followed.
// NONBLOCK: a FIFO swapped in fails the regular-file check instead of hanging the open.
pub(crate) fn open_staged_file(path: &Path) -> std::io::Result<std::fs::File> {
    use rustix::fs::OFlags;
    use std::os::unix::fs::OpenOptionsExt;
    let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits().cast_signed())
        .open(path)
}

// tar's append copies the reader to EOF and never checks the count against the header, so a
// file that shrank or grew after its size was read would give a malformed layer that still
// digests and signs. Copy exactly `size` bytes and fail on any difference.
fn append_exact<W: Write>(
    ar: &mut tar::Builder<W>,
    header: &mut tar::Header,
    rel: &Path,
    data: impl std::io::Read,
    size: u64,
    path: &Path,
) -> Result<()> {
    let reading = || format!("reading the staged file {}", printable(path));
    let mut limited = data.take(size);
    ar.append_data(header, rel, &mut limited)
        .with_context(reading)?;
    let copied = size - limited.limit();
    if copied != size {
        bail!(
            "the staged file {} changed while it was read: {copied} bytes, but its size was {size}",
            printable(path)
        );
    }
    let mut rest = limited.into_inner();
    let more = loop {
        match rest.read(&mut [0u8; 1]) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            other => break other.with_context(reading)?,
        }
    };
    if more != 0 {
        bail!(
            "the staged file {} changed while it was read: more than its size of {size} bytes",
            printable(path)
        );
    }
    Ok(())
}

const DEFAULT_PATH: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/// Distroless-style non-root uid:gid; the default so images never run as root.
const DEFAULT_USER: &str = "65532:65532";

// The host CPU architecture as an OCI/Go `GOARCH` value, for the image config's
// `architecture` field. Split from the host lookup so every arm is unit-testable.
// Unknown arches pass through rather than mislabeling as `amd64`; scratchsmith runs on
// glibc Linux, in practice amd64 or arm64.
fn oci_arch(rust_arch: &str) -> &str {
    match rust_arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        other => other,
    }
}

pub(crate) fn host_architecture() -> &'static str {
    oci_arch(std::env::consts::ARCH)
}

// The image's architecture is the packed binary's (TASK-051): a static arm64 ELF packed on an
// amd64 host is an arm64 image. Any machine that `own_architecture` does not name keeps the host's.
pub(crate) fn image_architecture(machine: Option<Machine>) -> &'static str {
    machine
        .and_then(own_architecture)
        .unwrap_or_else(host_architecture)
}

// The `GOARCH` of a machine. 32-bit ARM gets no variant, because the header does not say which one
// the program needs. Docker reads `arm` alone as `arm/v7`.
fn own_architecture(machine: Machine) -> Option<&'static str> {
    use goblin::elf::header::{EM_386, EM_AARCH64, EM_ARM, EM_PPC64, EM_RISCV, EM_S390, EM_X86_64};
    Some(match (machine.number, machine.is_64, machine.big_endian) {
        // In any class and byte order, as before TASK-1196. `architecture_warning` names the ones that
        // such a host does not run.
        (EM_X86_64, ..) => "amd64",
        (EM_AARCH64, ..) => "arm64",
        (EM_386, false, false) => "386",
        (EM_ARM, false, false) => "arm",
        (EM_RISCV, true, false) => "riscv64",
        (EM_PPC64, true, false) => "ppc64le",
        (EM_S390, true, true) => "s390x",
        _ => return None,
    })
}

/// The warning on an image whose mark does not fit its program: this host's, because the program's
/// machine has none here, or the one of its machine in another class or byte order.
pub(crate) fn architecture_warning(binary: &Path, machine: Machine) -> Option<String> {
    use goblin::elf::header::{EM_AARCH64, EM_X86_64};
    let layout = format!(
        "{}-bit, {}-endian",
        if machine.is_64 { 64 } else { 32 },
        if machine.big_endian { "big" } else { "little" },
    );
    let Some(mark) = own_architecture(machine) else {
        return Some(format!(
            "{} is built for an architecture that scratchsmith has no image mark for (ELF machine \
             {}, {layout}), so the image is marked {}, the architecture of this host. It starts \
             only on a CPU that can run the program",
            printable(binary),
            machine.number,
            host_architecture(),
        ));
    };
    // x32 (32-bit x86_64) gets none, because an amd64 kernel can run it if built with support for it.
    // Linux has no such support for 32-bit aarch64 (ILP32).
    let fits = match machine.number {
        EM_X86_64 => !machine.big_endian,
        EM_AARCH64 => machine.is_64 && !machine.big_endian,
        _ => true,
    };
    (!fits).then(|| {
        format!(
            "{} is a {layout} {} program, and the image is marked {mark}, which stands for 64-bit, \
             little-endian programs. A normal {mark} host cannot run it without an emulator",
            printable(binary),
            goblin::elf::header::machine_to_str(machine.number),
        )
    })
}

fn image_config(
    default_entrypoint: &Path,
    machine: Option<Machine>,
    diff_id: &str,
    cfg: &ImageConfig,
) -> serde_json::Value {
    let entrypoint = if cfg.entrypoint.is_empty() {
        vec![default_entrypoint.to_string_lossy().into_owned()]
    } else {
        cfg.entrypoint.clone()
    };

    let user = cfg.user.clone().unwrap_or_else(|| DEFAULT_USER.to_string());
    let mut config = serde_json::json!({
        "Entrypoint": entrypoint,
        "Env": merged_env(&cfg.env),
        "User": user,
    });
    if !cfg.cmd.is_empty() {
        config["Cmd"] = serde_json::json!(cfg.cmd);
    }
    if let Some(wd) = &cfg.workdir {
        config["WorkingDir"] = serde_json::json!(wd);
    }
    if !cfg.labels.is_empty() {
        // config.Labels is the OCI-standard string→string metadata map.
        let mut labels = serde_json::Map::new();
        for entry in &cfg.labels {
            let (k, v) = entry.split_once('=').unwrap_or((entry.as_str(), ""));
            labels.insert(k.to_string(), serde_json::Value::String(v.to_string()));
        }
        config["Labels"] = serde_json::Value::Object(labels);
    }
    if !cfg.healthcheck.is_empty() {
        // Healthcheck is a Docker/Moby config extension (pure-OCI consumers ignore it).
        // Exec form ("CMD", …): a scratch image has no shell for CMD-SHELL. Interval,
        // timeout, and retries fall back to Docker's defaults.
        let mut test = vec!["CMD".to_string()];
        test.extend(cfg.healthcheck.iter().cloned());
        config["Healthcheck"] = serde_json::json!({ "Test": test });
    }

    serde_json::json!({
        // Stamping the packed binary's arch faithfully is what lets a CI matrix's per-arch
        // pushes assemble into a correct multi-arch index.
        "architecture": image_architecture(machine),
        "os": "linux",
        "config": config,
        "rootfs": { "type": "layers", "diff_ids": [format!("sha256:{diff_id}")] },
        "history": [{ "created": "1970-01-01T00:00:00Z", "created_by": "scratchsmith" }],
    })
}

/// The error for a `--label` or `--env` entry with no `=`. `kind` is `a label` or `an env entry`.
pub(crate) fn bare_entry_error(kind: &str, entry: &str) -> String {
    // `{entry}=<value>` would suggest an empty name for an empty or blank entry.
    if entry.trim().is_empty() {
        return format!(
            "{kind} needs the form `NAME=value`, but an entry has no name. \
             Write `NAME=value`, or remove the entry"
        );
    }
    let entry = crate::display::escape_if_line_breaking(entry);
    format!(
        "{kind} needs the form `NAME=value`, but `{entry}` has no `=`. \
         Write `{entry}=<value>`, or `{entry}=` for an empty value"
    )
}

/// Refuse every label or env entry with no `=` in the effective config, in one error.
///
/// clap checks the CLI flags already. This covers the same strings from the `label` and `env`
/// keys in `scratchsmith.toml`, and runs before staging so no sink does work first.
/// `label_from` and `env_from` name where each list came from, to prefix each entry's error.
///
/// # Errors
///
/// Fails when any entry has no `=`, and names each one.
pub fn require_pairs(cfg: &ImageConfig, label_from: &str, env_from: &str) -> anyhow::Result<()> {
    let bad_in = |kind: &str, entries: &[String], from: &str| -> Vec<String> {
        entries
            .iter()
            .filter(|e| !e.contains('='))
            .map(|e| format!("{from}: {}", bare_entry_error(kind, e)))
            .collect()
    };
    let labels = bad_in("a label", &cfg.labels, label_from);
    let env = bad_in("an env entry", &cfg.env, env_from);
    let kinds = match (labels.is_empty(), env.is_empty()) {
        (false, false) => "label and env entries",
        (false, true) => "label entries",
        _ => "env entries",
    };
    // Two blank entries give two identical lines: they are two entries to fix.
    let all = [labels, env].concat();
    match all.as_slice() {
        [] => Ok(()),
        [one] => anyhow::bail!("{one}"),
        all => anyhow::bail!(
            "{} {kinds} need the form `NAME=value`:\n  {}",
            all.len(),
            all.join("\n  ")
        ),
    }
}

/// True when an image user string denotes root (uid 0 or `root`), so the caller can
/// warn. Accepts the `uid`, `uid:gid`, and name forms. An empty uid is root too: the runtime
/// runs it as uid 0. So is any spelling that Go's `strconv.Atoi` reads as 0, such as `00` or
/// `+0`, which is how runc parses a numeric uid.
#[must_use]
pub fn is_root_user(user: &str) -> bool {
    let uid = user.split_once(':').map_or(user, |(uid, _)| uid);
    let digits = uid.strip_prefix(['+', '-']).unwrap_or(uid);
    uid == "root" || uid.is_empty() || (!digits.is_empty() && digits.bytes().all(|b| b == b'0'))
}

// Start from the default PATH, then apply user env entries, overriding by key so a
// user-supplied PATH replaces the default rather than duplicating it.
fn merged_env(user: &[String]) -> Vec<String> {
    let key_of = |e: &str| e.split_once('=').map_or(e, |(key, _)| key).to_string();
    let mut env = vec![DEFAULT_PATH.to_string()];
    for entry in user {
        let key = key_of(entry);
        match env.iter_mut().find(|e| key_of(e) == key) {
            Some(slot) => slot.clone_from(entry),
            None => env.push(entry.clone()),
        }
    }
    env
}

// `watched`: a signal that ends scratchsmith ends the load too, so it cannot add the smoke run's
// image after that name was removed.
fn load_archive(
    runtime: Runtime,
    archive: &Path,
    platform: Option<&str>,
    watched: bool,
) -> Result<()> {
    let engine = runtime.binary();
    let mut cmd = crate::proc::tool(engine);
    cmd.arg("load").arg("-i").arg(archive);
    if let Some(platform) = platform {
        cmd.args(["--platform", platform]);
    }
    let out = if watched {
        crate::proc::output_watched(&mut cmd)
    } else {
        cmd.output()
    };
    let out =
        out.with_context(|| format!("running {engine} load (is the {engine} engine running?)"))?;
    if !out.status.success() {
        bail!(
            "{engine} load failed:{}",
            crate::proc::quote_output(&out.stderr, crate::proc::QUOTED_LINES)
        );
    }
    Ok(())
}

fn append_bytes<W: Write>(ar: &mut tar::Builder<W>, name: &str, data: &[u8]) -> Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    ar.append_data(&mut header, name, data)?;
    Ok(())
}

/// Lowercase hex, the form an OCI digest takes after `sha256:`.
///
/// One copy on purpose: `diff` and `unpack` both compare digests this produces against digests
/// this produces, so two implementations that drift would report every layer as changed.
pub(crate) fn hex(digest: impl AsRef<[u8]>) -> String {
    use std::fmt::Write as _;
    digest.as_ref().iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    fn tiny_rootfs() -> tempfile::TempDir {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        std::fs::create_dir_all(root.join("usr/lib")).unwrap();
        std::fs::write(root.join("usr/lib/libx.so.1.2"), b"x").unwrap();
        std::os::unix::fs::symlink("libx.so.1.2", root.join("usr/lib/libx.so.1")).unwrap();
        tmp
    }

    fn staged(tmp: &tempfile::TempDir) -> StagedTree {
        StagedTree {
            root: tmp.path().join("root"),
            entrypoint: "/app".into(),
            loader: None,
            machine: None,
            named: None,
            named_linked: false,
        }
    }

    #[test]
    fn diff_id_and_layer_digest_are_distinct() {
        let tmp = tiny_rootfs();
        let layer = build_layer(&tmp.path().join("root")).unwrap();
        assert_eq!(layer.diff_id.len(), 64);
        assert_eq!(layer.digest.len(), 64);
        // diff_id is the uncompressed hash, digest the gzip hash — never equal.
        assert_ne!(layer.diff_id, layer.digest);
        assert_ne!(layer.gzip, [] as [u8; 0]);
    }

    #[test]
    fn a_walk_error_of_the_layer_is_escaped() {
        crate::tests::escapes_a_walk_error(sorted_entries);
    }

    #[test]
    fn an_unreadable_entry_fails_the_layer_instead_of_dropping_it() {
        // The layer tar USED to `filter_map(|e| e.ok())` the walk, so an unreadable directory
        // vanished from the image and the pack still succeeded -- then digested and signed a
        // short layer. Assert the loud failure, and that the message names the path.
        use std::os::unix::fs::PermissionsExt;
        let tmp = tiny_rootfs();
        let root = tmp.path().join("root");
        let locked = root.join("usr/lib/private");
        std::fs::create_dir_all(locked.join("deeper")).unwrap();
        std::fs::write(locked.join("deeper/secret.so"), b"payload").unwrap();

        // Sanity: it builds fine while the subtree is readable, so the failure below is the
        // permission and nothing else.
        build_layer(&root).expect("a readable rootfs must build");

        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Test the PRECONDITION rather than infer it from a uid: root ignores the mode bits,
        // and so do some container and filesystem setups. If the directory is still readable
        // this test cannot fail, so it skips. CI runs the suite as a non-root user, where the
        // skip fails instead of passing.
        if std::fs::read_dir(&locked).is_ok() {
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
            crate::test_support::skip_required(&format!(
                "cannot make {} unreadable (running as root?), so this test proves nothing",
                locked.display()
            ));
            return;
        }
        // Matched rather than `expect_err`, which would need `Layer: Debug` — and deriving it
        // on a struct holding the gzip bytes would dump a whole layer into a failure message.
        let built = build_layer(&root);

        // Restore before any assertion, so a failing assert still lets TempDir clean up.
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();

        let Err(err) = built else {
            panic!("an unreadable subtree must fail the layer, but it built one");
        };
        let msg = format!("{err:#}");

        // Assert the FULL path, not a substring of it: the property under test is that the
        // failing ENTRY is named rather than the root, and a loose substring could be satisfied
        // by some other path under the temp tree.
        assert!(
            msg.contains(&locked.display().to_string()),
            "the error must name the entry that could not be read ({}), got: {msg}",
            locked.display()
        );
    }

    #[test]
    fn an_unopenable_root_fails_instead_of_building_an_empty_layer() {
        // The WORSE half of the same bug, and the one the subtree test above does not reach.
        // With the old `filter_map(|e| e.ok())` an unopenable root yielded an EMPTY path list,
        // so build_layer returned a valid-looking empty layer. A short layer at least fails at
        // container start on a missing library; an empty one builds an image that pulls,
        // starts, and contains nothing.
        let tmp = tempfile::tempdir().unwrap();
        let gone = tmp.path().join("no-such-root");
        assert!(
            build_layer(&gone).is_err(),
            "an absent root must fail, not build an empty layer"
        );
    }

    #[test]
    fn layer_build_is_reproducible() {
        // Two builds of the same rootfs must yield identical hashes (sorted entries,
        // zeroed mtime/uid/gid, deterministic gzip).
        let tmp = tiny_rootfs();
        let root = tmp.path().join("root");
        let a = build_layer(&root).unwrap();
        let b = build_layer(&root).unwrap();
        assert_eq!(a.diff_id, b.diff_id, "diff_id must be stable");
        assert_eq!(a.digest, b.digest, "layer digest must be stable");
        assert_eq!(a.gzip, b.gzip, "gzip bytes must be identical");
    }

    // The buffered layer build of 2.6.x, the oracle for the streaming one: the same logic with
    // its errors unwrapped. The whole tar in a Vec, each file read whole, then gzip into a
    // second Vec.
    fn buffered_layer_oracle(root: &Path) -> (Vec<u8>, String, String) {
        use std::os::unix::fs::PermissionsExt;
        let mut ar = tar::Builder::new(Vec::new());
        for path in sorted_entries(root).unwrap() {
            let rel = path.strip_prefix(root).unwrap();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            let mut header = tar::Header::new_gnu();
            header.set_mtime(0);
            header.set_uid(0);
            header.set_gid(0);
            if meta.file_type().is_symlink() {
                let target = std::fs::read_link(&path).unwrap();
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_size(0);
                header.set_mode(0o777);
                ar.append_link(&mut header, rel, &target).unwrap();
            } else if meta.is_dir() {
                header.set_entry_type(tar::EntryType::Directory);
                header.set_size(0);
                let sticky = meta.permissions().mode() & 0o1000 != 0;
                header.set_mode(if sticky {
                    crate::stager::TMP_MODE
                } else {
                    0o755
                });
                ar.append_data(&mut header, rel, std::io::empty()).unwrap();
            } else {
                let data = std::fs::read(&path).unwrap();
                let exec = meta.permissions().mode() & 0o111 != 0;
                header.set_entry_type(tar::EntryType::Regular);
                header.set_size(data.len() as u64);
                header.set_mode(if exec { 0o755 } else { 0o644 });
                ar.append_data(&mut header, rel, &data[..]).unwrap();
            }
        }
        let tar_bytes = ar.into_inner().unwrap();
        let mut enc = flate2::GzBuilder::new()
            .mtime(0)
            .operating_system(255)
            .write(Vec::new(), flate2::Compression::default());
        enc.write_all(&tar_bytes).unwrap();
        let gzip = enc.finish().unwrap();
        let diff_id = hex(Sha256::digest(&tar_bytes));
        let digest = hex(Sha256::digest(&gzip));
        (gzip, diff_id, digest)
    }

    #[test]
    fn the_streamed_layer_equals_the_buffered_one_byte_for_byte() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tiny_rootfs();
        let root = tmp.path().join("root");
        // Over 1 MiB, half noise and half text, so gzip sees both kinds of input across many
        // writes.
        let mut big = Vec::with_capacity(3 << 20);
        let mut x: u32 = 0x2545_f491;
        while big.len() < (3 << 19) {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            big.extend_from_slice(&x.to_le_bytes());
        }
        while big.len() < (3 << 20) {
            big.extend_from_slice(b"the quick brown fox jumps over the lazy dog\n");
        }
        std::fs::create_dir_all(root.join("opt/app/data/nested")).unwrap();
        std::fs::write(root.join("opt/app/data/nested/big.bin"), &big).unwrap();
        std::fs::write(root.join("opt/app/empty"), b"").unwrap();
        let exe = root.join("opt/app/run");
        std::fs::write(&exe, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink("run", root.join("opt/app/run-link")).unwrap();
        std::fs::create_dir(root.join("tmp")).unwrap();
        std::fs::set_permissions(root.join("tmp"), std::fs::Permissions::from_mode(0o1777))
            .unwrap();
        let long = format!("opt/app/{}", "n".repeat(150));
        std::fs::write(root.join(&long), b"long name").unwrap();

        let layer = build_layer(&root).unwrap();
        let (gzip, diff_id, digest) = buffered_layer_oracle(&root);
        assert_eq!(layer.diff_id, diff_id, "diff_id is not the buffered one");
        assert_eq!(layer.digest, digest, "digest is not the buffered one");
        assert!(layer.gzip == gzip, "gzip is not the buffered one");
        // The fixture really holds every case: a long name the tar must extend, and the big file.
        let mut tar = Vec::new();
        std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(&gzip[..]), &mut tar).unwrap();
        let names: Vec<String> = tar::Archive::new(&tar[..])
            .entries()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
            .collect();
        assert!(names.contains(&long), "{names:?}");
        assert!(names.iter().any(|n| n == "opt/app/data/nested/big.bin"));
    }

    #[test]
    fn a_staged_file_that_changes_size_while_read_fails_the_layer() {
        let path = Path::new("/staged/usr/lib/libz.so.1");
        let copy = |data: &[u8], size: u64| {
            let mut ar = tar::Builder::new(Vec::new());
            let mut header = tar::Header::new_gnu();
            header.set_size(size);
            append_exact(&mut ar, &mut header, Path::new("f"), data, size, path)
        };
        copy(b"0123456789", 10).expect("an exact copy must succeed");
        for (data, size) in [(&b"0123"[..], 10), (&b"0123456789"[..], 4)] {
            let err = copy(data, size).expect_err("a short or long copy must fail");
            let msg = format!("{err:#}");
            assert!(msg.contains(&path.display().to_string()), "{msg}");
            assert!(msg.contains("changed while it was read"), "{msg}");
        }
    }

    #[test]
    fn a_fifo_in_the_staged_tree_fails_the_layer_instead_of_hanging() {
        let tmp = tiny_rootfs();
        let root = tmp.path().join("root");
        let fifo = root.join("usr/lib/pipe");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o644),
            0,
        )
        .unwrap();
        let Err(err) = build_layer(&root) else {
            panic!("a FIFO must fail the layer, but it built one");
        };
        let msg = format!("{err:#}");
        assert!(msg.contains(&fifo.display().to_string()), "{msg}");
        assert!(msg.contains("is not a regular file"), "{msg}");
    }

    #[test]
    fn a_staged_file_is_never_opened_through_a_symlink() {
        let tmp = tiny_rootfs();
        let link = tmp.path().join("root/usr/lib/libx.so.1");
        // The link's target is a readable regular file, so only O_NOFOLLOW can refuse it.
        assert!(std::fs::metadata(&link).unwrap().is_file());
        assert!(
            open_staged_file(&link).is_err(),
            "opening a symlink must fail, not follow it"
        );
    }

    #[test]
    fn an_unreadable_staged_file_fails_the_layer_and_names_it() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tiny_rootfs();
        let root = tmp.path().join("root");
        let locked = root.join("usr/lib/libx.so.1.2");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Root reads a mode-000 file anyway, and then this test cannot fail.
        if std::fs::File::open(&locked).is_ok() {
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o644)).unwrap();
            crate::test_support::skip_required(&format!(
                "cannot make {} unreadable (running as root?), so this test proves nothing",
                locked.display()
            ));
            return;
        }
        let built = build_layer(&root);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o644)).unwrap();
        let Err(err) = built else {
            panic!("an unreadable file must fail the layer, but it built one");
        };
        let msg = format!("{err:#}");
        let want = format!("reading the staged file {}", locked.display());
        assert!(msg.contains(&want), "want {want:?}, got: {msg}");
    }

    #[test]
    fn a_sticky_directory_keeps_1777_and_every_other_directory_is_0755() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tiny_rootfs();
        let root = tmp.path().join("root");
        std::fs::create_dir(root.join("tmp")).unwrap();
        std::fs::set_permissions(root.join("tmp"), std::fs::Permissions::from_mode(0o1777))
            .unwrap();
        // A world-writable directory without the bit is the host's umask, not --tmp.
        std::fs::set_permissions(root.join("usr"), std::fs::Permissions::from_mode(0o777)).unwrap();
        let tar_bytes = deterministic_tar(&root, Vec::new()).unwrap();
        let mut ar = tar::Archive::new(&tar_bytes[..]);
        let modes: std::collections::BTreeMap<String, (u32, u64)> = ar
            .entries()
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                let h = e.header();
                let path = e.path().unwrap().to_string_lossy().into_owned();
                (path, (h.mode().unwrap(), h.uid().unwrap()))
            })
            .filter(|(path, _)| !path.contains("libx"))
            .collect();
        assert_eq!(modes["tmp"], (0o1777, 0), "{modes:?}");
        assert_eq!(modes["usr"], (0o755, 0), "{modes:?}");
        assert_eq!(modes["usr/lib"], (0o755, 0), "{modes:?}");
        assert_eq!(
            build_layer(&root).unwrap().gzip,
            build_layer(&root).unwrap().gzip
        );
    }

    // An empty `out` directory beside a tiny rootfs, and the tree to write from.
    fn archive_dir() -> (tempfile::TempDir, StagedTree, std::path::PathBuf) {
        let tmp = tiny_rootfs();
        let staged = staged(&tmp);
        let dir = tmp.path().join("out");
        std::fs::create_dir(&dir).unwrap();
        (tmp, staged, dir)
    }

    fn write_archive(staged: &StagedTree, to: &Path) -> Result<()> {
        write_oci_archive(
            staged,
            "scratchsmith/app:packed",
            &ImageConfig::default(),
            to,
        )
    }

    fn names(dir: &Path) -> Vec<std::ffi::OsString> {
        let mut v: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        v.sort();
        v
    }

    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    // The name of the sibling is longer than each of these.
    #[test]
    fn an_oci_archive_at_the_longest_path_is_written() {
        let (_tmp, staged, mut dir) = archive_dir();
        while dir.as_os_str().len() < 3800 {
            dir.push("d".repeat(200));
        }
        for name in ["a", "abc", "image-1.tar"] {
            let rest = 4095 - dir.as_os_str().len() - name.len() - 2;
            let at = dir
                .join("e".repeat(rest / 2))
                .join("e".repeat(rest - rest / 2 - 1));
            std::fs::create_dir_all(&at).unwrap();
            let out = at.join(name);
            assert_eq!(out.as_os_str().len(), 4095);
            // A new one, and one in place of it.
            for _ in 0..2 {
                write_archive(&staged, &out).unwrap();
                assert_eq!(names(&at), [name]);
            }
        }
    }

    #[test]
    fn an_oci_archive_at_a_relative_path_is_written_up_to_the_longest_one() {
        const CHILD: &str = "SCRATCHSMITH_TEST_RELATIVE_ARCHIVE";
        if std::env::var_os(CHILD).is_none() {
            let test =
                "image::tests::an_oci_archive_at_a_relative_path_is_written_up_to_the_longest_one";
            crate::test_support::rerun(test, [(CHILD, "1")]).unwrap();
            return;
        }
        let (_tmp, staged, mut dir) = archive_dir();
        while dir.as_os_str().len() < 3800 {
            dir.push("d".repeat(200));
        }
        for len in 4093..=4095 {
            let at = dir.join("e".repeat(len - dir.as_os_str().len() - "//o.tar".len()));
            std::fs::create_dir_all(&at).unwrap();
            assert_eq!(at.join("o.tar").as_os_str().len(), len);
            std::env::set_current_dir(&at).unwrap();
            for out in ["o.tar", "./o.tar"] {
                write_archive(&staged, Path::new(out)).unwrap();
                assert_eq!(names(&at), ["o.tar"]);
            }
        }
        std::env::set_current_dir("/").unwrap();
    }

    #[test]
    fn an_oci_archive_replace_keeps_an_open_readers_bytes_and_leaves_no_sibling() {
        let (_tmp, staged, dir) = archive_dir();
        let out = dir.join("img.tar");
        // A reader that opened the old archive keeps the old bytes, whole. With the old
        // truncate-then-stream write, the same open file went to zero length under it.
        std::fs::write(&out, b"the previous archive").unwrap();
        let mut reader = std::fs::File::open(&out).unwrap();
        write_archive(&staged, &out).unwrap();
        let mut seen = String::new();
        std::io::Read::read_to_string(&mut reader, &mut seen).unwrap();
        assert_eq!(seen, "the previous archive");
        assert!(tar::Archive::new(std::fs::File::open(&out).unwrap())
            .entries()
            .unwrap()
            .any(|e| e.unwrap().path().unwrap().as_ref() == Path::new("oci-layout")));
        assert_eq!(
            names(&dir),
            ["img.tar"],
            "the sibling file must not be left behind"
        );
    }

    // The mode that the last archive's sibling file had when it was opened.
    thread_local!(pub(super) static OPENED_MODE: std::cell::Cell<Option<u32>> =
        const { std::cell::Cell::new(None) });

    // The sibling file of the last archive that replaced one, just before its mode was set.
    thread_local!(pub(super) static BEFORE_BITS: std::cell::Cell<Option<std::fs::Metadata>> =
        const { std::cell::Cell::new(None) });

    // An ACL with read and write for the owner and these entries: a tag, its permissions and an ID.
    fn acl(entries: &[(u8, u8, u32)]) -> Vec<u8> {
        let mut acl = vec![2, 0, 0, 0];
        for (tag, may, id) in [&[(1, 6, u32::MAX)], entries].concat() {
            acl.extend([tag, 0, may, 0]);
            acl.extend(id.to_le_bytes());
        }
        acl
    }

    // Nothing for the owning group, read for one more user, and nothing for the others.
    fn acl_for_one_user() -> Vec<u8> {
        let all = u32::MAX;
        acl(&[(2, 4, 12345), (4, 0, all), (0x10, 4, all), (0x20, 0, all)])
    }

    // `false` if the file system has no ACLs.
    fn set_acl(path: &Path, name: &str, acl: &[u8]) -> bool {
        match rustix::fs::setxattr(path, name, acl, rustix::fs::XattrFlags::empty()) {
            Err(rustix::io::Errno::NOTSUP) => false,
            set => {
                set.unwrap();
                true
            }
        }
    }

    fn access_acl(path: &Path) -> Option<Vec<u8>> {
        let mode = std::fs::metadata(path).unwrap();
        OldAccess::of(path, &mode).acl.unwrap()
    }

    #[test]
    fn a_replaced_oci_archive_keeps_its_group() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let own = rustix::process::getegid();
        let groups = rustix::process::getgroups().unwrap();
        let other = groups.into_iter().find(|group| *group != own);
        let other = crate::test_support::required!(other, "this user is in one group only");
        let (_tmp, staged, dir) = archive_dir();
        let out = dir.join("img.tar");
        std::fs::write(&out, b"the previous archive").unwrap();
        std::os::unix::fs::chown(&out, None, Some(other.as_raw())).unwrap();
        std::fs::set_permissions(&out, PermissionsExt::from_mode(0o640)).unwrap();
        write_archive(&staged, &out).unwrap();
        assert_eq!(std::fs::metadata(&out).unwrap().gid(), other.as_raw());
        assert_eq!(mode_of(&out), 0o640);
        // The group was there before the group could read, and before the first byte.
        let before = BEFORE_BITS.take().unwrap();
        let state = (before.gid(), before.mode() & 0o777, before.len());
        assert_eq!(state, (other.as_raw(), 0o600, 0));
    }

    #[test]
    fn a_replaced_oci_archive_has_the_acl_of_the_old_file_and_no_other() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let (_tmp, staged, dir) = archive_dir();
        let inherited = acl_for_one_user();
        if !set_acl(&dir, "system.posix_acl_default", &inherited) {
            return crate::test_support::skip_required("the file system has no ACLs");
        }
        let out = dir.join("img.tar");
        std::fs::write(&out, b"the previous archive").unwrap();
        assert!(access_acl(&out).is_some(), "the directory gives an ACL");
        rustix::fs::removexattr(&out, ACCESS_ACL).unwrap();
        std::fs::set_permissions(&out, PermissionsExt::from_mode(0o640)).unwrap();
        write_archive(&staged, &out).unwrap();
        assert_eq!((access_acl(&out), mode_of(&out)), (None, 0o640));

        let all = u32::MAX;
        let own = acl(&[(4, 0, all), (8, 4, 54321), (0x10, 4, all), (0x20, 0, all)]);
        assert!(set_acl(&out, "system.posix_acl_access", &own));
        write_archive(&staged, &out).unwrap();
        assert_eq!((access_acl(&out), mode_of(&out)), (Some(own), 0o640));
        // The ACL gives its bits, so they are there with it, before the first byte.
        let before = BEFORE_BITS.take().unwrap();
        assert_eq!((before.mode() & 0o777, before.len()), (0o640, 0));

        // A new archive still takes the ACL of the directory.
        let fresh = dir.join("fresh.tar");
        write_archive(&staged, &fresh).unwrap();
        assert!(access_acl(&fresh).is_some());
    }

    #[test]
    fn the_overflow_gid_is_one_group_only_where_every_group_is_mapped() {
        let (every, some) = (
            "         0          0 4294967295\n",
            "0 1000 1\n1 100000 65536\n",
        );
        for (gid, overflow, map, want) in [
            (65534, "65534\n", every, true),
            (65534, "65534\n", some, false),
            (65534, "65534\n", "", false),
            (100, "65534\n", some, true),
            (100, "65534\n", "", true),
            (100, "100\n", some, false),
            (100, "", every, true),
            (100, "", some, true),
            (100, "", "", true),
            (65534, "", some, false),
            (65534, "", "", false),
        ] {
            let case = format!("{gid} {overflow:?} {map:?}");
            assert_eq!(is_one_group(gid, overflow, map), want, "{case}");
        }
        // An unknown group is never given, also if the new file shows the same number.
        let new = tempfile::tempfile().unwrap();
        let old = OldAccess {
            mode: 0o640,
            gid: None,
            acl: Ok(None),
        };
        assert_eq!(old.give_to(&new).unwrap(), 0o600);
    }

    #[test]
    fn a_malformed_acl_gives_no_access() {
        let good = acl_for_one_user();
        assert_eq!(least_access(&good), Some(0));
        let all = u32::MAX;
        let read = acl(&[(4, 4, all), (8, 6, 54321), (0x10, 6, all), (0x20, 0, all)]);
        assert_eq!(least_access(&read), Some(4));
        // Each cut leaves half an entry, or no mask. Only the entry of the others can go.
        for len in 0..read.len() - 8 {
            assert_eq!(least_access(&read[..len]), None, "{len}");
        }
        let longer = [&read[..], &[0]].concat();
        let version = [&[3], &read[1..]].concat();
        let no_group = acl(&[(0x10, 4, all), (0x20, 4, all)]);
        let tag = acl(&[(4, 4, all), (0x10, 4, all), (0x40, 4, all)]);
        for bad in [longer, version, no_group, tag] {
            assert_eq!(least_access(&bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_new_file_without_the_old_group_or_acl_is_open_to_no_other_group() {
        use std::os::unix::fs::MetadataExt;
        if rustix::process::geteuid().is_root() {
            return crate::test_support::skip_required("root can give a file any group");
        }
        let dir = tempfile::tempdir().unwrap();
        // The kernel gives a file to no group that its owner is not in, and takes no malformed ACL.
        let foreign = 3_999_999_999;
        let own = std::fs::metadata(dir.path()).unwrap().gid();
        let broken = || Ok(Some(vec![0; 4]));
        let unread = || Err(rustix::io::Errno::IO);
        let all = u32::MAX;
        let named = |group, user, mask| {
            let entries = [(2, user, 12345), (4, group, all), (0x10, mask, all)];
            Ok(Some(acl(&[&entries[..], &[(0x20, 4, all)]].concat())))
        };
        for (mode, gid, acl, want) in [
            (0o640, foreign, Ok(None), 0o600),
            (0o644, foreign, Ok(None), 0o644),
            (0o664, foreign, Ok(None), 0o644),
            (0o660, foreign, Ok(None), 0o600),
            (0o755, foreign, Ok(None), 0o755),
            (0o604, foreign, Ok(None), 0o600),
            (0o606, foreign, Ok(None), 0o600),
            (0o646, foreign, Ok(None), 0o644),
            // An ACL for the group, for one user and as the mask.
            (0o644, foreign, named(4, 4, 4), 0o644),
            (0o644, foreign, named(4, 0, 4), 0o600),
            (0o644, foreign, named(0, 4, 4), 0o600),
            (0o604, foreign, named(4, 4, 0), 0o600),
            (0o666, foreign, named(6, 4, 6), 0o644),
            (0o644, own, broken(), 0o600),
            (0o644, own, unread(), 0o600),
            (0o604, own, Ok(None), 0o604),
            (0o640, own, Ok(None), 0o640),
        ] {
            let case = format!("{mode:o} {gid} {acl:?}");
            let new = dir.path().join("new");
            std::fs::write(&new, "").unwrap();
            // What a default ACL would leave there.
            if !set_acl(&new, "system.posix_acl_access", &acl_for_one_user()) {
                return crate::test_support::skip_required("the file system has no ACLs");
            }
            let old = OldAccess {
                mode,
                gid: Some(gid),
                acl,
            };
            let given = old.give_to(&std::fs::File::open(&new).unwrap()).unwrap();
            assert_eq!(given, want, "{case}");
            assert_eq!(access_acl(&new), None, "{case}");
            std::fs::remove_file(&new).unwrap();
        }
    }

    // In a child, because the umask belongs to the process. With none, the mode at open shows as asked.
    #[test]
    fn a_replaced_oci_archive_starts_owner_only_and_keeps_its_permission_bits() {
        use std::os::unix::fs::PermissionsExt;
        const CHILD: &str = "SCRATCHSMITH_TEST_NO_UMASK";
        if std::env::var_os(CHILD).is_none() {
            let test = "image::tests::\
                        a_replaced_oci_archive_starts_owner_only_and_keeps_its_permission_bits";
            crate::test_support::rerun(test, [(CHILD, "1")]).unwrap();
            return;
        }
        let usual = rustix::process::umask(rustix::fs::Mode::empty());
        let (_tmp, staged, dir) = archive_dir();
        let all_bits = |path: &Path| {
            let mode = std::fs::metadata(path).unwrap().permissions().mode();
            format!("{:o}", mode & 0o7777)
        };
        let out = dir.join("img.tar");
        for old in [0o600, 0o400, 0o644, 0o664, 0o1644, 0o2755, 0o4755] {
            std::fs::write(&out, b"the previous archive").unwrap();
            std::fs::set_permissions(&out, std::fs::Permissions::from_mode(old)).unwrap();
            write_archive(&staged, &out).unwrap();
            assert_eq!(OPENED_MODE.take(), Some(0o600), "replacing {old:o}");
            assert_eq!(all_bits(&out), format!("{:o}", old & 0o777));
            std::fs::remove_file(&out).unwrap();
        }
        write_archive(&staged, &out).unwrap();
        assert_eq!(OPENED_MODE.take(), Some(0o666));
        assert_eq!(all_bits(&out), "666");
        // A coverage build writes its data file at the exit.
        rustix::process::umask(usual);
    }

    #[test]
    fn a_new_oci_archive_gets_the_umask_default_mode() {
        // What a plain create gives, not tempfile's 0600.
        let (_tmp, staged, dir) = archive_dir();
        let fresh = dir.join("fresh.tar");
        write_archive(&staged, &fresh).unwrap();
        let plain = dir.join("plain");
        std::fs::File::create(&plain).unwrap();
        assert_eq!(mode_of(&fresh), mode_of(&plain));
    }

    #[test]
    fn a_failed_oci_archive_write_leaves_no_sibling() {
        // A non-empty directory where the destination should be takes the replace path, and
        // the final rename fails after the whole archive is written to the sibling.
        let (_tmp, staged, dir) = archive_dir();
        let blocked = dir.join("blocked.tar");
        std::fs::create_dir(&blocked).unwrap();
        std::fs::write(blocked.join("keep"), b"").unwrap();
        assert!(write_archive(&staged, &blocked).is_err());
        assert_eq!(names(&dir), ["blocked.tar"]);
    }

    #[test]
    fn oci_archive_streams_into_a_destination_that_is_not_a_regular_file() {
        // `--oci-archive /dev/stdout` and a FIFO are streams: nothing can be renamed over
        // them, so the archive is written straight in. /dev/null stands in for both.
        let tmp = tiny_rootfs();
        let staged = staged(&tmp);
        write_oci_archive(
            &staged,
            "scratchsmith/app:packed",
            &ImageConfig::default(),
            Path::new("/dev/null"),
        )
        .expect("a character device must be written in place");
        // If the stream check ever stopped matching a device, the write would rename a
        // regular file over it. Still a character device means it did not.
        assert!(!Path::new("/dev/null").symlink_metadata().unwrap().is_file());
    }

    #[test]
    fn the_engine_archive_is_owner_only() {
        // TASK-359: `load_into_engine` writes the whole image here, so nobody else may read it.
        use std::os::unix::fs::PermissionsExt;
        let tmp = tiny_rootfs();
        let staged = staged(&tmp);
        let built = build_image(&staged, &ImageConfig::default()).unwrap();
        let out = tmp.path().join("image.tar");
        write_docker_archive(&built, &["scratchsmith/app:packed"], &out).unwrap();
        let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn containerd_name_is_the_normalized_docker_name() {
        for (tag, want) in [
            (
                "scratchsmith/app:packed",
                Some("docker.io/scratchsmith/app:packed"),
            ),
            ("app:1", Some("docker.io/library/app:1")),
            ("app", Some("docker.io/library/app:latest")),
            ("ghcr.io/o/app:1", Some("ghcr.io/o/app:1")),
            ("localhost:5000/app:1", Some("localhost:5000/app:1")),
            ("Not A Ref", None),
        ] {
            assert_eq!(containerd_name(tag).as_deref(), want, "{tag}");
        }
    }

    #[test]
    fn oci_archive_is_a_well_formed_layout() {
        use std::collections::HashMap;
        use std::io::Read;

        let tmp = tiny_rootfs();
        let staged = staged(&tmp);
        let out = tmp.path().join("img.tar");
        write_oci_archive(
            &staged,
            "scratchsmith/app:packed",
            &ImageConfig::default(),
            &out,
        )
        .unwrap();

        // Read the archive back: collect the blobs (asserting each is content-addressed)
        // plus the layout + index.
        let mut blobs: HashMap<String, Vec<u8>> = HashMap::new();
        let mut has_layout = false;
        let mut index_bytes = Vec::new();
        let mut dirs = Vec::new();
        let mut ar = tar::Archive::new(std::fs::File::open(&out).unwrap());
        for entry in ar.entries().unwrap() {
            let mut e = entry.unwrap();
            let path = e.path().unwrap().to_string_lossy().into_owned();
            if e.header().entry_type().is_dir() {
                assert_eq!(e.header().mode().unwrap(), 0o755, "{path}");
                assert!(blobs.is_empty(), "{path} comes after a blob");
                dirs.push(path);
                continue;
            }
            let mut buf = Vec::new();
            e.read_to_end(&mut buf).unwrap();
            if path == "oci-layout" {
                has_layout = true;
            } else if path == "index.json" {
                index_bytes = buf;
            } else if let Some(digest) = path.strip_prefix("blobs/sha256/") {
                assert_eq!(
                    hex(Sha256::digest(&buf)),
                    digest,
                    "blob {path} is not content-addressed"
                );
                blobs.insert(digest.to_string(), buf);
            } else {
                panic!("unexpected archive entry: {path}");
            }
        }
        assert!(has_layout, "missing oci-layout");
        // Without them, skopeo reads the archive only as root.
        assert_eq!(dirs, ["blobs/", "blobs/sha256/"]);

        let index: serde_json::Value = serde_json::from_slice(&index_bytes).unwrap();
        assert_eq!(
            index["mediaType"],
            "application/vnd.oci.image.index.v1+json"
        );
        let mdesc = &index["manifests"][0];
        assert_eq!(
            mdesc["mediaType"],
            "application/vnd.oci.image.manifest.v1+json"
        );
        assert_eq!(
            mdesc["annotations"]["org.opencontainers.image.ref.name"],
            "scratchsmith/app:packed"
        );
        assert_eq!(
            mdesc["annotations"]["io.containerd.image.name"],
            "docker.io/scratchsmith/app:packed"
        );
        assert_eq!(mdesc["platform"]["os"], "linux");
        assert_eq!(mdesc["platform"]["architecture"], host_architecture());

        // The index points to a manifest blob that exists and references a present
        // config + layer, with descriptor sizes matching the actual blob lengths.
        let strip = |d: &serde_json::Value| {
            d.as_str()
                .unwrap()
                .strip_prefix("sha256:")
                .unwrap()
                .to_string()
        };
        let manifest: serde_json::Value =
            serde_json::from_slice(blobs.get(&strip(&mdesc["digest"])).expect("manifest blob"))
                .unwrap();
        let cdig = strip(&manifest["config"]["digest"]);
        let ldig = strip(&manifest["layers"][0]["digest"]);
        assert_eq!(
            manifest["config"]["mediaType"],
            "application/vnd.oci.image.config.v1+json"
        );
        assert_eq!(
            manifest["layers"][0]["mediaType"],
            "application/vnd.oci.image.layer.v1.tar+gzip"
        );
        assert_eq!(
            manifest["config"]["size"],
            blobs.get(&cdig).expect("config blob").len()
        );
        assert_eq!(
            manifest["layers"][0]["size"],
            blobs.get(&ldig).expect("layer blob").len()
        );
    }

    #[test]
    fn config_defaults_to_the_packed_binary_entrypoint() {
        let cfg = image_config(
            Path::new("/opt/app"),
            None,
            "abc123",
            &ImageConfig::default(),
        );
        assert_eq!(cfg["config"]["Entrypoint"][0], "/opt/app");
        assert_eq!(cfg["rootfs"]["diff_ids"][0], "sha256:abc123");
        // PATH is always present; no Cmd/WorkingDir unless set.
        assert!(cfg["config"]["Env"][0]
            .as_str()
            .unwrap()
            .starts_with("PATH="));
        assert!(cfg["config"]["Cmd"].is_null());
        // Non-root by default.
        assert_eq!(cfg["config"]["User"], "65532:65532");
    }

    #[test]
    fn root_user_is_recognized_in_every_form() {
        assert!(is_root_user("0"));
        assert!(is_root_user("0:0"));
        assert!(is_root_user("root"));
        assert!(!is_root_user("65532"));
        assert!(!is_root_user("nonroot"));
        // TASK-386 (F303): an empty uid and other spellings of 0 run as root too.
        for user in ["", ":0", ":65532", "00", "000:0", "+0", "-0"] {
            assert!(is_root_user(user), "{user:?}");
        }
        for user in ["10", "+", "-", "0x0", "65532:0"] {
            assert!(!is_root_user(user), "{user:?}");
        }
    }

    #[test]
    fn config_applies_entrypoint_cmd_env_and_workdir() {
        let opts = ImageConfig {
            entrypoint: vec!["/bin/tool".into()],
            cmd: vec!["--serve".into()],
            env: vec!["FOO=bar".into()],
            workdir: Some("/work".into()),
            user: None,
            ..Default::default()
        };
        let cfg = image_config(Path::new("/opt/app"), None, "d", &opts);
        assert_eq!(cfg["config"]["Entrypoint"][0], "/bin/tool");
        assert_eq!(cfg["config"]["Cmd"][0], "--serve");
        assert_eq!(cfg["config"]["WorkingDir"], "/work");
        let env: Vec<&str> = cfg["config"]["Env"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(env.contains(&"FOO=bar"));
    }

    #[test]
    fn config_applies_labels_and_healthcheck() {
        let opts = ImageConfig {
            labels: vec!["role=api".into(), "team=infra".into()],
            healthcheck: vec!["/app".into(), "--health".into()],
            ..Default::default()
        };
        let cfg = image_config(Path::new("/opt/app"), None, "d", &opts);
        assert_eq!(cfg["config"]["Labels"]["role"], "api");
        assert_eq!(cfg["config"]["Labels"]["team"], "infra");
        // Healthcheck is exec form: Test[0] is "CMD", then the command.
        assert_eq!(cfg["config"]["Healthcheck"]["Test"][0], "CMD");
        assert_eq!(cfg["config"]["Healthcheck"]["Test"][1], "/app");
        assert_eq!(cfg["config"]["Healthcheck"]["Test"][2], "--health");
    }

    #[test]
    fn no_labels_or_healthcheck_leaves_the_keys_absent() {
        let cfg = image_config(Path::new("/opt/app"), None, "d", &ImageConfig::default());
        assert!(cfg["config"]["Labels"].is_null());
        assert!(cfg["config"]["Healthcheck"].is_null());
    }

    #[test]
    fn user_path_overrides_the_default_instead_of_duplicating() {
        let env = merged_env(&["PATH=/only".to_string()]);
        assert_eq!(env, vec!["PATH=/only".to_string()]);
    }

    #[test]
    fn oci_arch_maps_the_arches_we_ship_and_passes_others_through() {
        assert_eq!(oci_arch("x86_64"), "amd64");
        assert_eq!(oci_arch("aarch64"), "arm64");
        assert_eq!(oci_arch("x86"), "386");
        // An unmapped arch keeps its Rust name rather than lying "amd64".
        assert_eq!(oci_arch("riscv64"), "riscv64");
    }

    #[test]
    fn image_config_stamps_the_host_architecture() {
        // Wiring check: the config carries the mapped host arch. Correctness of the mapping
        // itself is pinned by `oci_arch_maps_*`; here we pin the concrete GOARCH on the
        // arches CI runs, so a wrong mapping (or a revert to a bad hardcode) is caught too.
        let cfg = image_config(Path::new("/app"), None, "abc", &ImageConfig::default());
        assert_eq!(cfg["os"], "linux");
        #[cfg(target_arch = "x86_64")]
        assert_eq!(cfg["architecture"], "amd64");
        #[cfg(target_arch = "aarch64")]
        assert_eq!(cfg["architecture"], "arm64");
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        assert_eq!(cfg["architecture"], host_architecture());
    }

    // TASK-051: the packed ELF names the arch, not the host, so an arm64 binary packed from a
    // target sysroot on an amd64 host is stamped arm64. TASK-1196: so are five more machines, in the
    // class and byte order of their `GOARCH`. Any other one keeps the host's, with a warning.
    #[test]
    fn image_config_stamps_the_packed_binarys_architecture() {
        use goblin::elf::header::{
            EM_386, EM_AARCH64, EM_ARM, EM_MIPS, EM_PPC64, EM_RISCV, EM_S390, EM_X86_64,
        };
        let app = Path::new("/app");
        let mark = |machine| image_config(app, machine, "abc", &ImageConfig::default());
        // TASK-1212: a mark of the right machine with the wrong class or byte order warns too.
        let misfit = [
            (EM_X86_64, true, true),
            (EM_AARCH64, true, true),
            (EM_AARCH64, false, false),
        ];
        for (number, is_64, big_endian, arch) in [
            (EM_X86_64, true, false, Some("amd64")),
            (EM_X86_64, true, true, Some("amd64")),
            (EM_X86_64, false, false, Some("amd64")), // x32
            (EM_AARCH64, true, false, Some("arm64")),
            (EM_AARCH64, true, true, Some("arm64")),
            (EM_AARCH64, false, false, Some("arm64")), // ILP32
            (EM_386, false, false, Some("386")),
            (EM_ARM, false, false, Some("arm")),
            (EM_RISCV, true, false, Some("riscv64")),
            (EM_PPC64, true, false, Some("ppc64le")),
            (EM_S390, true, true, Some("s390x")),
            (EM_386, true, false, None),
            (EM_ARM, false, true, None),
            (EM_RISCV, false, false, None),
            (EM_PPC64, true, true, None),
            (EM_S390, false, true, None),
            (EM_MIPS, false, true, None),
        ] {
            let machine = Machine {
                number,
                is_64,
                big_endian,
            };
            let cfg = mark(Some(machine));
            let want = arch.unwrap_or_else(host_architecture);
            assert_eq!(cfg["architecture"], want, "{machine:?}");
            assert!(cfg.get("variant").is_none());
            let warning = architecture_warning(app, machine);
            let misfit = misfit.contains(&(number, is_64, big_endian));
            assert_eq!(
                warning.is_none(),
                arch.is_some() && !misfit,
                "{machine:?}: {warning:?}"
            );
            if misfit {
                let stands = format!("is marked {want}, which stands for 64-bit, little-endian");
                assert!(warning.unwrap().contains(&stands), "{machine:?}");
            }
        }
        assert_eq!(mark(None)["architecture"], host_architecture());
    }
}
