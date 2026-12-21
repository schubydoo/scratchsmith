//! Assemble the staged rootfs into a container image. Sinks: the local container engine
//! (docker, podman or nerdctl) via a docker-archive tarball, a daemonless **OCI archive**,
//! and a direct registry push. Layers are reproducible.

use crate::display::printable;
use crate::stager::StagedTree;
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::Path;
use std::process::Command;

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
/// Podman and nerdctl accept the same `load -i` / `run --rm` invocations as Docker, so
/// they're drop-in. The daemonless sinks (`--oci-archive`, `--push`) don't use a runtime at all.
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
pub fn load_into_engine(
    staged: &StagedTree,
    tag: &str,
    cfg: &ImageConfig,
    runtime: Runtime,
) -> Result<()> {
    let built = build_image(staged, cfg)?;
    let work = crate::tempdir::private_tempdir(".tmp").context("temp dir for image archive")?;
    let archive = work.path().join("image.tar");
    write_docker_archive(&built, tag, &archive)?;
    load_archive(runtime, &archive)?;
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
pub fn write_oci_archive(
    staged: &StagedTree,
    tag: &str,
    cfg: &ImageConfig,
    out: &Path,
) -> Result<()> {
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
                Ok(file.finish()?)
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
    // umask applies, which is the mode `File::create` gave a new archive.
    use std::os::unix::fs::PermissionsExt;
    let dir = match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let tmp = tempfile::Builder::new()
        .prefix(".scratchsmith-oci-")
        .suffix(".tmp")
        .permissions(std::fs::Permissions::from_mode(0o666))
        .tempfile_in(dir)
        .with_context(|| format!("creating a temporary file in {}", printable(dir)))?;
    // Replacing an archive must not loosen it: the in-place write kept the old file's mode,
    // so carry it over BEFORE any bytes land in the sibling. Set afterwards, a private 0600
    // archive would sit in a world-readable sibling for as long as the write takes. (Its
    // owner cannot be carried over without privilege.) Access is checked at open, so the
    // descriptor already held still writes to a 0400 file.
    if let Some(old) = existing.as_ref().filter(|m| m.is_file()) {
        tmp.as_file().set_permissions(old.permissions())?;
    }
    write(&mut tmp.as_file())?;
    // On any error above or here, dropping `tmp` removes the sibling. A signal does not: an
    // interrupted pack can leave one `.scratchsmith-oci-*.tmp` beside the archive.
    tmp.persist(out)
        .with_context(|| format!("moving the OCI archive into place at {}", printable(out)))?;
    Ok(())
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
fn write_docker_archive(built: &BuiltImage, tag: &str, out: &Path) -> Result<()> {
    let config_name = format!("{}.json", built.config_digest);
    // The layer file is referenced by its gzip digest; the config records the
    // uncompressed diff_id. docker sniffs the gzip so the .tar name is fine.
    let layer_name = format!("{}/layer.tar", built.layer.digest);
    let manifest = serde_json::json!([{
        "Config": config_name,
        "RepoTags": [tag],
        "Layers": [layer_name],
    }]);
    let manifest_bytes = serde_json::to_vec(&manifest)?;

    // Owner-only: the archive holds the whole image, private `--add-file` content included.
    use std::os::unix::fs::OpenOptionsExt;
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

/// Build a reproducible, gzipped layer from the staged rootfs. The diff_id (from the
/// uncompressed tar) and the digest (from the gzip) are computed separately —
/// conflating them is the classic bug that yields unpullable images.
///
/// The tar streams through the diff_id hash into gzip, and the gzip through the digest hash,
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
            let at = e.path().map(printable).unwrap_or_else(|| printable(root));
            anyhow::Error::new(e).context(format!("reading the staged rootfs entry {at}"))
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
        .custom_flags(flags.bits() as i32)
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
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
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

fn host_architecture() -> &'static str {
    oci_arch(std::env::consts::ARCH)
}

// The image's architecture is the packed binary's (TASK-051): a static arm64 ELF packed on an
// amd64 host is an arm64 image. Only the two arches Scratchsmith targets are named. Any other
// machine keeps the host's, as before: a static i386 ELF on amd64 still runs there, and
// 32-bit ARM would need a variant.
fn image_architecture(machine: Option<u16>) -> &'static str {
    use goblin::elf::header::{EM_AARCH64, EM_X86_64};
    match machine {
        Some(EM_X86_64) => "amd64",
        Some(EM_AARCH64) => "arm64",
        _ => host_architecture(),
    }
}

/// The `--platform` a smoke run passes, `linux/<arch>`, when the image's architecture is not
/// the host's. The runtime then runs it under emulation, or fails with `exec format error`.
pub fn smoke_platform(machine: Option<u16>) -> Option<String> {
    let arch = image_architecture(machine);
    (arch != host_architecture()).then(|| format!("linux/{arch}"))
}

fn image_config(
    default_entrypoint: &Path,
    machine: Option<u16>,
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
fn bare_entry_error(kind: &str, entry: &str) -> String {
    // `{entry}=<value>` would suggest an empty name for an empty or blank entry.
    if entry.trim().is_empty() {
        return format!(
            "{kind} needs the form `NAME=value`, but an entry has no name. \
             Write `NAME=value`, or remove the entry"
        );
    }
    format!(
        "{kind} needs the form `NAME=value`, but `{entry}` has no `=`. \
         Write `{entry}=<value>`, or `{entry}=` for an empty value"
    )
}

/// clap `value_parser` for `--label`: refuses a value with no `=`, so the CLI exits 2.
pub fn label_pair(s: &str) -> Result<String, String> {
    named_pair("a label", s)
}

/// clap `value_parser` for `--env`, as `label_pair`.
pub fn env_pair(s: &str) -> Result<String, String> {
    named_pair("an env entry", s)
}

// The body of both parsers: clap takes one function per flag. `kind` as in `bare_entry_error`.
fn named_pair(kind: &str, s: &str) -> Result<String, String> {
    if s.contains('=') {
        Ok(s.to_string())
    } else {
        Err(bare_entry_error(kind, s))
    }
}

/// Refuse every label or env entry with no `=` in the effective config, in one error.
///
/// clap checks the CLI flags already. This covers the same strings from the `label` and `env`
/// keys in `scratchsmith.toml`, and runs before staging so no sink does work first.
/// `label_from` and `env_from` name where each list came from, to prefix each entry's error.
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
            Some(slot) => *slot = entry.clone(),
            None => env.push(entry.clone()),
        }
    }
    env
}

/// The result of running a packed image once.
#[derive(Debug, Clone)]
pub struct SmokeOutcome {
    /// Process exit code, or `None` if the container was killed (e.g. timeout).
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl SmokeOutcome {
    /// True when the kernel could not exec the entrypoint at all: a foreign-arch image on a
    /// host with no emulator registered for that arch (binfmt_misc).
    pub fn exec_format_failed(&self) -> bool {
        self.stderr
            .to_ascii_lowercase()
            .contains("exec format error")
    }

    /// True when the dynamic loader failed to start the binary — a missing library,
    /// missing interpreter, or bad exec. This is the staging failure a smoke-run
    /// exists to catch, distinct from the app's own non-zero exit.
    pub fn loader_failed(&self) -> bool {
        matches!(self.code, Some(126) | Some(127))
            || self.stderr.contains("error while loading shared libraries")
            || self.stderr.contains("cannot open shared object file")
            // musl's loader: a missing library, and a symbol no loaded library defines.
            || self.stderr.contains("Error loading shared library")
            || self.stderr.contains("Error relocating")
            // glibc's ld.so refusing a binary that needs a newer library version, such as
            // "version `GLIBC_2.38' not found (required by /app)", which exits 1.
            || self.stderr.contains("not found (required by")
            || self.stderr.contains("version lookup error")
            || self.stderr.lines().any(exec_not_found)
    }

    /// Exit code 125, which docker, podman and nerdctl use when they cannot run the image at
    /// all. A program can exit 125 itself too, so the code alone does not tell them apart.
    pub fn runtime_failed(&self) -> bool {
        self.code == Some(125)
    }
}

// The runtime's own line for an entrypoint it could not exec, such as runc's
// `exec /app: no such file or directory` or crun's `exec container process `/app`: No such
// file or directory`. A missing PT_INTERP fails this way. The phrase alone is not enough: an
// app that fails to open one of its own files prints it too. The mid-line `exec ` form is
// needed for podman with runc (`... container process: exec /app: ...`), so an app's own
// `myapp: exec /helper: ...` still counts. A `/` before it, as in Go's `fork/exec`, does not.
fn exec_not_found(line: &str) -> bool {
    let line = line.to_ascii_lowercase();
    line.find("no such file or directory").is_some_and(|at| {
        let before = &line[..at];
        ["exec ", "exec:", "exec container process"]
            .iter()
            .any(|word| before.starts_with(word) || before.contains(&format!(" {word}")))
    })
}

/// Run the packed image once (`<runtime> run --rm <tag> <args>`) under a timeout, so a
/// missing-library or missing-loader failure is caught before the image is trusted.
/// A timeout is treated as "started" — a long-running entrypoint is not a failure.
pub fn smoke_run(
    runtime: Runtime,
    tag: &str,
    platform: Option<&str>,
    args: &[&str],
    timeout_secs: u32,
) -> Result<SmokeOutcome> {
    // A name, so the container can be removed at the limit. Signalling the CLI is not enough:
    // it forwards SIGTERM to the container, and a PID 1 with no handler ignores it, so the
    // CLI waits for good.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let name = format!("scratchsmith-smoke-{}-{nanos}", std::process::id());
    let mut cmd = Command::new(runtime.binary());
    cmd.args(["run", "--rm", "--name", &name]);
    if let Some(platform) = platform {
        cmd.args(["--platform", platform]);
    }
    cmd.arg(tag).args(args);
    let remove = || {
        let _ = Command::new(runtime.binary())
            .args(["rm", "-f", &name])
            .output();
    };
    let limit = std::time::Duration::from_secs(timeout_secs.into());
    run_bounded(cmd, limit, SMOKE_GRACE, remove)
        .with_context(|| format!("running {} run for the smoke test", runtime.binary()))
}

// How long the CLI gets to exit once its container is removed, before it is killed.
const SMOKE_GRACE: std::time::Duration = std::time::Duration::from_secs(10);

// Run `cmd` to completion or until `limit`. At the limit, call `stop` and give the process
// `grace` to exit, then kill it. A run stopped at the limit has no exit code.
fn run_bounded(
    mut cmd: Command,
    limit: std::time::Duration,
    grace: std::time::Duration,
    stop: impl FnOnce(),
) -> Result<SmokeOutcome> {
    use std::io::Read;
    use std::process::Stdio;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    // Drain both pipes on threads, so a chatty process cannot fill one and stall.
    // The packed binary writes them, so only their tails are held (TASK-333).
    let drain = |pipe: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let bytes = pipe.map_or_else(Vec::new, |pipe| {
                crate::proc::read_tail(pipe, crate::proc::STDERR_KEPT)
            });
            String::from_utf8_lossy(&bytes).into_owned()
        })
    };
    let stdout = drain(child.stdout.take().map(|p| Box::new(p) as _));
    let stderr = drain(child.stderr.take().map(|p| Box::new(p) as _));
    let wait_until = |child: &mut std::process::Child, deadline: std::time::Instant| loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(Some(status)),
            Ok(None) if std::time::Instant::now() >= deadline => return Ok(None),
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(50)),
            Err(e) => return Err(e),
        }
    };
    let start = std::time::Instant::now();
    let status = match wait_until(&mut child, start + limit)? {
        Some(status) => status.code(),
        None => {
            stop();
            if wait_until(&mut child, std::time::Instant::now() + grace)?.is_none() {
                let _ = child.kill();
                child.wait()?;
            }
            None
        }
    };
    Ok(SmokeOutcome {
        code: status,
        stdout: stdout.join().unwrap_or_default(),
        stderr: stderr.join().unwrap_or_default(),
    })
}

fn load_archive(runtime: Runtime, archive: &Path) -> Result<()> {
    let engine = runtime.binary();
    let out = Command::new(engine)
        .arg("load")
        .arg("-i")
        .arg(archive)
        .output()
        .with_context(|| format!("running {engine} load (is the {engine} engine running?)"))?;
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
        assert!(!layer.gzip.is_empty());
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

    #[test]
    fn a_replaced_private_oci_archive_stays_0600() {
        use std::os::unix::fs::PermissionsExt;
        let (_tmp, staged, dir) = archive_dir();
        let out = dir.join("img.tar");
        std::fs::write(&out, b"the previous archive").unwrap();
        std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o600)).unwrap();
        write_archive(&staged, &out).unwrap();
        assert_eq!(mode_of(&out), 0o600, "got {:o}", mode_of(&out));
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
        write_docker_archive(&built, "scratchsmith/app:packed", &out).unwrap();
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
        let mut ar = tar::Archive::new(std::fs::File::open(&out).unwrap());
        for entry in ar.entries().unwrap() {
            let mut e = entry.unwrap();
            let path = e.path().unwrap().to_string_lossy().into_owned();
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
            manifest["config"]["size"].as_u64().unwrap() as usize,
            blobs.get(&cdig).expect("config blob").len()
        );
        assert_eq!(
            manifest["layers"][0]["size"].as_u64().unwrap() as usize,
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

    fn outcome(code: Option<i32>, stderr: &str) -> SmokeOutcome {
        SmokeOutcome {
            code,
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }

    #[test]
    fn loader_failure_is_detected_by_exit_code_or_message() {
        // A missing library shows up as exit 127 and/or the loader's message.
        assert!(outcome(Some(127), "").loader_failed());
        assert!(
            outcome(Some(1), "error while loading shared libraries: libz.so.1").loader_failed()
        );
        assert!(outcome(Some(126), "").loader_failed());
    }

    #[test]
    fn a_runtime_that_cannot_exec_the_entrypoint_is_a_loader_failure() {
        // A missing PT_INTERP: runc, crun (podman) and an older Docker daemon.
        for line in [
            "exec /app: no such file or directory",
            "Error: crun: exec container process `/app`: No such file or directory: OCI runtime \
             attempted to invoke a command that was not found",
            "docker: Error response from daemon: failed to create task for container: \
             unable to start container process: exec: \"/app\": stat /app: no such file or \
             directory: unknown.",
        ] {
            assert!(outcome(Some(1), line).loader_failed(), "{line}");
        }
    }

    #[test]
    fn musls_loader_errors_are_loader_failures() {
        // musl exits 127 on these too; the text catches a runtime that reports another code.
        for line in [
            "Error loading shared library libz.so.1: No such file or directory (needed by /app)",
            "Error relocating /app: deflate: symbol not found",
        ] {
            assert!(outcome(Some(1), line).loader_failed(), "{line}");
        }
    }

    #[test]
    fn glibc_version_errors_and_a_runtime_failure_fail_the_smoke_run() {
        // TASK-346 (F27): ld.so refuses a binary built against a newer glibc with exit 1.
        for line in [
            "/app: /lib/x86_64-linux-gnu/libc.so.6: version `GLIBC_2.38' not found (required \
             by /app)",
            "/app: relocation error: /app: symbol foo version FOO_1 not defined in file \
             libfoo.so.1 with link time reference: version lookup error",
        ] {
            assert!(outcome(Some(1), line).loader_failed(), "{line}");
        }
        // Exit code 125 is the runtime's own failure: the binary never ran.
        assert!(outcome(Some(125), "docker: Error response from daemon").runtime_failed());
        assert!(!outcome(Some(1), "").runtime_failed());
        assert!(!outcome(None, "").runtime_failed());
    }

    #[test]
    fn an_app_that_prints_the_phrase_is_not_a_loader_failure() {
        // TASK-211: the app started and failed to open one of its own files.
        for line in [
            "open /data/config.yml: no such file or directory",
            "error: /usr/libexec/helper: no such file or directory",
            "executor: cache dir: No such file or directory",
            "fork/exec /usr/bin/helper: no such file or directory",
        ] {
            assert!(!outcome(Some(1), line).loader_failed(), "{line}");
        }
        // A known limit: an app's own failed exec of a helper reads like the runtime's line.
        let line = "myapp: exec /helper: No such file or directory";
        assert!(outcome(Some(1), line).loader_failed(), "{line}");
    }

    #[test]
    fn a_bounded_run_returns_the_exit_code_and_output() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "echo out; echo err >&2; exit 3"]);
        let limit = std::time::Duration::from_secs(10);
        let got = run_bounded(cmd, limit, limit, || panic!("not at the limit")).unwrap();
        assert_eq!(got.code, Some(3));
        assert_eq!(
            (got.stdout.as_str(), got.stderr.as_str()),
            ("out\n", "err\n")
        );
    }

    #[test]
    fn a_bounded_run_holds_only_the_tail_of_its_output() {
        // TASK-333 (F20). The packed binary writes the smoke run's output, so it is bounded.
        let mut cmd = Command::new("sh");
        cmd.args([
            "-c",
            "head -c 300000 /dev/zero | tr '\\0' a >&2; echo last >&2; exit 1",
        ]);
        let limit = std::time::Duration::from_secs(30);
        let got = run_bounded(cmd, limit, limit, || panic!("not at the limit")).unwrap();
        // docs/usage.md promises the last 64 KiB, so pin the number, not the constant.
        assert_eq!(got.stderr.len(), 64 * 1024);
        assert!(
            got.stderr.ends_with("alast\n"),
            "{}",
            &got.stderr[got.stderr.len() - 9..]
        );
    }

    #[test]
    fn a_bounded_run_that_ignores_sigterm_ends_at_the_limit() {
        // A PID 1 with no handler ignores SIGTERM. `stop` stands in for `rm -f` and does
        // nothing here, so the grace runs out and the process is killed.
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "trap '' TERM; exec sleep 30"]);
        let short = std::time::Duration::from_millis(200);
        let stopped = std::cell::Cell::new(false);
        let start = std::time::Instant::now();
        let got = run_bounded(cmd, short, short, || stopped.set(true)).unwrap();
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        assert!(stopped.get());
        assert_eq!(got.code, None);
        assert!(!got.loader_failed());
    }

    #[test]
    fn an_app_nonzero_exit_is_not_a_loader_failure() {
        // The binary started fine and chose to exit non-zero (e.g. bad args).
        assert!(!outcome(Some(2), "error: missing subcommand").loader_failed());
        // A timeout (code None) means it started and kept running.
        assert!(!outcome(None, "").loader_failed());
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

    // A smoke run names the platform only for an image of another architecture than the
    // host's, and a run the kernel could not exec reads as a missing emulator.
    #[test]
    fn a_foreign_image_smokes_with_its_platform() {
        use goblin::elf::header::{EM_AARCH64, EM_RISCV, EM_X86_64};
        let host = crate::resolver::host_machine();
        assert_eq!(smoke_platform(Some(host)), None);
        assert_eq!(smoke_platform(None), None);
        assert_eq!(smoke_platform(Some(EM_RISCV)), None);
        let (other, arch) = match host {
            EM_AARCH64 => (EM_X86_64, "linux/amd64"),
            _ => (EM_AARCH64, "linux/arm64"),
        };
        assert_eq!(smoke_platform(Some(other)).as_deref(), Some(arch));
        let outcome = |stderr: &str| SmokeOutcome {
            code: Some(255),
            stdout: String::new(),
            stderr: stderr.into(),
        };
        assert!(outcome("exec /app: exec format error\n").exec_format_failed());
        assert!(!outcome("exec /app: no such file or directory\n").exec_format_failed());
    }

    // TASK-051: the packed ELF names the arch, not the host, so an arm64 binary packed from a
    // target sysroot on an amd64 host is stamped arm64. Any other machine keeps the host's.
    #[test]
    fn image_config_stamps_the_packed_binarys_architecture() {
        use goblin::elf::header::{EM_386, EM_AARCH64, EM_RISCV, EM_X86_64};
        for (machine, arch) in [
            (Some(EM_X86_64), "amd64"),
            (Some(EM_AARCH64), "arm64"),
            (Some(EM_386), host_architecture()),
            (Some(EM_RISCV), host_architecture()),
            (None, host_architecture()),
        ] {
            let cfg = image_config(Path::new("/app"), machine, "abc", &ImageConfig::default());
            assert_eq!(cfg["architecture"], arch, "{machine:?}");
            assert!(cfg.get("variant").is_none());
        }
    }
}
