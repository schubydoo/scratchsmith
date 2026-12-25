//! The verified blobs of an archive, the capped read of a JSON blob, the writer and the reader
//! that hash a blob as it passes, the spool files that hold a piped archive's blobs and the layer
//! being applied, and the copy or capped gunzip that fills the layer's.

use super::limits::{shown, Source, MAX_JSON_BYTES, MAX_LAYER_BYTES, SHOWN_MAX};
use crate::display::printable;
use crate::image::hex;
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{Read, Seek, Write as _};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

// A JSON blob (index, manifest, config), read back into memory. Refused over MAX_JSON_BYTES before
// any read, so a hostile index cannot name a 2 GiB layer as its manifest (TASK-573).
pub(super) fn blob(blobs: &Blobs, digest: &str) -> Result<Vec<u8>> {
    let reader = blobs.reader(digest)?;
    // The digest names a blob the archive holds, so it is hex.
    if reader.len > MAX_JSON_BYTES {
        bail!(
            "blob sha256:{digest} is {} bytes, over the limit of {MAX_JSON_BYTES} bytes ({} MiB) \
             for an image index, manifest or config; refusing",
            reader.len,
            MAX_JSON_BYTES >> 20
        );
    }
    let mut bytes = Vec::with_capacity(usize::try_from(reader.len).unwrap_or(0));
    let mut reader = Rehash::new(reader);
    reader.read_to_end(&mut bytes).context("reading a blob")?;
    reader.check(digest)?;
    Ok(bytes)
}

// The read size for spool files.
pub(super) const SPOOL_BUF: usize = 64 * 1024;

// A spool file, as an error names it.
pub(super) const SPOOL: &str = "the spool file";

// Where `unpack` may spool blobs and inflated layers, best first: the nearest directory at or
// above `dest`, so the spool is on the file system that must hold the layers anyway, not on a
// `$TMPDIR` that may be RAM or small. The paths are the caller's, never archive text.
//
// Without O_TMPFILE (NFS), the spool file keeps a name (`.nfsXXXX`) until it is closed, so an
// existing `dest` first tries its parent on the same file system: no spool name then sits in the
// tree being extracted (TASK-570). The parent is of the canonical `dest`, as the lexical one of
// `.`, `x/..` or a symlink to an ancestor is inside the tree.
fn spool_dirs(dest: &Path) -> Vec<PathBuf> {
    let nearest = dest
        .ancestors()
        .map(or_dot)
        .find(|a| a.is_dir())
        .unwrap_or(Path::new("."));
    let mut dirs = vec![nearest.to_path_buf()];
    if nearest == dest {
        if let Some(parent) = std::fs::canonicalize(dest)
            .ok()
            .and_then(|d| d.parent().map(Path::to_path_buf))
        {
            if same_dev(&parent, dest) {
                dirs.insert(0, parent);
            }
        }
    }
    dirs
}

// The first spool file for `dest`, and the directory that `unpack` spools in.
pub(super) fn spool_for(dest: &Path) -> Result<(std::fs::File, PathBuf)> {
    first_spool(&spool_dirs(dest))
}

// The first spool file, in the first of `dirs` that takes one, and that directory for the
// later ones. Tried, not predicted: a sandbox such as Landlock refuses a create that access()
// allows.
fn first_spool(dirs: &[PathBuf]) -> Result<(std::fs::File, PathBuf)> {
    let (last, better) = dirs.split_last().context("no directory to spool in")?;
    for dir in better {
        if let Ok(file) = spool_file(dir) {
            return Ok((file, dir.clone()));
        }
    }
    Ok((spool_file(last)?, last.clone()))
}

// An empty relative path, as `Path::parent` gives for a bare name, means the working directory.
fn or_dot(path: &Path) -> &Path {
    if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    }
}

fn same_dev(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    matches!(
        (std::fs::metadata(a), std::fs::metadata(b)),
        (Ok(a), Ok(b)) if a.dev() == b.dev()
    )
}

// An unnamed file in `dir` (O_TMPFILE, or where the file system lacks it, a random name unlinked
// at once), so no path reaches its hostile bytes and it is gone however unpack ends.
pub(super) fn spool_file(dir: &Path) -> Result<std::fs::File> {
    let file = tempfile::tempfile_in(dir)
        .with_context(|| format!("making a spool file in {}", printable(dir)))?;
    #[cfg(test)]
    SPOOL_FILES.with_borrow_mut(|files| {
        if let Some(files) = files {
            files.extend(file.try_clone());
        }
    });
    Ok(file)
}

// Every spool file made on this thread since a test set a list here, so it can read their sizes after
// the unpack. `None` for each other test, because each one stays open (TASK-951).
#[cfg(test)]
thread_local!(static SPOOL_FILES: std::cell::RefCell<Option<Vec<std::fs::File>>> =
    const { std::cell::RefCell::new(None) });

// Every verified blob: where each sits in `file` (its start and length), by its sha256 hex
// digest. `file` is the archive itself for `Source::File`, and for `Source::Pipe` the spool file.
#[derive(Debug)]
pub(super) struct Blobs {
    pub(super) file: std::fs::File,
    pub(super) at: HashMap<String, (u64, u64)>,
    pub(super) source: Source,
}

impl Blobs {
    pub(super) fn contains_key(&self, digest: &str) -> bool {
        self.at.contains_key(digest)
    }

    pub(super) fn reader<'a>(&'a self, digest: &'a str) -> Result<Region<'a>> {
        let &at = self.at.get(digest).with_context(|| {
            format!(
                "archive is missing blob sha256:{}",
                shown(digest, SHOWN_MAX)
            )
        })?;
        let name = match self.source {
            Source::File => "the OCI archive",
            Source::Pipe => SPOOL,
        };
        Ok(Region::new(&self.file, name, digest, at))
    }
}

// `len` bytes of a file from `start`, read in place with positioned reads.
pub(super) struct Region<'a> {
    file: &'a std::fs::File,
    // What `file` is, for an error.
    name: &'static str,
    // The sha256 of the blob this was read from, for an error.
    digest: &'a str,
    start: u64,
    pub(super) len: u64,
    pos: u64,
}

impl<'a> Region<'a> {
    // `start` and `len` come as one pair, as `Blobs::at` holds them.
    pub(super) fn new(
        file: &'a std::fs::File,
        name: &'static str,
        digest: &'a str,
        (start, len): (u64, u64),
    ) -> Self {
        Region {
            file,
            name,
            digest,
            start,
            len,
            pos: 0,
        }
    }
}

impl Read for Region<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.len.saturating_sub(self.pos);
        let n = usize::try_from(left).map_or(buf.len(), |left| left.min(buf.len()));
        if n == 0 {
            return Ok(0);
        }
        let n = self.file.read_at(&mut buf[..n], self.start + self.pos)?;
        if n == 0 {
            // The file is shorter than the blob it holds: never a clean end.
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!(
                    "{} ends before the end of blob sha256:{}; refusing",
                    self.name, self.digest
                ),
            ));
        }
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for Region<'_> {
    fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> {
        let pos = match to {
            std::io::SeekFrom::Start(n) => Some(n),
            std::io::SeekFrom::End(d) => self.len.checked_add_signed(d),
            std::io::SeekFrom::Current(d) => self.pos.checked_add_signed(d),
        };
        self.pos = pos.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "seek before the start of a blob",
            )
        })?;
        Ok(self.pos)
    }
}

// Writes on to `out`, the spool or a sink, hashing what it wrote.
pub(super) struct Hashing<W> {
    pub(super) out: W,
    pub(super) hash: Sha256,
}

impl<W: std::io::Write> std::io::Write for Hashing<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.out.write(buf).map_err(spool_err)?;
        self.hash.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush().map_err(spool_err)
    }
}

// Reads a blob on, hashing what it read, so its use can check that the bytes are still the
// ones `read_archive` verified. Something else can rewrite an archive file between the passes.
pub(super) struct Rehash<R> {
    inner: R,
    hash: Sha256,
}

impl<R: Read> Rehash<R> {
    pub(super) fn new(inner: R) -> Self {
        Rehash {
            inner,
            hash: Sha256::new(),
        }
    }

    // Hash the rest of the blob, and refuse unless the whole of it hashes to `digest`, a verified
    // blob's.
    pub(super) fn check(mut self, digest: &str) -> Result<()> {
        std::io::copy(&mut self, &mut std::io::sink()).context("reading a blob")?;
        if hex(self.hash.finalize()) != digest {
            bail!("blob sha256:{digest} changed in the archive after unpack verified it; refusing");
        }
        Ok(())
    }
}

impl<R: Read> Read for Rehash<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hash.update(&buf[..n]);
        Ok(n)
    }
}

// A sink never fails, so a write error is the spool's.
// By value, as `map_err` passes it.
#[allow(clippy::needless_pass_by_value)]
fn spool_err(err: std::io::Error) -> std::io::Error {
    std::io::Error::new(err.kind(), format!("writing the spool file: {err}"))
}

// Copy an uncompressed layer as it is to the spool file `out`.
pub(super) fn copy_layer(mut layer: impl Read, out: &std::fs::File) -> Result<()> {
    let mut out = std::io::BufWriter::with_capacity(SPOOL_BUF, out);
    let mut chunk = vec![0u8; SPOOL_BUF];
    loop {
        let n = match layer.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(anyhow::Error::from(e).context("reading a layer")),
        };
        out.write_all(&chunk[..n]).map_err(spool_err)?;
    }
    out.flush().map_err(spool_err)?;
    Ok(())
}

// Decompress a gzip layer, refusing one that expands past the cap (decompression bomb).
// Every member is read, as Go's `gzip.Reader` (and so Docker) reads them: a first-member-only
// read let a second member carry files the runtime installs and the audit never saw. Bytes
// after the last member that are not another gzip header fail, as they do in Go. `left` is what
// the total budget still allows: decoding stops one byte past it, and the caller refuses. The
// layer goes to the spool file `out`, and its length and sha256 come back.
pub(super) fn gunzip(data: impl Read, left: u64, out: &std::fs::File) -> Result<(u64, String)> {
    let mut gz = flate2::read::MultiGzDecoder::new(data).take(MAX_LAYER_BYTES.min(left) + 1);
    let mut out = std::io::BufWriter::with_capacity(SPOOL_BUF, out);
    let mut chunk = vec![0u8; SPOOL_BUF];
    let mut len = 0u64;
    let mut hash = Sha256::new();
    loop {
        let n = match gz.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(anyhow::Error::from(e).context("decompressing layer")),
        };
        out.write_all(&chunk[..n]).map_err(spool_err)?;
        hash.update(&chunk[..n]);
        len += n as u64;
    }
    out.flush().map_err(spool_err)?;
    if len > MAX_LAYER_BYTES {
        bail!("layer decompresses past {MAX_LAYER_BYTES} bytes; refusing (possible decompression bomb)");
    }
    Ok((len, hex(hash.finalize())))
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests;
