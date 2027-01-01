//! Read the OCI-layout tarball: its index.json, its manifest.json, and each blob, checked
//! against its digest.

use super::blobs::{Blobs, Hashing, SPOOL_BUF};
use super::compression_of;
use super::headers::{read_as_go, read_two_ways, GoEntry};
use super::json::{checked_json, Doc};
use super::limits::{
    escape_tar_err, gib, shown, Budget, Source, MAX_ENTRY_BYTES, MAX_JSON_BYTES, MAX_PIPE_BYTES,
    MAX_RECORD_BYTES, SHOWN_MAX,
};
use super::tar_guard::TarGuard;
use crate::display::printable;
use crate::image::hex;
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::ffi::OsStr;
use std::io::{Read, Write as _};
use std::ops::Bound;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

// What `read_archive` takes out of the OCI-layout tarball.
#[derive(Debug)]
pub(super) struct Layout {
    // Each blob, verified, in the archive file or in a spool file.
    pub(super) blobs: Blobs,
    // index.json, parsed.
    pub(super) index: serde_json::Value,
    // A Docker-format manifest.json, as `docker save` writes beside the OCI layout, unparsed.
    pub(super) docker_manifest: Option<Vec<u8>>,
}

// Read every blob, index.json and manifest.json out of the OCI-layout tarball, verifying each
// blob's bytes hash to the digest in its name — a tampered archive fails loudly rather than
// extracting. Each blob is hashed as it streams past, so no layer is held in memory. An archive
// file's blobs stay where they are, to be read again through the same descriptor. A pipe cannot
// be read again, so its blobs are copied to the spool file `spool`.
pub(super) fn read_archive(archive: &Path, spool: std::fs::File) -> Result<Layout> {
    let file =
        std::fs::File::open(archive).with_context(|| format!("opening {}", printable(archive)))?;
    let meta = file
        .metadata()
        .with_context(|| format!("reading {}", printable(archive)))?;
    let mut budget = archive_budget(&meta);
    let source = budget.source;
    let whole = not_compressed(&file).with_context(|| format!("reading {}", printable(archive)))?;
    let guard = TarGuard::new(whole, &budget, "the archive");
    let described = guard.entry();
    let mut ar = tar::Archive::new(guard);
    let mut at = HashMap::new();
    let mut end = 0u64;
    let (mut index_bytes, mut docker_manifest, mut repositories) = (None, None, false);
    let mut links = Links::default();
    for entry in ar.entries().context("reading OCI archive")? {
        let mut e = entry.map_err(escape_tar_err)?;
        if read_two_ways(&mut e, &described.borrow(), "the OCI archive")? {
            continue;
        }
        // The name that `docker load` reads, which can differ from tar's: a PAX value may hold a
        // newline, and a GNU long name a zero byte.
        let GoEntry { name, kind } = read_as_go(&e, &described.borrow(), "the OCI archive")?;
        let stored = String::from_utf8_lossy(&name).into_owned();
        // Match the name as the tools that extract the archive read it: `tar -cf img.tar .`
        // inside a layout directory stores `./index.json`, and `/index.json`, `a/../index.json`
        // or `index.json/` name the same file to them. So no alias can hide a second index
        // from the check below. Errors still quote the stored name.
        let Some(raw) = clean_archive_name(&name) else {
            bail!(
                "refusing {} in the OCI archive: the name climbs above the archive's root",
                shown(&stored, SHOWN_MAX)
            );
        };
        // Compared only with ASCII names and hashes, which a replaced byte never matches.
        let path = String::from_utf8_lossy(&raw);
        refuse_misread_kind(kind, &path, &stored)?;
        links.follow(kind, &raw, &stored)?;
        repositories |= path == "repositories" && !kind.is_dir();
        if !read_as_file(&path) {
            continue; // unused, so never read
        }
        // Two index.json entries (or `index.json` and `./index.json`) can name two images. Keeping
        // the last one silently could unpack an image other tools never show. Refuse before
        // reading the second. A second manifest.json is the same for `docker load`.
        if (path == "index.json" && index_bytes.is_some())
            || (path == "manifest.json" && docker_manifest.is_some())
        {
            bail!(
                "refusing a second {path} ({}) in the OCI archive: it is not clear which image to unpack",
                shown(&stored, SHOWN_MAX)
            );
        }
        if let Some(digest) = blob_digest(&path) {
            // A copy of a blob already seen is hashed and charged, but not stored again, so a
            // small piped archive cannot repeat one large blob to fill the target's file system.
            // tar reads a blob entry (a plain file, checked above) as its bytes in the archive
            // from `start`, which is where an archive file's blob is read again.
            let again = at.contains_key(digest);
            let start = e.raw_file_position();
            let mut out = Hashing {
                out: if again || source == Source::File {
                    Box::new(std::io::sink()) as Box<dyn std::io::Write>
                } else {
                    Box::new(std::io::BufWriter::with_capacity(SPOOL_BUF, &spool))
                },
                hash: Sha256::new(),
            };
            let limit = EntryLimit {
                name: &stored,
                cap: MAX_ENTRY_BYTES,
            };
            let len = read_bounded(&mut e, &mut budget, limit, &mut out)?;
            out.flush()?;
            let actual = hex(out.hash.finalize());
            if actual != digest {
                bail!("blob sha256:{} does not match its content (got sha256:{actual}) — tampered archive", shown(digest, SHOWN_MAX));
            }
            if !again && source == Source::Pipe {
                at.insert(digest.to_string(), (end, len));
                end += len;
            } else if !again {
                at.insert(digest.to_string(), (start, len));
            }
            continue;
        }
        // Read whole into memory, so held to the JSON limit, not the entry limit.
        let mut buf = Vec::new();
        let limit = EntryLimit {
            name: &stored,
            cap: MAX_JSON_BYTES,
        };
        read_bounded(&mut e, &mut budget, limit, &mut buf)?;
        if path == "index.json" {
            index_bytes = Some(buf);
        } else {
            docker_manifest = Some(buf);
        }
    }
    let index = parse_index(index_bytes)?;
    refuse_old_load(repositories, docker_manifest.is_some())?;
    drop(ar);
    Ok(Layout {
        blobs: Blobs {
            file: match source {
                Source::File => file,
                Source::Pipe => spool,
            },
            at,
            source,
        },
        index,
        docker_manifest,
    })
}

// `archive` as it was given, unless its first bytes are compressed data. `docker load` decompresses
// such an archive, and in a tar those bytes are the first entry's name, so one file could be a tar
// here and another archive there. The bytes read go back in front, because a pipe gives them once.
fn not_compressed(mut archive: impl Read) -> Result<impl Read> {
    let mut head = Vec::with_capacity(6);
    archive.by_ref().take(6).read_to_end(&mut head)?;
    if let Some(sniffed) = compression_of(&head) {
        bail!(
            "refusing the OCI archive: its bytes start as {sniffed} data, which `docker load` \
             decompresses and unpack does not. If it is a compressed archive, decompress it first"
        );
    }
    Ok(std::io::Cursor::new(head).chain(archive))
}

fn parse_index(bytes: Option<Vec<u8>>) -> Result<serde_json::Value> {
    let bytes = bytes.context("archive has no index.json — not an OCI image layout")?;
    checked_json(&bytes, Doc::Manifest).context("parsing index.json")
}

// Without a manifest.json, `docker load` with the classic image store of Docker 28 and older reads
// the image format from before Docker 1.10: `<id>/json` and `<id>/layer.tar` for each image, and
// the `repositories` file for their tags. It never reads index.json (TASK-852). Without the
// `repositories` file that load ends with an error, though it can leave an untagged image in the
// store, so an OCI archive that has neither file passes.
fn refuse_old_load(repositories: bool, docker_manifest: bool) -> Result<()> {
    if repositories && !docker_manifest {
        bail!(
            "refusing the OCI archive: it holds `repositories` and no manifest.json, so `docker \
             load` can load an image that index.json does not name"
        );
    }
    Ok(())
}

// The digest that a cleaned entry name gives, if it is a blob's.
fn blob_digest(path: &str) -> Option<&str> {
    path.strip_prefix("blobs/sha256/").filter(|d| !d.is_empty())
}

// Whether `unpack` and the image tools read the entry of this cleaned name as a file.
fn read_as_file(path: &str) -> bool {
    blob_digest(path).is_some() || path == "index.json" || path == "manifest.json"
}

// A link, directory or sparse entry (GNU or PAX) at a name the image tools open as a file, or
// anything but a plain directory at the blob directories, lets them read other bytes than the entry
// `unpack` verified, or fails there.
// The `blobs/` and `blobs/sha256/` directory entries are what a skopeo/buildah export
// holds, so those still pass. tar fills a sparse entry's holes with zeros on read, so a
// few header bytes can claim any size: this refuses one before reading it.
fn refuse_misread_kind(kind: tar::EntryType, path: &str, stored: &str) -> Result<()> {
    let file = read_as_file(path);
    let dir = path == "blobs" || path == "blobs/sha256";
    if (file && !kind.is_file()) || (dir && !kind.is_dir()) {
        bail!(
            "refusing {} in the OCI archive: image tools read that name as a {}, and the \
             entry is not one",
            shown(stored, SHOWN_MAX),
            if file { "file" } else { "directory" }
        );
    }
    Ok(())
}

#[derive(Default)]
struct Links {
    // The names that are links once a tool has extracted the entries so far, none beneath another.
    names: BTreeSet<PathBuf>,
    // The length of every link name so far, and `LINK_COST` for each, also of one that another entry
    // replaced.
    bytes: u64,
}

// About what a link takes in `Links::names` beside its name.
const LINK_COST: u64 = 80;

impl Links {
    // Refuse an entry beneath a link. With the classic image store, `docker load` extracts the whole
    // archive first and follows the link, so after a link `d` to `.`, the entry `d/manifest.json`
    // replaces the `manifest.json` read here (TASK-852). A hard link can name a symlink, so it
    // counts too. `path` is the cleaned name in bytes: two names can be the same text once a byte
    // that is not UTF-8 is replaced.
    fn follow(&mut self, kind: tar::EntryType, path: &[u8], stored: &str) -> Result<()> {
        if path.is_empty() {
            return Ok(()); // the root, which those tools skip
        }
        let path = Path::new(OsStr::from_bytes(path));
        // Paths sort by component, so a link above `path` comes right before it.
        let before = (Bound::Unbounded, Bound::Excluded(path));
        let above = self.names.range::<Path, _>(before).next_back();
        if let Some(link) = above.filter(|link| path.starts_with(link)) {
            bail!(
                "refusing {} in the OCI archive: it lies beneath {}, which the archive stores as a \
                 link, so image tools can write it to another place",
                shown(stored, SHOWN_MAX),
                shown(link.display(), SHOWN_MAX)
            );
        }
        // An entry replaces what is at its name. Only a directory over a directory keeps what lies
        // beneath, and nothing lies beneath a link.
        if kind.is_dir() {
            self.names.remove(path);
            return Ok(());
        }
        let from = (Bound::Included(path), Bound::Unbounded);
        while let Some(gone) = self.names.range::<Path, _>(from).next() {
            if !gone.starts_with(path) {
                break;
            }
            let gone = gone.clone();
            self.names.remove(&gone);
        }
        if kind.is_symlink() || kind.is_hard_link() {
            self.bytes += path.as_os_str().len() as u64 + LINK_COST;
            if self.bytes > MAX_RECORD_BYTES {
                bail!(
                    "refusing an OCI archive whose links take more than {} MiB of memory",
                    MAX_RECORD_BYTES >> 20
                );
            }
            self.names.insert(path.to_path_buf());
        }
        Ok(())
    }
}

// A stored name as `path.Clean` reads it once its leading `/` is dropped, which is where an
// extracting tool writes the entry: `.` parts and repeated or trailing `/` drop, and `..` takes
// back the part before it. `None` for a name that climbs above the root, which those tools
// refuse. The root itself is "".
pub(super) fn clean_archive_name(name: &[u8]) -> Option<Vec<u8>> {
    let mut parts: Vec<&[u8]> = Vec::new();
    for part in name.split(|&b| b == b'/') {
        match part {
            b"" | b"." => {}
            b".." => {
                parts.pop()?;
            }
            part => parts.push(part),
        }
    }
    Some(parts.join(&b'/'))
}

// The entries read can never hold more bytes than the archive file itself. A pipe reports no
// length, so it gets a fixed budget.
fn archive_budget(meta: &std::fs::Metadata) -> Budget {
    if meta.is_file() {
        Budget {
            left: meta.len(),
            source: Source::File,
        }
    } else {
        Budget {
            left: MAX_PIPE_BYTES,
            source: Source::Pipe,
        }
    }
}

// The most bytes one archive entry may hold, and its stored name for an error.
#[derive(Clone, Copy)]
struct EntryLimit<'a> {
    name: &'a str,
    cap: u64,
}

// Copy one archive entry of at most `limit.cap` bytes to `out`, charging it to `budget`, and
// return its length. Bytes past the budget were never stored in the file, only synthesized by the
// reader. The cap holds for a large or a sparse file on disk, whose budget is its length.
fn read_bounded(
    entry: impl Read,
    budget: &mut Budget,
    limit: EntryLimit<'_>,
    out: &mut impl std::io::Write,
) -> Result<u64> {
    let EntryLimit { name, cap } = limit;
    let mut entry = entry.take(budget.left.min(cap).saturating_add(1));
    let mut chunk = vec![0u8; SPOOL_BUF];
    let mut len = 0u64;
    loop {
        let n = match entry.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        out.write_all(&chunk[..n])?;
        len += n as u64;
    }
    if len > cap {
        let mib = if cap >= 1 << 20 {
            // Every MiB-sized cap is a whole number of MiB, so this never rounds down.
            debug_assert_eq!(cap % (1 << 20), 0);
            format!(" ({} MiB)", cap >> 20)
        } else {
            String::new()
        };
        bail!(
            "OCI archive entry {} is larger than {cap} bytes{mib}; refusing",
            shown(name, SHOWN_MAX)
        );
    }
    if len > budget.left && budget.source == Source::Pipe {
        bail!(
            "OCI archive entry {} takes the piped archive past {MAX_PIPE_BYTES} bytes ({}); \
             refusing",
            shown(name, SHOWN_MAX),
            gib(MAX_PIPE_BYTES)
        );
    }
    if len > budget.left {
        bail!(
            "OCI archive entry {} holds more bytes than the archive itself; refusing",
            shown(name, SHOWN_MAX)
        );
    }
    budget.left -= len;
    Ok(len)
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests;
