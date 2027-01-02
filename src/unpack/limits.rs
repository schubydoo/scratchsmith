//! The limits `unpack` holds a hostile archive to, the budget for what the archive may still
//! hold, and the bounded, escaped form in which an error shows archive text.

use crate::display::escape_for_display;
use std::fmt::Write as _;

// The most all of an image's layers may hold together once decompressed, so a tiny hostile archive
// with a highly compressible layer cannot fill the disk (a "decompression bomb"). One layer may take
// all of it. A manifest can list one small gzip bomb many times, and each listing inflates again and
// is written to the target. Only the layer being applied is spooled, so an archive file takes about
// twice this on disk, and a piped one three times. This counts bytes and not disk blocks, so
// many small files take more. `unpack --max-size` sets another value, and this is its default.
//
// Small for the fuzz targets, whose inputs must not fill the disk of the runner. The real value comes
// last, because scripts/check_doc_lists.py compares the last one with the docs.
#[cfg(fuzzing)]
pub(crate) const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
#[cfg(not(fuzzing))]
pub(crate) const MAX_TOTAL_BYTES: u64 = 16 * 1024 * 1024 * 1024;

// Room for what gzip can add to a layer of MAX_TOTAL_BYTES (stored deflate blocks add 5 bytes per
// 64 KiB). The stored size counts against the total too, so a blob that needs this room is refused
// later, with the error about the total. So a larger `--max-size` needs no more room.
const GZIP_ROOM: u64 = 16 * 1024 * 1024;

// The most one archive entry may hold, without `--max-size`.
pub(crate) const MAX_ENTRY_BYTES: u64 = MAX_TOTAL_BYTES + GZIP_ROOM;

// The most all layers may hold together once decompressed, which also bounds one archive entry and a
// whole pipe.
#[derive(Clone, Copy, Debug)]
pub(super) struct MaxSize {
    pub(super) bytes: u64,
    // The user can set it with `unpack --max-size`, so an error names the flag. `pack` has a
    // `--max-size` of another meaning.
    pub(super) flag: bool,
}

impl MaxSize {
    // A `--max-size` can be `u64::MAX`, because `parse_size` saturates.
    pub(super) fn entry(self) -> u64 {
        self.bytes.saturating_add(GZIP_ROOM)
    }

    // The end of an error about a limit that follows from this one.
    pub(super) fn advice(self) -> &'static str {
        if self.flag {
            ". If you trust the archive, set a higher --max-size"
        } else {
            ""
        }
    }
}

// The most index.json, manifest.json, or an index, manifest or config blob may hold, as `unpack`
// reads each whole into memory. The distribution registry refuses a manifest or index over 4 MiB,
// and a config is far smaller.
pub(crate) const MAX_JSON_BYTES: u64 = 4 * 1024 * 1024;

// The most layers one image manifest may list. Overlay mounts stop near 500 layers, so no
// runtime runs an image with more.
pub(crate) const MAX_LAYERS: usize = 500;

// The longest path an entry may have, and the longest path in the image a walk may resolve
// it to through symlinks. No image holds a path near this, and each record `unpack` keeps
// across layers holds one (TASK-351, 352).
pub(super) const MAX_IMAGE_PATH: usize = 64 * 1024;

// The most directories that extracting one entry may make for its parents, and the most parents
// that the path of a layer's entry may name, whether they exist or not (TASK-807).
pub(super) const MAX_DIRS_PER_ENTRY: usize = 1024;

// The most bytes that the paths of one layer's entries and whiteouts may take in all, since the
// scan holds them in memory. A path that repeats counts each time. 2.6 million paths of 100 bytes
// fit (TASK-807).
pub(super) const MAX_LAYER_PATHS: u64 = 256 * 1024 * 1024;

// The most entries, whiteouts and names of PAX global headers that one layer may hold, also those that
// repeat. The scan keeps a record of each in memory, and a short name costs MAX_LAYER_PATHS little. Each
// takes a block of 512 bytes or more, so a layer of 2050 MiB, the most that 2.10.0 took, holds no more
// (TASK-930).
//
// Small for the fuzz targets, as `MAX_TOTAL_BYTES`, so that `unpack_structured` can go past it.
#[cfg(fuzzing)]
pub(super) const MAX_LAYER_RECORDS: u64 = 1024;
#[cfg(not(fuzzing))]
pub(super) const MAX_LAYER_RECORDS: u64 = 4_198_400;

// The most files, directories and links all of an image's layers may make together, counting
// the parent directories that an entry's path makes, so a small archive cannot fill a
// filesystem's inodes or directory blocks (TASK-352).
pub(super) const MAX_IMAGE_ENTRIES: u64 = 4_000_000;

// The most directories that all of an image's layers may make for whiteouts alone. No image needs more
// than a few. Past it `unpack` makes none for the layer and warns, as an image with more unpacked before
// it made any (TASK-1016).
pub(super) const MAX_MARKER_DIRS: u64 = 100_000;

// The most bytes of image paths that the setuid/setgid, held directory-mode, device and FIFO, hard
// link name, AUFS file and PAX global header records may take in all, with a fixed charge for each
// such header (TASK-351, TASK-862). The links of the archive itself are held to it too, on their
// own (TASK-852), and so are the file capabilities, which only warn past it.
pub(super) const MAX_RECORD_BYTES: u64 = 64 * 1024 * 1024;

// The most archive text one error quotes. An honest path is at most PATH_MAX (4096) bytes,
// so only a hostile string (a tar long name, or a JSON string, can run to the layer cap) is
// ever cut. tar's own error chain can quote three paths (entry, `--output`, link target).
pub(super) const SHOWN_MAX: usize = 8 * 1024;
const TAR_ERR_MAX: usize = 64 * 1024;

// Where the OCI archive's bytes come from. A regular file is read again in place. Anything else is
// read once, as a pipe is, so its blobs go to a spool file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Source {
    File,
    Pipe,
}

// What the archive can still hold, and the source that set it, so an error names the limit that
// was hit. `max` bounds a pipe.
pub(super) struct Budget {
    pub(super) left: u64,
    pub(super) source: Source,
    pub(super) max: MaxSize,
}

// The most one tar meta entry in an archive or a layer may hold: a GNU long name or long link, a
// PAX header, or a GNU sparse entry's extension blocks. tar reads each whole into memory before
// `read_archive` or `scan_layer` sees the entry it describes, so no budget there charges it
// (TASK-363, TASK-807). An OCI layout's names are a few hundred bytes, and a path in an image is
// at most PATH_MAX (4096) to a program that opens it.
pub(super) const META_MAX: u64 = 1024 * 1024;

// tar quotes archive bytes (entry paths, link names, raw header fields) in its own errors, so
// escape the whole cause chain before it joins ours. It is a whole message, so no quotes. A `Refusal`
// is ours already.
pub(crate) fn escape_tar_err(err: std::io::Error) -> anyhow::Error {
    if let Some(Refusal(text)) = err.get_ref().and_then(|err| err.downcast_ref()) {
        return anyhow::Error::msg(text.clone());
    }
    let err = anyhow::Error::from(err);
    let (text, cut) = bounded(format_args!("{err:#}"), TAR_ERR_MAX);
    anyhow::Error::msg(text + &cut)
}

// An error that passes through the tar crate, its archive text escaped with `shown`.
#[derive(Debug)]
pub(super) struct Refusal(pub(super) String);

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refusal {}

// Archive text for an error line: escaped, bounded, and quoted. Escaping stops a forged line;
// the quotes show where the archive's words end, so a name cannot forge words of ours inside
// the line, nor fake the cut marker, which stays outside them.
pub(super) fn shown(text: impl std::fmt::Display, max: usize) -> String {
    let (text, cut) = bounded(text, max);
    format!("\"{text}\"{cut}")
}

// Escaped by `escape_for_display`, plus the marker for what was cut. Escaping grows a control
// byte sixfold, so only the first `max` bytes are kept and escaped, and the rest is counted.
fn bounded(text: impl std::fmt::Display, max: usize) -> (String, String) {
    let mut head = Head {
        kept: String::new(),
        max,
        cut: 0,
    };
    let _ = write!(head, "{text}");
    let cut = match head.cut {
        0 => String::new(),
        n => format!("…(+{n} bytes)"),
    };
    (escape_for_display(&head.kept), cut)
}

// Keeps the first `max` bytes written (cut on a char boundary) and counts the rest, so a
// huge `Display` is never copied whole.
struct Head {
    kept: String,
    max: usize,
    cut: usize,
}

impl std::fmt::Write for Head {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let mut room = if self.cut == 0 {
            s.len().min(self.max - self.kept.len())
        } else {
            0
        };
        while !s.is_char_boundary(room) {
            room -= 1;
        }
        self.kept.push_str(&s[..room]);
        self.cut += s.len() - room;
        Ok(())
    }
}

// A limit for an error: its bytes, and the same in the largest binary unit that divides it.
pub(super) fn limit_shown(bytes: u64) -> String {
    let unit = [(30, "GiB"), (20, "MiB"), (10, "KiB")]
        .into_iter()
        .find(|(shift, _)| bytes > 0 && bytes.trailing_zeros() >= *shift);
    match unit {
        Some((shift, unit)) => format!("{bytes} bytes ({} {unit})", bytes >> shift),
        None => format!("{bytes} bytes"),
    }
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests;
