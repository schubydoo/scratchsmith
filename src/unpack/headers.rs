//! Refuse a tar entry whose header a Go-based container runtime reads another way than the tar
//! crate does, and read an entry's owner as that runtime does.

use super::limits::{escape_tar_err, shown, META_MAX, SHOWN_MAX};
use super::tar_guard::Described;
use anyhow::{anyhow, bail, Context, Result};
use std::ffi::OsStr;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

// Refuse an entry that a Go-based runtime reads another way than tar does here, before anything
// is written. `Ok(true)` is a PAX global header, which carries no file, so the caller extracts none
// (TASK-312). Some runtimes still act on its name, which a layer's scan checks with
// `global_header_names`. tar itself refuses one between an extension header and its entry
// (TASK-753).
// - A header that is neither ustar 00 nor GNU (TASK-328). tar folds `L`, `K` and `x` headers into
//   the next entry only under those two formats, so under another one they become entries of
//   their own. No layer writer that Docker or BuildKit uses emits one.
// - A meta entry (`x`, `L`, `K`) that reached the caller anyway (TASK-312, TASK-328).
// - A header-only entry (directory, link, device, FIFO) whose size is not 0 (TASK-317, 329,
//   332). tar skips that many bytes as its data, but Go ignores the size and reads them as the
//   next entries, so a runtime extracts files that unpack never sees.
// - A non-directory entry whose name ends in `/` (TASK-312, TASK-324). tar makes it a
//   directory, as old BSD tar did, but Go writes the file and its content. Under the legacy
//   `\0` type flag Go makes a directory instead and reads any data as further entries, and
//   extraction here would not keep a lower layer's directory there, so that is refused too.
//
// `read` holds the bytes before the entry.
pub(super) fn read_two_ways<R: Read>(
    e: &mut tar::Entry<'_, R>,
    read: &Described,
    place: &str,
) -> Result<bool> {
    let header = e.header();
    let kind = header.entry_type();
    let name = || shown(String::from_utf8_lossy(&e.path_bytes()), SHOWN_MAX);
    if header.as_ustar().is_none() && header.as_gnu().is_none() {
        bail!(
            "refusing entry {} in {place}: its tar header is neither ustar nor GNU, and container \
             runtimes read such a header differently",
            name()
        );
    }
    if kind.is_pax_global_extensions() {
        return Ok(true);
    }
    if kind.is_pax_local_extensions() || kind.is_gnu_longname() || kind.is_gnu_longlink() {
        bail!(
            "refusing entry {} in {place}: a tar extension header that describes no file",
            name()
        );
    }
    if header_only(kind) && (e.size() != 0 || header.entry_size().map_err(escape_tar_err)? != 0) {
        bail!(
            "refusing entry {} in {place}: a directory, link, device or FIFO entry with a size \
             that is not 0, which container runtimes read as further entries",
            name()
        );
    }
    prefix_read_two_ways(header.as_bytes())
        .with_context(|| format!("entry {} in {place}", name()))?;
    if header.mode().is_err() && (kind.is_dir() || go_numeric(&header.as_old().mode) != Some(0)) {
        // TASK-342: Go skips leading NULs and reads base-256, so a mode tar cannot parse may be
        // setuid in the runtime while unpack records nothing. A blank mode is 0 to Go, which
        // `extract_entry` sets for a file, and `link_mode` for a hard link to one. A
        // directory's mode is held for the end of the layer, which needs tar to read it, so a blank
        // one is refused here, before any entry of the layer is written.
        bail!(
            "refusing entry {} in {place}: its mode field is not a plain octal number",
            name()
        );
    }
    if !kind.is_dir() && e.path_bytes().ends_with(b"/") {
        bail!(
            "refusing entry {} in {place}: its name ends in `/` but it is not a directory, which \
             tar and container runtimes extract as different files",
            name()
        );
    }
    let shown_name = name();
    pax_read_two_ways(e, read)
        .with_context(|| format!("refusing entry {shown_name} in {place}"))?;
    Ok(false)
}

// The names that a runtime may give the PAX global header `e` of a layer. Go hands one out as an entry
// named by its header, or by the last `path` of its own records. It drops an error in another record
// there and reads the records in no fixed order, so either name can stand: both are returned.
pub(super) fn global_header_names<R: Read>(
    e: &mut tar::Entry<'_, R>,
    place: &str,
) -> Result<Vec<PathBuf>> {
    let header_name = e.header().path_bytes().into_owned();
    let refusing = || {
        let name = shown(String::from_utf8_lossy(&header_name), SHOWN_MAX);
        format!("refusing PAX global header {name} in {place}")
    };
    prefix_read_two_ways(e.header().as_bytes()).with_context(refusing)?;
    let mut body = Vec::new();
    e.take(META_MAX + 1)
        .read_to_end(&mut body)
        .map_err(escape_tar_err)
        .with_context(refusing)?;
    if body.len() as u64 > META_MAX {
        return Err(anyhow!("it is longer than {META_MAX} bytes")).with_context(refusing);
    }
    let records = pax_records(&body)
        .context("it holds a malformed record, which container runtimes refuse")
        .with_context(refusing)?;
    let path = records.iter().rev().find(|(key, _)| *key == b"path");
    let mut names = vec![PathBuf::from(OsStr::from_bytes(&header_name))];
    if let Some((_, path)) = path.filter(|(_, path)| !path.is_empty()) {
        names.push(PathBuf::from(OsStr::from_bytes(path)));
    }
    Ok(names)
}

// The major and minor number of the device that a runtime makes from a device entry, cut to the 12 and
// 20 bits that the kernel's mknod takes, so 4096:0 is 0:0. `None` where Go cannot read a field and
// fails.
pub(super) fn device_number(header: &tar::Header) -> Option<(u32, u32)> {
    let block = header.as_bytes();
    let part = |field: &[u8], mask: i64| u32::try_from(go_numeric(field)? & mask).ok();
    Some((
        part(&block[329..337], 0xfff)?,
        part(&block[337..345], 0xf_ffff)?,
    ))
}

// An entry that Go reads no data for, whatever its size says.
fn header_only(kind: tar::EntryType) -> bool {
    kind.is_dir()
        || kind.is_symlink()
        || kind.is_hard_link()
        || kind.is_character_special()
        || kind.is_block_special()
        || kind.is_fifo()
}

// Whether Docker and podman refuse a layer for an entry of type `kind`, which unpack writes as a file: a
// contiguous file (`7`), or a type that they do not know, such as `V` (TASK-1098). It is for an entry that
// `scan_layer` passes, so for no extension header and no sparse file.
pub(super) fn is_refused_type(kind: tar::EntryType) -> bool {
    !kind.is_file() && !header_only(kind)
}

// The name prefix Go reads from a header, where tar reads another (TASK-318). Go reads a star
// header's prefix as 131 bytes, and the 155-byte ustar prefix of an old GNU header whose atime
// or ctime does not parse, which pre-1.8 Go wrote. tar reads 155 bytes, and no prefix for GNU.
fn prefix_read_two_ways(block: &[u8]) -> Result<()> {
    let cut = |b: &[u8]| {
        b.iter()
            .position(|&c| c == 0)
            .map_or(b, |n| &b[..n])
            .to_vec()
    };
    let magic = &block[257..263];
    let (go, tar) = if magic == b"ustar\0" && &block[508..512] == b"tar\0" {
        (cut(&block[345..476]), cut(&block[345..500]))
    } else if magic == b"ustar " {
        let bad = |f: &[u8]| f[0] != 0 && go_numeric(f).is_none();
        let prefix = cut(&block[345..500]);
        let go = if (bad(&block[345..357]) || bad(&block[357..369])) && prefix.is_ascii() {
            prefix
        } else {
            Vec::new()
        };
        (go, Vec::new())
    } else {
        return Ok(());
    };
    if go != tar {
        bail!(
            "refusing it: container runtimes read its name prefix as {}, not {}",
            shown(String::from_utf8_lossy(&go), SHOWN_MAX),
            shown(String::from_utf8_lossy(&tar), SHOWN_MAX)
        );
    }
    Ok(())
}

// A numeric field as Go's tar reader parses it (`parseNumeric`): base-256 that fits an i64,
// negative when its sign bit is set, or octal padded with spaces and NULs. `None` where Go
// fails.
fn go_numeric(field: &[u8]) -> Option<i64> {
    if field[0] & 0x80 != 0 {
        let inv = if field[0] & 0x40 != 0 { 0xff } else { 0 };
        let mut x: u64 = 0;
        for (i, &c) in field.iter().enumerate() {
            let c = if i == 0 { (c ^ inv) & 0x7f } else { c ^ inv };
            if x >> 56 != 0 {
                return None;
            }
            x = x << 8 | u64::from(c);
        }
        let x = i64::try_from(x).ok()?;
        // Go returns `^int64(x)` for a negative field, so eight 0xff bytes are -1, not 0.
        return Some(if inv == 0xff { !x } else { x });
    }
    let pad = |c: &u8| *c == b' ' || *c == 0;
    let start = field.iter().position(|c| !pad(c)).unwrap_or(field.len());
    let end = field.iter().rposition(|c| !pad(c)).map_or(start, |n| n + 1);
    let digits = &field[start..end];
    let digits = digits
        .iter()
        .position(|&c| c == 0)
        .map_or(digits, |n| &digits[..n]);
    if digits.is_empty() {
        return Some(0);
    }
    if !digits.iter().all(|c| (b'0'..=b'7').contains(c)) {
        return None;
    }
    // Go parses a uint64 and converts it, so a value past i64::MAX wraps, as it does there.
    std::str::from_utf8(digits)
        .ok()
        .and_then(|d| u64::from_str_radix(d, 8).ok())
        .map(u64::cast_signed)
}

// The owner (uid, gid) that Docker gives the entry's file. A PAX record wins over the header field,
// the last one if it is repeated, where tar takes the first. `None` where this cannot tell: the
// value does not parse, the ID is -1, or the last record is empty, so that Go keeps the header's
// value, which tar may have overwritten. For the same reason, a header field that Go refuses goes
// unseen beside a PAX record that parses, and a record that only tar sees, inside a value with a
// newline, gives `None`. `read` holds the bytes before the entry.
pub(super) fn go_owner(header: &tar::Header, read: &Described) -> (Option<u32>, Option<u32>) {
    let old = header.as_old();
    let body = read.pax.as_deref().unwrap_or_default();
    let by_tar: Vec<_> = tar_records(body).collect();
    // `scan_layer` passes some headers that Go cannot split, which tar reads to the first empty line.
    let records = pax_records(body).unwrap_or_else(|| by_tar.clone());
    let id = |key: &[u8], field: &[u8]| {
        let named = |record: &&(&[u8], &[u8])| record.0 == key;
        let id = match records.iter().rev().find(named) {
            Some((_, value)) => std::str::from_utf8(value).ok()?.parse().ok()?,
            None if by_tar.iter().any(|record| named(&record)) => return None,
            None => go_numeric(field)?,
        };
        chowned_id(id)
    };
    (id(b"uid", &old.uid), id(b"gid", &old.gid))
}

// The ID that a file has after a runtime passes `id` to lchown, which keeps the low 32 bits. All of
// them set (-1) leaves the owner as it was, so `None`.
fn chowned_id(id: i64) -> Option<u32> {
    u32::try_from(id & 0xffff_ffff)
        .ok()
        .filter(|&low| low != u32::MAX)
}

// PAX records and GNU long names that tar and Go resolve differently (TASK-314): tar takes the
// first of a repeated `path`, `linkpath` or `size`, Go the last; tar uses an empty value, Go keeps
// the header's; tar skips a `size` that does not parse, Go fails. An empty GNU long name or link
// leaves tar with no name, where Go keeps the header's.
fn pax_read_two_ways<R: Read>(e: &mut tar::Entry<'_, R>, read: &Described) -> Result<()> {
    let header_size = e.header().entry_size().map_err(escape_tar_err)?;
    if let Some(exts) = e.pax_extensions().map_err(escape_tar_err)? {
        let mut seen: Vec<&[u8]> = Vec::new();
        for ext in exts.flatten() {
            let key = ext.key_bytes();
            if !matches!(key, b"path" | b"linkpath" | b"size") {
                continue;
            }
            let value = ext.value_bytes();
            let k = String::from_utf8_lossy(key);
            if seen.contains(&key) {
                bail!("its PAX header gives `{k}` twice, and container runtimes keep the last");
            }
            seen.push(key);
            if value.is_empty() {
                bail!("its PAX header gives an empty `{k}`, which container runtimes ignore");
            }
            if key == b"size" {
                let size = std::str::from_utf8(value)
                    .ok()
                    .filter(|v| v.bytes().all(|c| c.is_ascii_digit()))
                    .and_then(|v| v.parse::<u64>().ok());
                match size {
                    None => bail!("its PAX header gives a `size` that is not a number"),
                    Some(n) if header_size != 0 && n != header_size => bail!(
                        "its PAX header gives a `size` of {n}, but its tar header says {header_size}"
                    ),
                    Some(_) => {}
                }
            }
        }
    }
    let kind = e.header().entry_type();
    // An empty PAX `path` failed above, so an empty name is a GNU long name's or the header's. Go
    // ignores the long name and keeps the PAX `path` or the header's name, which can be another.
    // Without one, a directory is the image root, as `./` is: the AWS Lambda base images have such
    // entries (TASK-1184). We know of no tool that gives anything else an empty name.
    if e.path_bytes().is_empty() {
        if read.long_name.is_some() {
            bail!("its name is empty, where container runtimes read the tar header's name");
        }
        if !kind.is_dir() {
            bail!("its name is empty, but it is not a directory");
        }
    }
    if (kind.is_symlink() || kind.is_hard_link())
        && e.link_name_bytes().is_some_and(|l| l.is_empty())
    {
        bail!("its link target is empty, where container runtimes read the tar header's");
    }
    Ok(())
}

// Refuse a layer entry whose name, or whose target if it is a link, holds a zero byte. Go cuts a
// GNU long name there, where tar drops only one zero byte at its end, so a runtime extracts a
// file that unpack skipped as a whiteout marker, or that failed the layer midway. Go refuses a
// zero byte in a PAX `path` or `linkpath`, and both readers end a name in the header itself at
// one.
pub(super) fn refuse_zero_byte<R: Read>(e: &tar::Entry<'_, R>, place: &str) -> Result<()> {
    let kind = e.header().entry_type();
    let name = e.path_bytes();
    let what = if name.contains(&0) {
        "name"
    } else if (kind.is_symlink() || kind.is_hard_link())
        && e.link_name_bytes().is_some_and(|l| l.contains(&0))
    {
        "link target"
    } else {
        return Ok(());
    };
    bail!(
        "refusing entry {} in {place}: its {what} holds a zero byte, where container runtimes end \
         it or refuse the entry",
        shown(String::from_utf8_lossy(&name), SHOWN_MAX)
    );
}

// An entry of the OCI archive as Go's tar reader, and so `docker load`, reads it.
pub(super) struct GoEntry {
    pub(super) name: Vec<u8>,
    // tar's kind, or a GNU sparse one if Go expands the entry as a PAX sparse file, where tar
    // reads the stored bytes.
    pub(super) kind: tar::EntryType,
}

// The entry's name to Go, from the bytes `read` that stand before it: a `GNU.sparse.name`, else
// the GNU long name up to its first zero byte, else the last PAX `path`, else the header's name,
// and an empty one of the first three counts as none. It refuses an entry whose data ends at
// another place to Go than to tar, since the two then find different entries after it, and a PAX
// header that Go cannot split into records, since Go reads no entry of such an archive from there
// on. `read_two_ways` has passed the entry.
pub(super) fn read_as_go<R: Read>(
    e: &tar::Entry<'_, R>,
    read: &Described,
    place: &str,
) -> Result<GoEntry> {
    go_entry(e, read).with_context(|| {
        let name = e.path_bytes();
        let name = shown(String::from_utf8_lossy(&name), SHOWN_MAX);
        format!("refusing entry {name} in {place}")
    })
}

fn go_entry<R: Read>(e: &tar::Entry<'_, R>, read: &Described) -> Result<GoEntry> {
    let header = e.header();
    let kind = header.entry_type();
    if read.odd_sparse {
        bail!(
            "its sparse header has an `isextended` byte that container runtimes read another way"
        );
    }
    let records = pax_records(read.pax.as_deref().unwrap_or_default())
        .context("its PAX header holds a malformed record, which container runtimes refuse")?;
    let last = |key: &str| {
        let found = records.iter().rev().find(|(k, _)| *k == key.as_bytes());
        found.map_or(&b""[..], |(_, value)| value)
    };
    let size = match last("size") {
        b"" => header.entry_size().map_err(escape_tar_err)?,
        value => std::str::from_utf8(value)
            .ok()
            .and_then(|v| v.parse().ok())
            .context("its PAX header gives a `size` that is not a number")?,
    };
    if size != read.size && !header_only(kind) {
        bail!(
            "container runtimes read its size as {size}, not {}",
            read.size
        );
    }
    let long = read.long_name.as_deref().unwrap_or_default();
    let long = long.split(|&b| b == 0).next().unwrap_or_default();
    let mut name = match (long, last("path")) {
        (b"", b"") => header.path_bytes().into_owned(),
        (b"", path) => path.to_vec(),
        (long, _) => long.to_vec(),
    };
    // `read_two_ways` checks the same of the name that tar reads.
    if !kind.is_dir() && name.ends_with(b"/") {
        bail!(
            "container runtimes read its name as {}, which ends in `/`, but it is not a directory",
            shown(String::from_utf8_lossy(&name), SHOWN_MAX)
        );
    }
    // Go joins the values of format 0.0's `offset` and `numbytes` records with commas, and that
    // replaces the `map` record. So one empty value alone leaves the map empty.
    let mut pairs = records
        .iter()
        .filter(|(k, _)| matches!(*k, b"GNU.sparse.offset" | b"GNU.sparse.numbytes"));
    let mapped = match pairs.next() {
        Some((_, value)) => !value.is_empty() || pairs.next().is_some(),
        None => !last("GNU.sparse.map").is_empty(),
    };
    let pax_sparse = !kind.is_gnu_sparse()
        && match (last("GNU.sparse.major"), last("GNU.sparse.minor")) {
            (b"0", b"0" | b"1") | (b"1", b"0") => true,
            (b"", b"") => mapped,
            _ => false,
        };
    if pax_sparse && !last("GNU.sparse.name").is_empty() {
        name = last("GNU.sparse.name").to_vec();
    }
    let kind = if pax_sparse {
        tar::EntryType::GNUSparse
    } else {
        kind
    };
    Ok(GoEntry { name, kind })
}

// The records of a PAX header as Go splits them, each by its own length, so a value may hold
// newlines, where tar ends a record at the first one. `None` for a header that Go cannot split.
pub(super) fn pax_records(mut body: &[u8]) -> Option<Vec<(&[u8], &[u8])>> {
    let mut records = Vec::new();
    while !body.is_empty() {
        let space = body.iter().position(|&b| b == b' ')?;
        let len: usize = std::str::from_utf8(&body[..space]).ok()?.parse().ok()?;
        // Go refuses a length under 5 too, which no record with a key fits.
        let (b'\n', record) = body.get(space + 1..len)?.split_last()? else {
            return None;
        };
        let equals = record.iter().position(|&b| b == b'=')?;
        let (key, value) = (&record[..equals], &record[equals + 1..]);
        let text = matches!(key, b"path" | b"linkpath" | b"uname" | b"gname");
        if key.is_empty() || if text { value } else { key }.contains(&0) {
            return None;
        }
        records.push((key, value));
        body = &body[len..];
    }
    Some(records)
}

// The records of a PAX header as the tar crate finds a name or a sparse mark in them: one a line, up to
// the first empty line, without the lines that are no record.
pub(super) fn tar_records(body: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    tar::PaxExtensions::new(body)
        .flatten()
        .map(|record| (record.key_bytes(), record.value_bytes()))
}

// Refuse the PAX header `body` of a layer entry if the tar crate finds a line in it that is no record,
// unless Go can split it and both read the same name, link target, size and sparse records
// (TASK-846). Such a line is part of a value with a newline, as a binary `security.capability` can
// hold. `size` is how many bytes tar takes the entry to store: it drops a `size` record that follows
// such a line.
pub(super) fn refuse_misread_pax(body: &[u8], size: u64) -> Result<()> {
    if tar::PaxExtensions::new(body).all(|record| record.is_ok()) {
        return Ok(());
    }
    let records = pax_records(body).context("container runtimes cannot read it either")?;
    let matters = |(key, _): &(&[u8], &[u8])| {
        matches!(*key, b"path" | b"linkpath" | b"size") || key.starts_with(b"GNU.sparse.")
    };
    let by_go = || records.iter().copied().filter(matters);
    if !by_go().eq(tar_records(body).filter(matters)) {
        bail!(
            "a value with a newline makes container runtimes read another name, link target, size \
             or sparse record"
        );
    }
    let by_go = by_go()
        .find(|(key, _)| *key == b"size")
        .and_then(|(_, value)| std::str::from_utf8(value).ok()?.parse::<u64>().ok());
    if let Some(by_go) = by_go.filter(|&n| n != size) {
        bail!("container runtimes read the entry's size as {by_go}, not {size}");
    }
    Ok(())
}

// The PAX records of the overlay attributes that `unpack` refuses. With them, overlay storage can hide,
// replace or delete files. With `metacopy`, it shows the data of the lower file, or none can be read.
// Go-based runtimes set an attribute from a `SCHILY.xattr.` record only, and overlayfs reads `trusted.`
// as root and `user.` in a rootless mount. fuse-overlayfs, which podman can use in place of overlayfs,
// reads those two `opaque` names and one of its own. Never match every overlay attribute: podman before
// 5.0 and buildah before 1.35 wrote `user.overlay.origin` into real images.
const OVERLAY_RECORDS: [&str; 11] = [
    "SCHILY.xattr.trusted.overlay.metacopy",
    "SCHILY.xattr.trusted.overlay.opaque",
    "SCHILY.xattr.trusted.overlay.redirect",
    "SCHILY.xattr.trusted.overlay.whiteout",
    "SCHILY.xattr.trusted.overlay.whiteouts",
    "SCHILY.xattr.user.fuseoverlayfs.opaque",
    "SCHILY.xattr.user.overlay.metacopy",
    "SCHILY.xattr.user.overlay.opaque",
    "SCHILY.xattr.user.overlay.redirect",
    "SCHILY.xattr.user.overlay.whiteout",
    "SCHILY.xattr.user.overlay.whiteouts",
];

// The first attribute of `OVERLAY_RECORDS` that a runtime sets on the entry's file, from the bytes `read`
// that stand before the entry. The last of a repeated record counts. An empty value does too, since Go
// keeps it and the kernel acts on it. For `opaque`, the kernel takes only the value `y`, and fuse-overlayfs
// any value that starts with `y`.
pub(super) fn overlay_attribute(read: &Described) -> Option<&'static str> {
    let body = read.pax.as_deref()?;
    let records = pax_records(body).unwrap_or_else(|| tar_records(body).collect());
    let acts = |key: &&str| {
        let last = records.iter().rev().find(|(k, _)| *k == key.as_bytes());
        last.is_some_and(|(_, value)| !key.ends_with(".opaque") || value.starts_with(b"y"))
    };
    let key = OVERLAY_RECORDS.into_iter().find(acts)?;
    key.strip_prefix("SCHILY.xattr.")
}

// The path in the attribute `user.fuseoverlayfs.origin` that a runtime sets on the entry's file, from
// the bytes `read` that stand before the entry. fuse-overlayfs notes there where the file it copied up
// was, with a zero byte at the end. It opens that path in the layers below, so a longer one than the
// kernel takes does nothing, nor does an empty one.
pub(super) fn fuse_origin(read: &Described) -> Option<PathBuf> {
    let path = last_record(read, b"SCHILY.xattr.user.fuseoverlayfs.origin")?;
    let path = path.split(|&b| b == 0).next().unwrap_or_default();
    (1..4096)
        .contains(&path.len())
        .then(|| PathBuf::from(OsStr::from_bytes(path)))
}

// The value of the last PAX record of `key`, which is the one that Go keeps, also if it is empty.
fn last_record<'a>(read: &'a Described, key: &[u8]) -> Option<&'a [u8]> {
    let body = read.pax.as_deref()?;
    let records = pax_records(body).unwrap_or_else(|| tar_records(body).collect());
    let (_, value) = records.into_iter().rev().find(|(k, _)| *k == key)?;
    Some(value)
}

// What the attribute `security.capability` of a file holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Capability {
    Sets(CapabilitySets),
    // The kernel does not run a file with such a value.
    Unreadable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CapabilitySets {
    // A bit for each capability, by its number in linux/capability.h.
    pub(super) permitted: u64,
    pub(super) inheritable: u64,
    pub(super) effective: bool,
    // Only version 3 has one.
    pub(super) root_id: Option<u32>,
}

// The attribute `security.capability` that a runtime sets on the entry's file, from the bytes `read`
// that stand before the entry.
pub(super) fn file_capability(read: &Described) -> Option<Capability> {
    let value = last_record(read, b"SCHILY.xattr.security.capability")?;
    Some(capability_sets(value).map_or(Capability::Unreadable, Capability::Sets))
}

// Read as `get_vfs_caps_from_disk` of the kernel does, which ignores the flags that it does not know.
// Little-endian words: the version and flags, the low half of the permitted and of the inheritable set,
// their high halves from version 2 on, and the root ID.
fn capability_sets(value: &[u8]) -> Option<CapabilitySets> {
    let (words, []) = value.as_chunks::<4>() else {
        return None;
    };
    let word = |at: usize| words.get(at).map_or(0, |word| u32::from_le_bytes(*word));
    let version = word(0) >> 24;
    if !matches!((version, words.len()), (1, 3) | (2, 5) | (3, 6)) {
        return None;
    }
    let set = |low, high| u64::from(word(low)) | u64::from(word(high)) << 32;
    Some(CapabilitySets {
        permitted: set(1, 3),
        inheritable: set(2, 4),
        effective: word(0) & 1 != 0,
        root_id: (version == 3).then(|| word(5)),
    })
}

// A GNU sparse entry of a layer, or a PAX one (formats 0.x and 1.0 mark a regular entry with
// `GNU.sparse.*` records). tar does not expand the PAX kind, so it would write the sparse map
// under a different name than the runtime does. `refuse_misread_pax` has passed the PAX header.
pub(super) fn is_sparse<R: Read>(e: &mut tar::Entry<'_, R>) -> Result<bool> {
    let marked = |mut exts: tar::PaxExtensions<'_>| {
        exts.any(|ext| ext.is_ok_and(|ext| ext.key_bytes().starts_with(b"GNU.sparse.")))
    };
    Ok(e.header().entry_type().is_gnu_sparse()
        || e.pax_extensions()
            .map_err(escape_tar_err)?
            .is_some_and(marked))
}

// As `is_sparse`, for a file of a downloaded archive, whose PAX header nothing has checked. A record
// that the tar crate cannot split fails, also one that Go can, such as a value with a newline.
pub(crate) fn is_sparse_member<R: Read>(e: &mut tar::Entry<'_, R>) -> Result<bool> {
    if e.header().entry_type().is_gnu_sparse() {
        return Ok(true);
    }
    let Some(exts) = e.pax_extensions().map_err(escape_tar_err)? else {
        return Ok(false);
    };
    for ext in exts {
        if ext
            .map_err(escape_tar_err)?
            .key_bytes()
            .starts_with(b"GNU.sparse.")
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests;
