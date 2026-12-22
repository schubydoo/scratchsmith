//! Refuse a tar entry whose header a Go-based container runtime reads another way than the tar
//! crate does, and read an entry's owner as that runtime does.

use super::limits::{escape_tar_err, shown, SHOWN_MAX};
use anyhow::{bail, Context, Result};
use std::io::Read;

// Refuse an entry that a Go-based runtime reads another way than tar does here, before anything
// is written. `Ok(true)` is a PAX global header, which carries no file: Docker and containerd
// skip it, so the caller skips it too (TASK-312). tar itself refuses one between an extension
// header and its entry (TASK-753).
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
pub(super) fn read_two_ways<R: Read>(e: &mut tar::Entry<'_, R>, place: &str) -> Result<bool> {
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
    let header_only = kind.is_dir()
        || kind.is_symlink()
        || kind.is_hard_link()
        || kind.is_character_special()
        || kind.is_block_special()
        || kind.is_fifo();
    if header_only && (e.size() != 0 || header.entry_size().map_err(escape_tar_err)? != 0) {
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
        // setuid in the runtime while unpack records nothing. A blank mode is 0 to Go, and tar
        // then leaves a file's default, as before. A directory's mode is held for the end of
        // the layer, which needs tar to read it, so a blank one is refused here, before any
        // entry of the layer is written.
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
    pax_read_two_ways(e).with_context(|| format!("refusing entry {shown_name} in {place}"))?;
    Ok(false)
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
// unseen beside a PAX record that parses.
pub(super) fn go_owner<R: Read>(e: &mut tar::Entry<'_, R>) -> Result<(Option<u32>, Option<u32>)> {
    let old = e.header().as_old();
    let (mut uid, mut gid) = (go_numeric(&old.uid), go_numeric(&old.gid));
    if let Some(exts) = e.pax_extensions().map_err(escape_tar_err)? {
        for ext in exts.flatten() {
            let id = match ext.key_bytes() {
                b"uid" => &mut uid,
                b"gid" => &mut gid,
                _ => continue,
            };
            *id = ext.value().ok().and_then(|v| v.parse().ok());
        }
    }
    Ok((uid.and_then(chowned_id), gid.and_then(chowned_id)))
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
fn pax_read_two_ways<R: Read>(e: &mut tar::Entry<'_, R>) -> Result<()> {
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
    // Only an empty GNU long name leaves tar with an empty name here: an empty PAX `path`
    // failed above, and a header named `.` or `/` reads as itself. Go ignores the long name and
    // keeps the name it read before, the PAX `path` or the header's, so every empty name is
    // refused, `.` and `/` included: tar would skip that entry as the image root.
    if e.path_bytes().is_empty() {
        bail!("its name is empty, where container runtimes read the tar header's name");
    }
    let kind = e.header().entry_type();
    if (kind.is_symlink() || kind.is_hard_link())
        && e.link_name_bytes().is_some_and(|l| l.is_empty())
    {
        bail!("its link target is empty, where container runtimes read the tar header's");
    }
    Ok(())
}

// A GNU sparse entry, or a PAX one (formats 0.x and 1.0 mark a regular entry with
// `GNU.sparse.*` records). tar does not expand the PAX kind, so it would write the sparse map
// under a different name than the runtime does. A record that does not parse fails: tar skips
// it, but Go's reader (and so Docker) refuses the layer.
pub(super) fn is_sparse<R: Read>(e: &mut tar::Entry<'_, R>) -> Result<bool> {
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
