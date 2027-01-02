//! Bound what the tar crate reads of an untrusted archive before its reader sees an entry.

use super::headers::{pax_records, refuse_misread_pax, tar_records};
use super::limits::{limit_shown, shown, Budget, MaxSize, Refusal, Source, META_MAX, SHOWN_MAX};
use std::cell::RefCell;
use std::io::Read;
use std::rc::Rc;

// What stands before an entry's data, as stored, for a caller that reads it as Go does
// (`headers::read_as_go`, `headers::go_owner`, `headers::read_two_ways`). tar hands out neither a long
// name's own bytes nor a PAX header's.
#[derive(Default)]
pub(super) struct Described {
    // The body of the GNU long name before the entry.
    pub(super) long_name: Option<Vec<u8>>,
    // The body of the PAX header before the entry.
    pub(super) pax: Option<Vec<u8>>,
    // How many bytes of data tar takes the entry to store.
    pub(super) size: u64,
    // An `isextended` byte of an old GNU sparse entry is neither 0 nor 1. tar reads an extension
    // block after a 1 only, and Go after any value but 0.
    pub(super) odd_sparse: bool,
}

// An archive as tar reads it, charging every byte tar takes to `left` (the archive budget),
// headers and skipped entries too, and following the tar structure as it passes, so a meta entry
// over `META_MAX` fails before tar reads its body (TASK-363). It walks the archive as tar 0.4
// does: a PAX header's `size` sets the length of the next entry that is not an extension header,
// a GNU sparse header's extension blocks come before its data, and the first zero block ends it.
// tar reads nothing after a header that it refuses, so what the guard makes of the bytes after
// one does not count.
pub(super) struct TarGuard<R> {
    inner: R,
    read: u64,
    left: u64,
    source: Source,
    max: MaxSize,
    // What it reads, for an error: "the archive" or "a layer".
    place: &'static str,
    // Refuse a PAX header that `refuse_misread_pax` refuses.
    check_pax: bool,
    // Where the next header or sparse extension block starts, while it still follows tar.
    next: Option<u64>,
    at: Block,
    block: Vec<u8>,
    // The body of a PAX header or GNU long name that tar is reading.
    body: Option<Body>,
    // The `size` that a read PAX header sets for the next entry, if any.
    pending: Option<u64>,
    // The bodies read since the last entry.
    before: Described,
    // The entry that tar handed out last.
    entry: Rc<RefCell<Described>>,
}

struct Body {
    pax: bool,
    bytes: Vec<u8>,
    // Where its data ends.
    end: u64,
}

#[derive(Clone, Copy)]
enum Block {
    Header,
    // A GNU sparse extension block, with the blocks the chain may still take and the length of
    // the data that follows the chain.
    SparseExt(SparseChain),
}

#[derive(Clone, Copy)]
struct SparseChain {
    left: u64,
    size: u64,
}

impl<R: Read> TarGuard<R> {
    pub(super) fn new(inner: R, budget: &Budget, place: &'static str) -> Self {
        TarGuard {
            inner,
            read: 0,
            left: budget.left,
            source: budget.source,
            max: budget.max,
            place,
            check_pax: false,
            next: Some(0),
            at: Block::Header,
            block: Vec::with_capacity(512),
            body: None,
            pending: None,
            before: Described::default(),
            entry: Rc::default(),
        }
    }

    // For a layer. The outer archive reads each PAX header with `headers::read_as_go`.
    pub(super) fn checking_pax(self) -> Self {
        TarGuard {
            check_pax: true,
            ..self
        }
    }

    // What stands before the entry that tar handed out last. It changes when tar reads the next
    // header.
    pub(super) fn entry(&self) -> Rc<RefCell<Described>> {
        Rc::clone(&self.entry)
    }

    // Follow `data`, the bytes tar just read, which end at `self.read`.
    fn follow(&mut self, mut data: &[u8]) -> std::io::Result<()> {
        let mut pos = self.read - data.len() as u64;
        while !data.is_empty() {
            let Some(next) = self.next else {
                return Ok(());
            };
            if pos < next {
                let n = usize::try_from(next - pos).map_or(data.len(), |gap| gap.min(data.len()));
                if let Some(body) = &mut self.body {
                    if pos < body.end {
                        let keep = usize::try_from(body.end - pos).map_or(n, |left| left.min(n));
                        body.bytes.extend_from_slice(&data[..keep]);
                    }
                }
                pos += n as u64;
                data = &data[n..];
                continue;
            }
            let n = (512 - self.block.len()).min(data.len());
            self.block.extend_from_slice(&data[..n]);
            pos += n as u64;
            data = &data[n..];
            if self.block.len() == 512 {
                let block = std::mem::take(&mut self.block);
                match self.at {
                    Block::Header => self.header(&block, pos)?,
                    Block::SparseExt(chain) => self.sparse_ext(&block, pos, chain)?,
                }
            }
        }
        Ok(())
    }

    // A header block that ends at `end`.
    fn header(&mut self, block: &[u8], end: u64) -> std::io::Result<()> {
        if block.iter().all(|&b| b == 0) {
            self.next = None;
            return Ok(());
        }
        let header = tar::Header::from_byte_slice(block);
        let summed = || block[..148].iter().chain(&block[156..]);
        let sum = summed().fold(0, |a, &b| a + i64::from(b)) + 8 * 32;
        // Some old tars summed signed bytes, and tar takes that sum too.
        let signed = summed().fold(0, |a, &b| a + i64::from(b.cast_signed())) + 8 * 32;
        let Ok(mut size) = header.entry_size() else {
            self.next = None;
            return Ok(());
        };
        if !header
            .cksum()
            .is_ok_and(|c| [sum, signed].contains(&i64::from(c)))
        {
            self.next = None;
            return Ok(());
        }
        let kind = header.entry_type();
        let recognized = header.as_gnu().is_some() || header.as_ustar().is_some();
        let extension = kind.is_gnu_longname()
            || kind.is_gnu_longlink()
            || kind.is_pax_local_extensions()
            || kind.is_pax_global_extensions();
        if let Some(body) = self.body.take() {
            if body.pax {
                self.pending = pax_size(&body.bytes);
                self.before.pax = Some(body.bytes);
            } else {
                self.before.long_name = Some(body.bytes);
            }
        }
        if !extension {
            if let Some(pax) = self.pending {
                size = pax;
            }
        }
        let buffered = recognized
            && (kind.is_gnu_longname() || kind.is_gnu_longlink() || kind.is_pax_local_extensions());
        if buffered && size > META_MAX {
            let what = if kind.is_pax_local_extensions() {
                "PAX header"
            } else if kind.is_gnu_longname() {
                "GNU long name"
            } else {
                "GNU long link"
            };
            return Err(std::io::Error::other(format!(
                "refusing a {what} of {size} bytes in {}, over the limit of {META_MAX}; an \
                 honest one is far smaller",
                self.place
            )));
        }
        if !buffered {
            // tar hands this entry to its caller, with any PAX header before it. It refuses a
            // global header that follows a PAX header, long name or long link.
            self.pending = None;
            if self.check_pax && !kind.is_pax_global_extensions() {
                self.check_pax(header, size)?;
            }
            self.entry.replace(Described {
                size,
                odd_sparse: kind.is_gnu_sparse()
                    && header.as_gnu().is_some_and(|gnu| gnu.isextended[0] > 1),
                ..std::mem::take(&mut self.before)
            });
        }
        if recognized && (kind.is_pax_local_extensions() || kind.is_gnu_longname()) {
            self.body = Some(Body {
                pax: kind.is_pax_local_extensions(),
                bytes: Vec::new(),
                end: end + size,
            });
        }
        if !buffered && kind.is_gnu_sparse() {
            match header.as_gnu() {
                Some(gnu) if gnu.is_extended() => {
                    self.next = Some(end);
                    self.at = Block::SparseExt(SparseChain {
                        left: META_MAX / 512,
                        size,
                    });
                    return Ok(());
                }
                Some(_) => {}
                None => {
                    self.next = None;
                    return Ok(());
                }
            }
        }
        self.after(end, size);
        Ok(())
    }

    // tar's own checks see only that a line is no record, so this one needs the stored bytes.
    fn check_pax(&self, header: &tar::Header, size: u64) -> std::io::Result<()> {
        let Some(body) = &self.before.pax else {
            return Ok(());
        };
        refuse_misread_pax(body, size).map_err(|err| {
            let (what, records) = match pax_records(body) {
                None => (
                    "a malformed PAX record on entry",
                    tar_records(body).collect(),
                ),
                Some(records) => ("entry", records),
            };
            let path = records.iter().rev().find(|(key, _)| *key == b"path");
            let name = match (&self.before.long_name, path) {
                (Some(name), _) => name.strip_suffix(b"\0").unwrap_or(name).into(),
                (None, Some((_, path))) => (*path).into(),
                (None, None) => header.path_bytes(),
            };
            std::io::Error::other(Refusal(format!(
                "refusing {what} {} in {}: {err}",
                shown(String::from_utf8_lossy(&name), SHOWN_MAX),
                self.place
            )))
        })
    }

    // A sparse extension block that ends at `end`.
    fn sparse_ext(&mut self, block: &[u8], end: u64, chain: SparseChain) -> std::io::Result<()> {
        if chain.left == 0 {
            return Err(std::io::Error::other(format!(
                "refusing a GNU sparse entry in {} whose extension blocks run past {META_MAX} \
                 bytes",
                self.place
            )));
        }
        // `isextended`, at byte 504 of an extension block.
        self.entry.borrow_mut().odd_sparse |= block[504] > 1;
        if block[504] == 1 {
            self.next = Some(end);
            self.at = Block::SparseExt(SparseChain {
                left: chain.left - 1,
                size: chain.size,
            });
        } else {
            self.after(end, chain.size);
        }
        Ok(())
    }

    // The next header follows `size` bytes of data that start at `start`, padded to a block.
    fn after(&mut self, start: u64, size: u64) {
        self.at = Block::Header;
        self.next = size
            .checked_add(511)
            .and_then(|padded| start.checked_add(padded & !511));
    }
}

// The `size` a PAX header sets, read as tar 0.4 reads it: the first `size` record, and none
// when a record before it is malformed or its value is not a number.
fn pax_size(body: &[u8]) -> Option<u64> {
    for record in tar::PaxExtensions::new(body) {
        let record = record.ok()?;
        if record.key() != Ok("size") {
            continue;
        }
        return record.value().ok()?.parse().ok();
    }
    None
}

impl<R: Read> Read for TarGuard<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read += n as u64;
        if self.read > self.left {
            return Err(std::io::Error::other(match self.source {
                Source::Pipe => format!(
                    "the piped OCI archive runs past {}; refusing{}",
                    limit_shown(self.max.bytes),
                    self.max.advice()
                ),
                Source::File => "the OCI archive grew while unpack read it; refusing".to_string(),
            }));
        }
        self.follow(&buf[..n])?;
        Ok(n)
    }
}

#[cfg(test)]
mod tests;
