#![no_main]
//! Fuzz the reader of the trace log of syft and grype (`supplychain::read_trace_log`), which finds
//! a file of the image that the tool could not write. The log holds names from the image. The first
//! four bytes are the sizes of the chunks, and the rest is the log. The result must not depend on the
//! chunks.
//!
//! The rest is also the name of a file in the image. It must not hide a lost file, and it fakes
//! one only if it holds the error itself, which cannot be told apart from a real one.

use libfuzzer_sys::fuzz_target;
use scratchsmith::supplychain::{read_trace_log, Loss, Unwritten};
use std::io::Read;
use std::path::Path;

const TEMP: &str = "/t/.tmpAb";

// Gives `log` out in chunks of `sizes` in turn, each plus 1.
struct Chunks<'a> {
    log: &'a [u8],
    sizes: &'a [u8; 4],
    given: usize,
}

impl Read for Chunks<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let size = usize::from(self.sizes[self.given % 4]) + 1;
        self.given += 1;
        let size = size.min(buf.len());
        self.log.read(&mut buf[..size])
    }
}

fn read(log: &[u8]) -> (Option<Loss>, Vec<u8>) {
    read_trace_log(log, Path::new(TEMP))
}

fuzz_target!(|data: &[u8]| {
    let Some((sizes, log)) = data.split_first_chunk() else {
        return;
    };
    let chunks = Chunks {
        log,
        sizes,
        given: 0,
    };
    let whole = read(log);
    assert_eq!(read_trace_log(chunks, Path::new(TEMP)), whole);

    // A file name holds no `/`. The kernel allows 255 bytes, and an escape can make it longer.
    let name: String = String::from_utf8_lossy(log).replace(['/', '\0'], "");
    let name: String = name.chars().take(1000).collect();
    let path = format!("{TEMP}/syft-1/archive-contents-2/archive-{name}-3");
    let long = format!(
        "{TEMP}/syft-1/archive-contents-2/contents/{}",
        "n".repeat(9000)
    );
    for full in [
        format!("[0001] TRACE error=write {path}: no space left on device location=/app/{name}"),
        format!("[0001] TRACE error=open {path}: file name too long location=/app/{name}"),
        format!("[0001] TRACE error=open {path}: stale NFS file handle location=/app/{name}"),
        format!("[0001] TRACE error=write {path}: errno 524 location=/app/{name}"),
        format!("[0001] TRACE error=read {path}: stale file handle location=/app/{name}"),
        format!("[0001] TRACE error=open {long}{name}-3: file name too long location=/app/x"),
        format!("[0001] TRACE {name}\nerror=mkdir {TEMP}/syft-1: permission denied"),
        format!("[0001] TRACE error=open {TEMP}/syft-1: too many open files location=/{name}/x"),
    ] {
        let lost = read(full.as_bytes()).0;
        let what = lost.map(|loss| loss.what);
        assert_eq!(what, Some(Unwritten::ImageFile), "{full:?}");
    }
    // A damaged archive is no loss, and neither is an error about another file.
    let fine = format!(
        "[0001] TRACE error=unable to read files from java archive: zip: checksum error \
         zip=\"{path}\" location=/app/{name}/x\n\
         [0001] TRACE error=write /cache/{name}: no space left on device"
    );
    // A name can fake the error of a part of syft that reads one type of file. Colors can stand in it.
    let part = [
        "rpm-db-cataloger",
        "linux-kernel-cataloger",
        "gguf-cataloger",
    ];
    let fakes = part.iter().any(|part| name.contains(part))
        && (name.contains(" error=") || name.contains('\x1b'));
    let found = read(fine.as_bytes())
        .0
        .expect("an archive that was not read");
    if !fakes {
        assert_eq!(found.what, Unwritten::Nothing, "{fine:?}");
        assert!(found.unread[0]);
    }
});
