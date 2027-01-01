#![no_main]
// The clippy.toml bans guard production code: a fuzz input's throwaway dir needs no owner-only
// mode. The allow also covers escape_debug, which no fuzz target calls.
#![allow(clippy::disallowed_methods)]
//! Fuzz the OCI-archive unpacker (`unpack::run`) — the untrusted-input boundary for an image you
//! did not build. Drives the tar reader, `index.json`/manifest JSON parsing, gzip layer
//! decompression, the whiteout string branching (`.wh.` / `.wh..wh..opq`), and the path-safety
//! that keeps extraction inside the target. The bytes are written to a throwaway archive file and
//! unpacked into a throwaway directory; the target asserts it never panics on an adversarial input
//! and that no error it returns can break a line of output.

use libfuzzer_sys::fuzz_target;
use scratchsmith::display::breaks_a_line;
use std::io::Write;

fuzz_target!(|data: &[u8]| {
    let Ok(tmp) = tempfile::tempdir() else {
        return;
    };
    let archive = tmp.path().join("img.tar");
    let Ok(mut f) = std::fs::File::create(&archive) else {
        return;
    };
    if f.write_all(data).is_err() {
        return;
    }
    drop(f);
    // A fresh dir per run. Under `cfg(fuzzing)`, all layers together are capped at 64 MiB
    // (unpack::limits::MAX_TOTAL_BYTES), so no small input can fill the disk.
    let dest = tmp.path().join("out");
    // An error quotes text out of the archive (digests, media types, entry paths, tar's own
    // header text) and `main` prints it to the terminal. None may carry a character that
    // breaks or reorders a line, or the archive could forge a line of scratchsmith's output.
    // `breaks_a_line` is the set the escape uses: Cc, the separators, and the bidi controls.
    if let Err(err) = scratchsmith::unpack::run(&archive, &dest) {
        let shown = format!("{err:#}");
        assert!(
            !shown.chars().any(breaks_a_line),
            "an unpack error carries a character that breaks a line: {shown:?}"
        );
    }
});
