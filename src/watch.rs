//! `pack --watch`: pack again each time the binary changes, for the inner loop of whoever is
//! building the thing being packed. Polls the file's metadata, so it needs no notify backend
//! and works the same on every filesystem. It also reads and hashes the program: once for each
//! pack, and again when the metadata alone does not tell whether the program is new.

use anyhow::Result;
use sha2::{Digest, Sha256};
use std::io::BufRead;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, SystemTime};

const POLL: Duration = Duration::from_millis(500);
/// Polls with the file absent before saying so: five seconds, well past a normal relink.
const ABSENT_NOTICE_POLLS: u32 = 10;

/// What a look at the file shows. `None` while the file is absent, which is normal in the middle
/// of a rebuild (a linker unlinks, then writes).
type Stamp = Option<Look>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Look {
    modified: SystemTime,
    len: u64,
    // A `cp -p` or `mv` of another build can keep the two above, and changes one of these.
    inode: u64,
    changed: (i64, i64),
}

fn stamp(path: &Path) -> Stamp {
    let meta = std::fs::metadata(path).ok()?;
    Some(Look {
        modified: meta.modified().ok()?,
        len: meta.len(),
        inode: meta.ino(),
        changed: (meta.ctime(), meta.ctime_nsec()),
    })
}

/// The version of the file that was packed.
#[derive(Clone, Copy, Debug)]
struct Packed {
    stamp: Stamp,
    content: Option<[u8; 32]>,
}

impl Packed {
    // Whether the packed file had the mtime and length of `now`. If not, `now` is a new version. A
    // new inode or ctime alone does not say so: cargo keeps the program under a second name, and the
    // next build removes that one first, which changes the ctime of the old program while the linker
    // still runs. Then the content decides.
    fn looks_like(&self, now: Look) -> bool {
        self.stamp
            .is_some_and(|old| (old.modified, old.len) == (now.modified, now.len))
    }
}

// The SHA-256 of the file. `None` if it cannot be read, or is a pipe, which a read would empty.
fn content(path: &Path) -> Option<[u8; 32]> {
    if !std::fs::metadata(path).ok()?.is_file() {
        return None;
    }
    let mut file = std::io::BufReader::with_capacity(1 << 16, std::fs::File::open(path).ok()?);
    let mut hash = Sha256::new();
    loop {
        let read = match file.fill_buf() {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            read => read.ok()?,
        };
        if read.is_empty() {
            return Some(hash.finalize().into());
        }
        hash.update(read);
        let n = read.len();
        file.consume(n);
    }
}

/// Run `pack` once, then again after every change to `binary`, until the process is
/// interrupted. The first pack fails like a plain `pack`, so a wrong path or flag is not left
/// spinning. A later failure is printed and the watch goes on: a half-written binary or a
/// broken build is what the next save fixes.
///
/// # Errors
///
/// Fails only when the first pack does, with its error.
pub fn run(binary: &Path, pack: impl FnMut() -> Result<()>) -> Result<()> {
    watch(binary, pack, &mut || std::thread::sleep(POLL), || true)
}

// `run`, with the sleep and the condition for another round passed in, so a test can drive it.
fn watch(
    binary: &Path,
    mut pack: impl FnMut() -> Result<()>,
    sleep: &mut dyn FnMut(),
    mut again: impl FnMut() -> bool,
) -> Result<()> {
    let (mut packed, first) = pack_current(binary, &mut pack);
    first?;
    while again() {
        // A watch usually ends by a signal, so the end of the run would never tell of a lost
        // report. The next round's report is tried again.
        crate::stdout::report_failed();
        // stderr, like every other status line: stdout is the report.
        crate::stderr::line(format_args!(
            "watching {} for changes; press Ctrl-C to stop",
            crate::display::printable(binary)
        ));
        wait_for_change(binary, packed, sleep);
        crate::stderr::new_round();
        let (stamped, result) = pack_current(binary, &mut pack);
        packed = stamped;
        if let Err(err) = result {
            crate::stderr::line(format_args!("error: {err:#}"));
        }
    }
    Ok(())
}

// Pack the binary as it is now, and say which version that was. The stamp is taken BEFORE
// the pack: a change that lands while the pack runs then differs from the stamp and
// triggers the next pack, instead of being mistaken for the version just packed.
fn pack_current(binary: &Path, pack: &mut impl FnMut() -> Result<()>) -> (Packed, Result<()>) {
    let packed = Packed {
        stamp: stamp(binary),
        content: content(binary),
    };
    (packed, pack())
}

// Block until the file differs from `packed` and has held still for one poll. The second
// condition is the debounce: a linker writes for longer than one poll on a large binary, and
// packing a half-written file only produces an error to scroll past.
//
// Absence never triggers a pack, because a linker unlinks before it writes. A file that
// stays gone gets one stderr line: a watch on a path no build writes any more (a renamed
// output, a `cargo clean`) must not look the same as a watch that is working.
fn wait_for_change(path: &Path, mut packed: Packed, sleep: &mut dyn FnMut()) -> Stamp {
    let mut last = stamp(path);
    let mut absent_polls = 0;
    loop {
        sleep();
        let now = stamp(path);
        if let Some(look) = now.filter(|_| now != packed.stamp && now == last) {
            if !packed.looks_like(look) {
                return now;
            }
            // A failed read tells nothing, and a file that changed during the read is still being
            // written. The next poll tries again, so no change is lost.
            if let Some(read) = content(path).filter(|_| stamp(path) == now) {
                if packed.content != Some(read) {
                    return now;
                }
                // Not read again until the next change.
                packed.stamp = now;
            }
        }
        absent_polls = if now.is_none() { absent_polls + 1 } else { 0 };
        if absent_polls == ABSENT_NOTICE_POLLS {
            crate::stderr::line(format_args!(
                "{} is gone; still watching for it to come back",
                crate::display::printable(path)
            ));
        }
        last = now;
    }
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use crate::test_support::required;
    use std::fs;

    // The file as it is now, as if just packed.
    fn packed_now(path: &Path) -> Packed {
        pack_current(path, &mut || Ok(())).0
    }

    // Give the file a distinct mtime without sleeping: length alone would do, but a rebuild
    // that keeps the size is the case the mtime half of the stamp exists for.
    fn write_at(path: &Path, bytes: &[u8], secs: u64) {
        fs::write(path, bytes).unwrap();
        let t = SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
        fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(t)
            .unwrap();
    }

    #[test]
    fn a_change_is_reported_only_after_it_holds_still() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("app");
        write_at(&bin, b"v1", 1_000);
        let packed = packed_now(&bin);

        // The "linker": each poll advances the file one step. Same length throughout, so
        // only the mtime tells the versions apart.
        let mut polls = 0;
        #[allow(clippy::match_same_arms)] // one arm per poll, in order
        let mut sleep = || {
            polls += 1;
            match polls {
                1 => {}                              // unchanged: keep waiting
                2 => fs::remove_file(&bin).unwrap(), // unlinked mid-rebuild
                3 => write_at(&bin, b"v2", 2_000),   // first write
                4 => write_at(&bin, b"v3", 3_000),   // still being written
                5 => {}                              // held still for one poll
                n => panic!("poll {n}: the change was already stable at poll 5"),
            }
        };
        let seen = wait_for_change(&bin, packed, &mut sleep);
        assert_eq!(polls, 5, "must wait out the absence and the two writes");
        assert_eq!(seen, stamp(&bin));
        assert_ne!(seen, packed.stamp);
    }

    // TASK-1104: `cp -p` writes into the same file, and `mv` puts another one in its place.
    #[test]
    fn a_program_of_the_same_size_and_mtime_is_a_change() {
        let tmp = tempfile::tempdir().unwrap();
        let (bin, other) = (tmp.path().join("app"), tmp.path().join("other"));
        for moved in [false, true] {
            write_at(&bin, b"v1", 1_000);
            let packed = packed_now(&bin);
            // Longer than a tick of the clock that the kernel sets the ctime from.
            std::thread::sleep(Duration::from_millis(50));
            if moved {
                write_at(&other, b"v2", 1_000);
                fs::rename(&other, &bin).unwrap();
            } else {
                write_at(&bin, b"v2", 1_000);
            }
            let mut polls = 0;
            let seen = wait_for_change(&bin, packed, &mut || {
                polls += 1;
                assert!(polls <= 2, "poll {polls}: v2 was there from the first");
            });
            assert_eq!(seen, stamp(&bin), "moved: {moved}");
        }
    }

    // A program that nobody can read for a while: the same one is no change, another one is.
    #[test]
    fn a_program_that_cannot_be_read_is_not_packed_until_it_can() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("app");
        let mode = |mode| fs::set_permissions(&bin, fs::Permissions::from_mode(mode)).unwrap();
        write_at(&bin, b"v1", 1_000);
        let packed = packed_now(&bin);
        mode(0o000);
        let unreadable = fs::File::open(&bin).is_err().then_some(());
        required!(unreadable, "cannot make it unreadable (running as root?)");
        let mut polls = 0;
        let seen = wait_for_change(&bin, packed, &mut || {
            polls += 1;
            // Longer than a tick of the clock that the kernel sets the ctime from.
            std::thread::sleep(Duration::from_millis(20));
            match polls {
                4 | 12 => mode(0o644),
                8 => {
                    write_at(&bin, b"v2", 1_000);
                    mode(0o000);
                }
                n => assert!(n <= 13, "poll {n}: v2 could be read by then"),
            }
        });
        assert_eq!(polls, 13, "packed with no new content to read");
        assert_eq!(seen, stamp(&bin));
    }

    // A relink by cargo: it removes the other name of the program, links for a while, and only
    // then puts the new program in place. One build, one pack.
    #[test]
    fn the_old_program_is_not_packed_again_while_cargo_links() {
        let tmp = tempfile::tempdir().unwrap();
        let (bin, deps) = (tmp.path().join("app"), tmp.path().join("app-1234"));
        write_at(&deps, b"v1", 1_000);
        fs::hard_link(&deps, &bin).unwrap();
        let packed = packed_now(&bin);
        std::thread::sleep(Duration::from_millis(50));

        let mut polls = 0;
        let seen = wait_for_change(&bin, packed, &mut || {
            polls += 1;
            match polls {
                1 => {
                    fs::remove_file(&deps).unwrap();
                    assert_ne!(stamp(&bin), packed.stamp, "the ctime must change");
                }
                5 => {
                    write_at(&deps, b"v2", 2_000);
                    fs::remove_file(&bin).unwrap();
                    fs::hard_link(&deps, &bin).unwrap();
                }
                n => assert!(n <= 6, "poll {n}: v2 was stable by then"),
            }
        });
        assert_eq!(polls, 6, "packed before the new program was there");
        assert_eq!(seen, stamp(&bin));
    }

    #[test]
    fn a_failed_first_pack_ends_the_watch_and_a_later_one_does_not() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("app");
        write_at(&bin, b"v1", 1_000);

        let err = watch(
            &bin,
            || anyhow::bail!("bad flag"),
            &mut || {},
            || panic!("a failed first pack must not start watching"),
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "bad flag");

        // Each round rebuilds the binary on its first poll. The second pack fails, and the
        // third still runs: a broken build is what the next save fixes.
        let mut packs = 0;
        let mut polls = 0;
        let mut rounds = 0;
        let result = watch(
            &bin,
            || {
                packs += 1;
                if packs == 2 {
                    anyhow::bail!("half-written");
                }
                Ok(())
            },
            &mut || {
                polls += 1;
                // Budgeted, as above: a broken wait must fail the suite, not hang it.
                assert!(
                    polls <= 4,
                    "poll {polls}: each round was stable after two polls"
                );
                if polls % 2 == 1 {
                    write_at(&bin, b"vN", 1_000 + polls);
                }
            },
            || {
                rounds += 1;
                rounds <= 2
            },
        );
        assert!(result.is_ok());
        assert_eq!(packs, 3, "the first pack, then one per change");
    }

    #[test]
    fn a_change_during_the_pack_is_not_lost() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("app");
        write_at(&bin, b"v1", 1_000);
        let v1 = stamp(&bin);

        // The binary is replaced while the pack runs. The stamp handed back must be the
        // version the pack started from, so the new one still counts as a change.
        let mut pack = || {
            write_at(&bin, b"v2", 2_000);
            Ok(())
        };
        let (packed, result) = pack_current(&bin, &mut pack);
        assert!(result.is_ok());
        assert_eq!(packed.stamp, v1, "stamped before the pack, not after");

        // Budgeted: with the stamp taken after the pack, no state of the file ever differs
        // from `packed`, and an unbounded wait would hang the suite instead of failing it.
        let mut polls = 0;
        let seen = wait_for_change(&bin, packed, &mut || {
            polls += 1;
            assert!(
                polls <= 2,
                "poll {polls}: the new version was there from the first"
            );
        });
        assert_eq!(polls, 1);
        assert_eq!(seen, stamp(&bin));
    }

    #[test]
    fn a_file_that_stays_gone_is_waited_for_and_then_packed() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("app");
        write_at(&bin, b"v1", 1_000);
        let packed = packed_now(&bin);
        fs::remove_file(&bin).unwrap();

        // Gone for longer than the notice threshold, then rebuilt. Absence alone must
        // never return, and the wait must survive the notice.
        let back_at = ABSENT_NOTICE_POLLS + 3;
        let mut polls = 0;
        let seen = wait_for_change(&bin, packed, &mut || {
            polls += 1;
            if polls == back_at {
                write_at(&bin, b"v2", 2_000);
            }
            assert!(polls <= back_at + 2, "poll {polls}: v2 was stable by then");
        });
        assert_eq!(polls, back_at + 1, "one more poll to see it hold still");
        assert_eq!(seen, stamp(&bin));
    }
}
