use super::*;
use crate::test_support::{required, rerun};
use crate::unpack::fixtures::{tar_entries, tar_of, tar_shapes};
use crate::unpack::layer::{apply_layer, Applied};
use std::io::Cursor;

// Empty the folder of a test that makes a deep tree. The drop of a `TempDir` holds a file open for each
// level, so a test beside this one could run into the limit of the process (TASK-951).
fn clear(tmp: &tempfile::TempDir) {
    clear_dir(&open_root(tmp.path()).unwrap(), tmp.path()).unwrap();
}

// Whether a directory can lie as deep as MAX_IMAGE_PATH: `None` where the kernel answers
// ENAMETOOLONG. AppArmor finds the full path of each directory made or opened, and refuses one past
// its `path_max` (8192 bytes), even by file descriptor.
fn deep_paths() -> Option<()> {
    use rustix::io::Errno;
    let tmp = tempfile::tempdir().unwrap();
    let mut dir = open_root(tmp.path()).unwrap();
    let name = "p".repeat(255);
    for _ in 0..=MAX_IMAGE_PATH / 256 {
        match rustix::fs::mkdirat(&dir, &name, rustix::fs::Mode::RWXU) {
            Err(Errno::NAMETOOLONG) => return None,
            made => made.unwrap(),
        }
        dir = open_dir_handle(&dir, OsStr::new(&name)).unwrap();
    }
    clear(&tmp);
    Some(())
}

const NO_DEEP_PATHS: &str = "the kernel refuses a directory this deep (ENAMETOOLONG), as AppArmor \
                             does in a Docker container";

// TASK-427 (criterion 3): walk `rel` below a link that goes down two directories and back up one
// with `..`. The link lands on two parts of 256 bytes each, with their `/`.
fn walk_through_dot_dot(rel: &str) -> Result<Option<Walked>> {
    let long = "x".repeat(255);
    let tmp = tempfile::tempdir().unwrap();
    let dest = std::fs::canonicalize(tmp.path()).unwrap();
    std::os::unix::fs::symlink(format!("{long}/{long}/../{long}"), dest.join("s")).unwrap();
    let walked = walk_in_root(&dest, Path::new(&format!("s/{rel}")), Walk::Make, None);
    clear(&tmp);
    walked
}

// The image path counts as it lands: 254 more parts of 256 bytes make exactly 64 KiB.
#[test]
fn a_walk_through_dot_dot_to_a_path_at_the_limit_resolves() {
    required!(deep_paths(), NO_DEEP_PATHS);
    let rel = vec!["x".repeat(255); 254].join("/");
    let Walked { image, .. } = walk_through_dot_dot(&rel).unwrap().unwrap();
    assert_eq!(image.as_os_str().len(), MAX_IMAGE_PATH);
}

// 253 more parts of 256 bytes, then one of 128 and one of 129, each with its `/`, make one byte
// more.
#[test]
fn a_walk_through_dot_dot_to_a_path_past_the_limit_is_refused() {
    required!(deep_paths(), NO_DEEP_PATHS);
    let rel = format!(
        "{}/{}/{}",
        vec!["x".repeat(255); 253].join("/"),
        "y".repeat(127),
        "z".repeat(128)
    );
    let err = walk_through_dot_dot(&rel).unwrap_err();
    assert!(
        format!("{err:#}").contains(&format!("runs past {MAX_IMAGE_PATH} bytes")),
        "{err:#}"
    );
}

fn openat2_tries() -> usize {
    OPENAT2_TRIES.with(std::cell::Cell::get)
}

fn openat2_hits() -> usize {
    OPENAT2_HITS.with(std::cell::Cell::get)
}

// The tests of the fast path itself run it also in a SCRATCHSMITH_TEST_FORCE_WALK=1 run.
fn allow_fast_path() {
    UNPACK_FORCE_WALK.with(|f| f.set(false));
}

// The kernel's own openat2, past the test hooks: `None` where it is missing (ENOSYS) or
// blocked (EPERM, an older seccomp profile). There the fast path never answers and every
// entry takes the walk, so a test that counts hits cannot run.
// The flags are the product's, so the probe gets the answer `make_dir_in_root` gets. One
// expression, so the skip that never runs in CI is no missed line of its own.
fn openat2_answers() -> Option<()> {
    use rustix::fs::{Mode, OFlags, ResolveFlags};
    use rustix::io::Errno;
    let tmp = tempfile::tempdir().unwrap();
    let root = open_root(tmp.path()).unwrap();
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let resolve = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
    let answer = rustix::fs::openat2(&root, ".", flags, Mode::empty(), resolve);
    (!matches!(answer, Err(Errno::NOSYS | Errno::PERM))).then_some(())
}

const NO_OPENAT2: &str = "openat2 is missing or blocked (ENOSYS or EPERM), so the fast path \
                          cannot answer";

// TASK-466: the fast path answers a path of existing directories alone, with the walk's
// image path, and makes nothing.
#[test]
fn the_fast_path_opens_existing_directories_as_the_walk_does() {
    required!(openat2_answers(), NO_OPENAT2);
    allow_fast_path();
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("a/b")).unwrap();
    let own = std::collections::HashSet::new();
    let rel = Path::new("a/b");
    let (mut held, mut fast) = (None, true);
    let root = held_root(&mut held, tmp.path(), rel).unwrap();
    let (tries, hits) = (openat2_tries(), openat2_hits());
    let Walked {
        dir: fd,
        image,
        made,
    } = make_dir_in_root(root, rel, &own, &mut fast).unwrap();
    assert_eq!((openat2_tries(), openat2_hits()), (tries + 1, hits + 1));
    let Walked {
        dir: walked_fd,
        image: walked,
        ..
    } = walk_in_root(tmp.path(), rel, Walk::Make, Some(&own))
        .unwrap()
        .unwrap();
    assert_eq!(image, walked);
    assert_eq!(image, Path::new("/a/b"));
    let id = |fd: &OwnedFd| DirId::of(&rustix::fs::fstat(fd).unwrap());
    assert!(id(&fd) == id(&walked_fd), "a different directory");
    assert_eq!((made, fast), (0, true));
    // A `.` part gives the walk's image path too.
    let rel = Path::new("a/./b");
    let Walked { image, .. } = make_dir_in_root(root, rel, &own, &mut fast).unwrap();
    assert_eq!(openat2_hits(), hits + 2);
    // Path equality skips an inner `.`, so compare the bytes.
    assert_eq!(image.as_os_str(), "/a/b");
}

// The hook of the CI step that forces the walk keeps openat2 from answering.
#[test]
fn the_force_walk_hook_turns_the_fast_path_off() {
    use tar::EntryType::{Directory, Regular};
    required!(openat2_answers(), NO_OPENAT2);
    let layer = tar_shapes(&[
        ("a/", Directory, ""),
        ("a/b/", Directory, ""),
        ("a/b/f", Regular, "1"),
    ]);
    for (forced, hit) in [(false, 2), (true, 0)] {
        UNPACK_FORCE_WALK.with(|f| f.set(forced));
        let tmp = tempfile::tempdir().unwrap();
        let hits = openat2_hits();
        let done = apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default());
        UNPACK_FORCE_WALK.with(|f| f.set(false));
        done.unwrap();
        assert_eq!(openat2_hits() - hits, hit, "forced: {forced}");
        assert_eq!(std::fs::read(tmp.path().join("a/b/f")).unwrap(), b"1");
    }
}

// The CI step's variable reaches the hook: with SCRATCHSMITH_TEST_FORCE_WALK=1 openat2
// answers nothing, and without it the fast path answers.
#[test]
fn the_force_walk_variable_takes_effect() {
    use tar::EntryType::{Directory, Regular};
    required!(openat2_answers(), NO_OPENAT2);
    let forced = std::env::var_os("SCRATCHSMITH_TEST_FORCE_WALK").is_some_and(|v| v == "1");
    let layer = tar_shapes(&[("a/", Directory, ""), ("a/f", Regular, "1")]);
    let tmp = tempfile::tempdir().unwrap();
    let hits = openat2_hits();
    apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default()).unwrap();
    assert_eq!(openat2_hits() == hits, forced, "forced: {forced}");
}

// The root that cannot be opened keeps the walk's message, `opening <root>/<rel>`.
#[test]
fn a_root_that_cannot_be_opened_keeps_the_walks_message() {
    let tmp = tempfile::tempdir().unwrap();
    let gone = tmp.path().join("gone");
    let err = held_root(&mut None, &gone, Path::new("a/b")).unwrap_err();
    let want = format!("opening \"{}\"", gone.join("a/b").display());
    assert_eq!(format!("{err}"), want);
}

// TASK-466: each of these cases reaches the walk, with the walk's result or error. Without the
// fallback, each fails with the openat2 error. A path with only missing parts at its end does not
// reach the walk: `make_missing` makes it.
fn falls_back(layers: &[&[(&str, tar::EntryType, &str)]]) -> (tempfile::TempDir, Result<()>) {
    allow_fast_path();
    let tmp = tempfile::tempdir().unwrap();
    let (last, lower) = layers.split_last().unwrap();
    for layer in lower {
        let layer = tar_shapes(layer);
        apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default()).unwrap();
    }
    let (tries, hits) = (openat2_tries(), openat2_hits());
    let layer = tar_shapes(last);
    let done = apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default());
    assert!(openat2_tries() > tries, "the fast path was not tried");
    assert_eq!(openat2_hits(), hits, "the fast path answered");
    (tmp, done.map(|_| ()))
}

// A file where a parent belongs: O_DIRECTORY makes openat2 fail, and the walk gives its
// own message.
#[test]
fn the_walk_names_a_file_used_as_a_parent() {
    use tar::EntryType::Regular;
    let (tmp, done) = falls_back(&[&[("x", Regular, "1"), ("x/f", Regular, "2")]]);
    let err = format!("{:#}", done.unwrap_err());
    let want = format!(
        "opening \"{}\": Not a directory",
        tmp.path().join("x").display()
    );
    assert!(err.contains(&want), "{err}");
}

// A path as long as MAX_IMAGE_PATH with its leading `/` still counts, and one byte more does not.
#[test]
fn only_plain_names_within_the_limit_take_the_fast_path() {
    let long = "d/".repeat(MAX_IMAGE_PATH / 2);
    assert!(plain_parts(Path::new(&long[..MAX_IMAGE_PATH - 1])));
    assert!(!plain_parts(Path::new(&long)));
    assert!(!plain_parts(Path::new("a/../b")) && !plain_parts(Path::new("")));
}

// The parts of a path that takes `open_beneath` two calls: 40 parts fit in the first.
fn two_pieces() -> Vec<String> {
    let parts = vec!["d".repeat(100); 45];
    assert!(parts.join("/").len() >= PATH_MAX && parts[..40].join("/").len() < PATH_MAX);
    parts
}

// What a search found: the identity of the directory and its path in the image.
fn found(walked: Option<Walked>) -> Option<(u64, OsString)> {
    walked.map(|Walked { dir, image, .. }| {
        let stat = rustix::fs::fstat(&dir).unwrap();
        #[allow(clippy::useless_conversion)] // the field type differs between targets
        (u64::from(stat.st_ino), image.into_os_string())
    })
}

// A symlink at any part of a path keeps openat2 from answering, also in the second piece of a long
// path. The walk then reads the link inside the image, so one to a directory of the host with the
// same names beneath finds nothing.
#[test]
fn a_link_at_any_part_of_a_long_path_is_left_to_the_walk() {
    required!(openat2_answers(), NO_OPENAT2);
    allow_fast_path();
    let parts = two_pieces();
    let own = std::collections::HashSet::new();
    for at in 0..parts.len() {
        for outside in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let (image, host) = (tmp.path().join("image"), tmp.path().join("host"));
            std::fs::create_dir(&image).unwrap();
            std::fs::create_dir(&host).unwrap();
            let (rel, beneath) = (parts.join("/"), parts[at + 1..].join("/"));
            let (rel, mut held) = (Path::new(&rel), None);
            let root = held_root(&mut held, &image, rel).unwrap();
            make_dir_in_root(root, rel, &own, &mut true).unwrap();
            let host_root = open_root(&host).unwrap();
            if !beneath.is_empty() {
                let root = Root {
                    path: &host,
                    fd: host_root.as_fd(),
                    added: None,
                };
                make_dir_in_root(root, Path::new(&beneath), &own, &mut true).unwrap();
            }
            let parent = match parts[..at].join("/") {
                above if above.is_empty() => open_root(&image).unwrap(),
                above => open_beneath(root.fd, Path::new(&above)).unwrap(),
            };
            rustix::fs::renameat(&parent, &parts[at], &parent, "real").unwrap();
            let text = if outside { &*host } else { Path::new("real") };
            rustix::fs::symlinkat(text, &parent, &parts[at]).unwrap();

            let err = open_beneath(root.fd, rel).unwrap_err();
            assert_eq!(err, rustix::io::Errno::LOOP, "{at} {outside}");
            for mode in [Walk::Lookup, Walk::Strict] {
                let got = found(open_dir_in_root_at(root, rel, mode).unwrap());
                assert_eq!(got.is_none(), outside, "{at}");
                assert_eq!(got, found(walk_in_root_at(root, rel, mode, None).unwrap()));
            }
            let err = make_dir_in_root(root, rel, &own, &mut true).unwrap_err();
            assert!(format!("{err:#}").contains("the path to it follows"));
            clear(&tmp);
        }
    }
}

// `open_dir_in_root_at` gives what the walk gives, for each kind of path and where it ends.
#[test]
fn a_directory_is_found_as_the_walk_finds_it() {
    use std::os::unix::fs::symlink;
    required!(openat2_answers(), NO_OPENAT2);
    allow_fast_path();
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("image");
    std::fs::create_dir_all(dest.join("a/b/c")).unwrap();
    std::fs::create_dir(tmp.path().join("b")).unwrap();
    std::fs::write(dest.join("a/file"), b"x").unwrap();
    for (link, text) in [
        ("in", "b"),
        ("up", "../../.."),
        ("host", tmp.path().to_str().unwrap()),
        ("loop", "loop"),
        ("root", "/"),
    ] {
        symlink(text, dest.join("a").join(link)).unwrap();
    }
    let long = two_pieces().join("/");
    let mut held = None;
    let root = held_root(&mut held, &dest, Path::new("a")).unwrap();
    let own = std::collections::HashSet::new();
    make_dir_in_root(root, Path::new(&long), &own, &mut true).unwrap();
    let mut paths: Vec<String> = [
        "",
        ".",
        "a",
        "a/",
        "a//b",
        "a/./b/c",
        "a/b/../b",
        "../a",
        "gone",
        "a/gone/b",
        "a/file",
        "a/file/b",
        "a/in",
        "a/in/c",
        "a/up",
        "a/up/b",
        "a/host",
        "a/host/b",
        "a/loop",
        "a/loop/b",
        "a/root/a/b",
    ]
    .map(str::to_owned)
    .to_vec();
    paths.extend(["", "/", "/gone", "/gone/b"].map(|end| format!("{long}{end}")));
    for path in &paths {
        for mode in [Walk::Lookup, Walk::Strict] {
            let read = |walked: Result<Option<Walked>>| {
                walked.map(found).map_err(|err| format!("{err:#}"))
            };
            assert_eq!(
                read(open_dir_in_root_at(root, Path::new(path), mode)),
                read(walk_in_root_at(root, Path::new(path), mode, None)),
                "{path}"
            );
        }
    }
    clear(&tmp);
}

// Paths that take more than one call of openat2, the whiteouts and hard links beneath directories
// that exist, and the names of PAX global headers need no walk for each. This counts parts, not time.
#[test]
fn long_paths_whiteouts_hard_links_and_headers_are_found_without_a_walk() {
    use crate::unpack::fixtures::{ended, pax, raw_entry};
    use tar::EntryType::{GNULongLink, GNULongName, Link, Regular, XGlobalHeader};
    required!(openat2_answers(), NO_OPENAT2);
    allow_fast_path();
    let deep = two_pieces().join("/");
    let long = |kind, text: &str| raw_entry(kind, "x", text.len() as u64, text.as_bytes());
    let file = |path: &str| [long(GNULongName, path), raw_entry(Regular, "x", 0, &[])].concat();
    let header = |path: &str| {
        let (header, body) = pax(&[("path", path)]);
        raw_entry(XGlobalHeader, "g", header.size().unwrap(), &body)
    };
    let link = |i: usize| {
        let name = format!("l{i}");
        let target = long(GNULongLink, &format!("{deep}/f0"));
        [target, raw_entry(Link, &name, 0, &[])].concat()
    };
    let layer = |entry: &dyn Fn(usize) -> Vec<u8>| ended((0..50).flat_map(entry).collect());
    let tmp = tempfile::tempdir().unwrap();
    let mut applied = Applied::default();
    let walked = || WALKED.with(std::cell::Cell::get);
    let before = walked();
    for (case, layer) in [
        ("headers", layer(&|i| header(&format!("{deep}/x{i}/h")))),
        ("files", layer(&|i| file(&format!("{deep}/f{i}")))),
        ("hard links", layer(&link)),
        ("whiteouts", layer(&|i| file(&format!("{deep}/.wh.f{i}")))),
        (
            "in no directory",
            layer(&|i| file(&format!("{deep}/gone/.wh.f{i}"))),
        ),
    ] {
        apply_layer(Cursor::new(&layer), tmp.path(), &mut applied).unwrap();
        assert_eq!(walked(), before, "{case}");
    }
    // One for each header, and one for a hard link to a file of a lower layer.
    assert_eq!(applied.warnings(tmp.path()).unwrap().count(), 51);
    // Only the directory that is absent is opened on its own, once for each header.
    assert_eq!(walked(), before + 50);
    let root = open_root(tmp.path()).unwrap();
    let dir = open_beneath(root.as_fd(), Path::new(&deep)).unwrap();
    let left = rustix::fs::Dir::new(open_dir(&dir, OsStr::new(".")).unwrap()).unwrap();
    assert_eq!(left.count(), 2, "`.` and `..`");
    let l0 = std::fs::metadata(tmp.path().join("l0")).unwrap();
    assert_eq!(std::os::unix::fs::MetadataExt::nlink(&l0), 50);
    clear(&tmp);
}

// The missing parents are made without a walk, and as the walk makes them.
#[test]
fn missing_parents_are_made_as_the_walk_makes_them() {
    required!(openat2_answers(), NO_OPENAT2);
    let own = std::collections::HashSet::new();
    for (rel, missing) in [
        ("a/b/c", 0),
        ("a/b/c/d", 1),
        ("a/b/c/d/./e/f", 3),
        ("x/y", 2),
    ] {
        let make = |walk: bool| {
            UNPACK_FORCE_WALK.with(|f| f.set(walk));
            let tmp = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(tmp.path().join("a/b/c")).unwrap();
            let (mut held, rel) = (None, Path::new(rel));
            let root = held_root(&mut held, tmp.path(), rel).unwrap();
            let walked = WALKED.with(std::cell::Cell::get);
            let Walked { dir, image, made } = make_dir_in_root(root, rel, &own, &mut true).unwrap();
            assert_eq!(WALKED.with(std::cell::Cell::get) > walked, walk, "{rel:?}");
            let there = std::fs::metadata(tmp.path().join(rel)).unwrap();
            let stat = rustix::fs::fstat(&dir).unwrap();
            assert_eq!(stat.st_ino, std::os::unix::fs::MetadataExt::ino(&there));
            (image.into_os_string(), made, stat.st_mode)
        };
        let fast = make(false);
        assert_eq!(fast, make(true));
        assert_eq!(fast.1, missing, "{rel}");
    }
}

// A path with nothing to make, with a link or file on the way, or with too many parts is left to the walk.
#[test]
fn what_make_missing_cannot_make_goes_to_the_walk() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir(tmp.path().join("a")).unwrap();
    symlink("gone", tmp.path().join("a/link")).unwrap();
    std::fs::write(tmp.path().join("a/file"), b"x").unwrap();
    let mut held = None;
    let root = held_root(&mut held, tmp.path(), Path::new("a")).unwrap();
    for rel in ["a", "a/link/b", "a/file/b"] {
        assert!(
            make_missing(root, Path::new(rel)).unwrap().is_none(),
            "{rel}"
        );
    }
    let deep: PathBuf = std::iter::repeat_n("d", MAX_DIRS_PER_ENTRY + 1).collect();
    assert!(make_missing(root, &deep).unwrap().is_none());
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 1);
}

// TASK-844: a walk opens each part of a path, and so must not run for each entry of a layer with
// deep paths. This counts what is read, not time.
#[test]
fn the_parents_of_deep_entries_are_found_without_a_walk() {
    required!(openat2_answers(), NO_OPENAT2);
    allow_fast_path();
    let deep = "a/".repeat(100);
    let paths: Vec<String> = (0..50)
        .flat_map(|i| [format!("{deep}{i}/f"), format!("p{i}/{deep}f")])
        .collect();
    let layer: Vec<_> = paths
        .iter()
        .map(|p| (&**p, tar::EntryType::Regular, ""))
        .collect();
    let tmp = tempfile::tempdir().unwrap();
    let walked = WALKED.with(std::cell::Cell::get);
    apply_layer(
        Cursor::new(&tar_shapes(&layer)),
        tmp.path(),
        &mut Applied::default(),
    )
    .unwrap();
    assert_eq!(WALKED.with(std::cell::Cell::get), walked);
    // The search for the deepest directory reads a path about once, and not once for each step.
    let mut held = None;
    let root = held_root(&mut held, tmp.path(), Path::new("a")).unwrap();
    let new = format!("{deep}new/g");
    super::super::sorted::READ.set(0);
    make_missing(root, Path::new(&new)).unwrap().unwrap();
    let read = super::super::sorted::READ.get();
    assert!(
        (1..3 * new.len()).contains(&read),
        "{read} of {}",
        new.len()
    );
}

#[test]
fn the_walk_follows_the_layers_own_symlink() {
    use tar::EntryType::{Directory, Regular, Symlink};
    let (tmp, done) = falls_back(&[&[
        ("real/", Directory, ""),
        ("y", Symlink, "real"),
        ("y/f", Regular, "1"),
    ]]);
    done.unwrap();
    assert_eq!(std::fs::read(tmp.path().join("real/f")).unwrap(), b"1");
}

#[test]
fn the_walk_refuses_a_lower_symlink_behind_an_own_one() {
    use tar::EntryType::{Directory, Regular, Symlink};
    // Pass 1 reads only the text `y/app`, and `y` is this layer's, so only the walk sees `x`.
    let (tmp, done) = falls_back(&[
        &[("real/", Directory, ""), ("x", Symlink, "real")],
        &[("y", Symlink, "x"), ("y/app", Regular, "1")],
    ]);
    let err = format!("{:#}", done.unwrap_err());
    assert!(err.contains("the path to it follows"), "{err}");
    assert!(!tmp.path().join("real/app").exists());
}

// TASK-466: after ENOSYS or EPERM, the parents of the layer's other entries take the walk without a new
// try. This layer has no whiteout and no hard link, whose parent and target would try again.
// Any other error keeps the fast path for each next file (the root-level `a/` tries none).
#[test]
fn openat2_is_not_tried_again_after_enosys_or_eperm() {
    use rustix::io::Errno;
    use tar::EntryType::{Directory, Regular};
    allow_fast_path();
    let layer = tar_shapes(&[
        ("a/", Directory, ""),
        ("a/f1", Regular, "1"),
        ("a/f2", Regular, "2"),
        ("a/f3", Regular, "3"),
    ]);
    for (errno, tries) in [(Errno::NOSYS, 1), (Errno::PERM, 1), (Errno::NOENT, 3)] {
        OPENAT2_ERRNO.with(|e| e.set(Some(errno)));
        let tmp = tempfile::tempdir().unwrap();
        let before = openat2_tries();
        let done = apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default());
        OPENAT2_ERRNO.with(|e| e.set(None));
        done.unwrap();
        assert_eq!(openat2_tries() - before, tries, "{errno:?}");
        for (name, text) in [("a/f1", "1"), ("a/f2", "2"), ("a/f3", "3")] {
            assert_eq!(
                std::fs::read(tmp.path().join(name)).unwrap(),
                text.as_bytes()
            );
        }
    }
}

// The passes after the last layer, over the names of hard links and over directories without owner
// write, need no walk for each either.
#[test]
fn the_passes_after_the_last_layer_find_long_paths_without_a_walk() {
    use crate::unpack::fixtures::{ended, raw_entry};
    use crate::unpack::layer::{restore_dir_modes, settle_links};
    use tar::EntryType::{Directory, GNULongLink, GNULongName, Link, Regular};
    required!(openat2_answers(), NO_OPENAT2);
    allow_fast_path();
    let deep = two_pieces().join("/");
    let long = |kind, text: &str| raw_entry(kind, "x", text.len() as u64, text.as_bytes());
    let entry = |kind, name: &str, target: &str, mode| {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(kind);
        header.set_mode(mode);
        header.set_size(0);
        header.set_cksum();
        let mut bytes = long(GNULongName, name);
        if kind == Link {
            bytes.extend(long(GNULongLink, target));
        }
        bytes.extend(header.as_bytes());
        bytes
    };
    let mut layer = entry(Regular, "one", "", 0o644);
    for i in 0..50 {
        layer.extend(entry(Link, &format!("{deep}/name{i}"), "one", 0o4755));
        let target = format!("{deep}/target{i}");
        layer.extend(entry(Regular, &target, "", 0o644));
        layer.extend(entry(Link, &format!("l{i}"), &target, 0o4755));
        layer.extend(entry(Directory, &format!("{deep}/dir{i}"), "", 0o500));
    }
    let tmp = tempfile::tempdir().unwrap();
    let mut applied = Applied::default();
    apply_layer(Cursor::new(&ended(layer)), tmp.path(), &mut applied).unwrap();
    let walked = || WALKED.with(std::cell::Cell::get);
    let before = walked();
    settle_links(tmp.path(), &mut applied).unwrap();
    assert_eq!(walked(), before, "hard links");
    restore_dir_modes(tmp.path(), &applied.dir_modes).unwrap();
    assert_eq!(walked(), before, "directory modes");
    // Both did their work: `one`, 50 names, 50 targets and their 50 links are setuid in the image.
    assert_eq!(applied.setid.len(), 151);
    let root = open_root(tmp.path()).unwrap();
    let dir = open_beneath(root.as_fd(), Path::new(&deep)).unwrap();
    for i in 0..50 {
        let stat = rustix::fs::statat(&dir, format!("dir{i}"), rustix::fs::AtFlags::empty());
        assert_eq!(stat.unwrap().st_mode & 0o7777, 0o500);
        let fd = open_dir_handle(&dir, OsStr::new(&format!("dir{i}"))).unwrap();
        chmod_fd(&fd, 0o700, tmp.path()).unwrap();
    }
    clear(&tmp);
}

// `open_image_dir` gives what the walk gives for the same path, its errors too.
#[test]
fn a_path_in_the_image_is_found_as_the_walk_finds_it() {
    use std::os::unix::fs::symlink;
    required!(openat2_answers(), NO_OPENAT2);
    allow_fast_path();
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("image");
    std::fs::create_dir_all(dest.join("a/b")).unwrap();
    std::fs::create_dir(tmp.path().join("b")).unwrap();
    std::fs::write(dest.join("a/file"), b"x").unwrap();
    symlink("b", dest.join("a/in")).unwrap();
    symlink(tmp.path(), dest.join("a/host")).unwrap();
    let read = |walked: Result<Option<Walked>>| walked.map(found).map_err(|e| format!("{e:#}"));
    for path in [
        "/",
        "/a",
        "/a/b",
        "/gone",
        "/a/gone/b",
        "/a/file",
        "/a/file/b",
        "/a/in",
        "/a/host",
        "/a/host/b",
    ] {
        let path = Path::new(path);
        let got = read(open_image_dir(&dest, path));
        assert_eq!(
            got,
            read(walk_in_root(&dest, path, Walk::Lookup, None)),
            "{path:?}"
        );
    }
    let err = read(open_image_dir(&dest, Path::new("/a/file"))).unwrap_err();
    assert!(err.starts_with("opening \"/a/file\": "), "{err}");
}

// Without openat2, `still_absent` opens each directory on its own and gives the same warnings.
#[test]
fn the_warnings_about_global_headers_need_no_openat2() {
    use crate::unpack::fixtures::{ended, pax, raw_entry};
    use tar::EntryType::{Directory, Regular, Symlink, XGlobalHeader};
    allow_fast_path();
    let header = |path: &str| {
        let (header, body) = pax(&[("path", path)]);
        raw_entry(XGlobalHeader, "g", header.size().unwrap(), &body)
    };
    // In turn: absent at the third part, all there, a link, a file, and absent from the start.
    let headers = ["a/b/c/d/h", "a/b/h", "link/b/h", "file/b/h", "gone/b/h"];
    let headers = ended(headers.iter().flat_map(|path| header(path)).collect());
    let later = tar_shapes(&[
        ("a/", Directory, ""),
        ("a/b/", Directory, ""),
        ("link", Symlink, "a"),
        ("file", Regular, "1"),
    ]);
    for errno in [None, Some(rustix::io::Errno::NOSYS)] {
        let tmp = tempfile::tempdir().unwrap();
        let mut applied = Applied::default();
        for layer in [&headers, &later] {
            apply_layer(Cursor::new(layer), tmp.path(), &mut applied).unwrap();
        }
        OPENAT2_ERRNO.with(|e| e.set(errno));
        let warnings = applied.warnings(tmp.path()).map(Iterator::collect);
        OPENAT2_ERRNO.with(|e| e.set(None));
        let warnings: Vec<String> = warnings.unwrap();
        let want = [("a/b/c", "a/b/c/d/h"), ("gone", "gone/b/h")].map(|(dir, name)| {
            format!(
                "some container runtimes make the directory \"{dir}\" for PAX global header \
                 \"{name}\" in a layer; unpack does not"
            )
        });
        assert_eq!(warnings, want, "{errno:?}");
    }
}

// TASK-430 (S-F6): an entry that the walk reaches through a symlink from a lower layer is
// refused, also by way of a link that the same layer adds. Pass 1 reads only the path's
// text, so each of these got past it and wrote into the lower link's target.
#[test]
fn an_entry_reached_through_a_lower_link_by_way_of_the_layers_own_link_is_refused() {
    use tar::EntryType::{Directory, Link, Regular, Symlink};
    type Layer<'a> = &'a [(&'a str, tar::EntryType, &'a str)];
    let lower = tar_shapes(&[
        ("elsewhere/", Directory, ""),
        ("a/", Directory, ""),
        ("d/", Directory, ""),
        ("x", Symlink, "elsewhere"),
        ("d/x", Symlink, "../elsewhere"),
    ]);
    let shapes: [(&str, Layer); 9] = [
        (
            "own link to a lower link",
            &[("y", Symlink, "x"), ("y/app", Regular, "1")],
        ),
        (
            "link, entry, then a directory there",
            &[
                ("y", Symlink, "x"),
                ("y/app", Regular, "1"),
                ("y/", Directory, ""),
            ],
        ),
        (
            "a directory, then a link there",
            &[
                ("y/", Directory, ""),
                ("y", Symlink, "x"),
                ("y/app", Regular, "1"),
            ],
        ),
        (
            "a chain of own links",
            &[
                ("z", Symlink, "x"),
                ("y", Symlink, "z"),
                ("y/app", Regular, "1"),
            ],
        ),
        (
            "an absolute own link",
            &[("y", Symlink, "/x"), ("y/app", Regular, "1")],
        ),
        (
            "`..` after a lower link",
            &[("y", Symlink, "x/.."), ("y/app", Regular, "1")],
        ),
        (
            "a lower link mid-target",
            &[("y", Symlink, "d/x/sub"), ("y/app", Regular, "1")],
        ),
        (
            "an own link under a lower directory",
            &[("a/y", Symlink, "../x"), ("a/y/app", Regular, "1")],
        ),
        (
            "a hard link to a lower link",
            &[("h", Link, "x"), ("h/app", Regular, "1")],
        ),
    ];
    for (what, layer) in shapes {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path();
        apply_layer(Cursor::new(&lower), dest, &mut Applied::default()).unwrap();
        let err = apply_layer(
            Cursor::new(&tar_shapes(layer)),
            dest,
            &mut Applied::default(),
        )
        .expect_err(what);
        assert!(
            format!("{err:#}").contains("a symlink from a lower layer"),
            "{what}: {err:#}"
        );
        for written in ["elsewhere/app", "elsewhere/sub/app", "app", "a/app"] {
            assert!(!dest.join(written).exists(), "{what}: {written}");
        }
    }
    // An own link to a lower directory, or to another own link, is still followed.
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path();
    apply_layer(Cursor::new(&lower), dest, &mut Applied::default()).unwrap();
    let layer = tar_shapes(&[
        ("y", Symlink, "elsewhere"),
        ("z", Symlink, "y"),
        ("z/app", Regular, "1"),
    ]);
    apply_layer(Cursor::new(&layer), dest, &mut Applied::default()).unwrap();
    assert_eq!(std::fs::read(dest.join("elsewhere/app")).unwrap(), b"1");
}

// Run the calling test again in a child that may hold only `limit` file descriptors, and
// return true there. The limit is per process, so lowering it here would starve the
// tests that run alongside.
fn in_child_with_fd_limit(test: &str, limit: u64) -> bool {
    const CHILD: &str = "SCRATCHSMITH_FD_LIMIT_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let limit = Some(limit);
        let limit = rustix::process::Rlimit {
            current: limit,
            maximum: limit,
        };
        rustix::process::setrlimit(rustix::process::Resource::Nofile, limit).unwrap();
        return true;
    }
    rerun(&format!("unpack::walk::tests::{test}"), [(CHILD, "1")]).unwrap();
    false
}

#[test]
fn a_deep_tree_holds_no_file_descriptor_per_level() {
    // TASK-239. The walk held one descriptor per directory, and removing a tree one more,
    // so a tree deeper than the limit failed with "Too many open files". 64 descriptors and
    // 300 levels: the old walk failed at about 60.
    if !in_child_with_fd_limit("a_deep_tree_holds_no_file_descriptor_per_level", 64) {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir(&dest).unwrap();
    let deep = "d/".repeat(300);
    let mut applied = Applied::default();
    // A file at the bottom, and a symlink there whose `..` steps back up through the chain.
    let layer = tar_entries(&[
        (&*format!("{deep}f"), None, 0o644, "f"),
        (&format!("{deep}x/g"), None, 0o644, "g"),
        (
            &format!("{deep}up"),
            Some(tar::EntryType::Symlink),
            0o777,
            "../d/x",
        ),
        (&format!("{deep}up/h"), None, 0o644, ""),
    ]);
    apply_layer(Cursor::new(&layer), &dest, &mut applied).unwrap();
    assert!(dest.join(format!("{deep}f")).is_file());
    assert!(
        dest.join(format!("{deep}x/h")).is_file(),
        "`up/h` lands under `x`"
    );

    // A whiteout at the bottom, then an opaque one in the middle, then the whole tree.
    apply_layer(
        Cursor::new(&tar_of(&[(&format!("{deep}.wh.f"), b"")])),
        &dest,
        &mut applied,
    )
    .unwrap();
    assert!(!dest.join(format!("{deep}f")).exists());
    let half = "d/".repeat(150);
    apply_layer(
        Cursor::new(&tar_of(&[(&format!("{half}.wh..wh..opq"), b"")])),
        &dest,
        &mut applied,
    )
    .unwrap();
    assert!(dest.join(&half).is_dir());
    assert_eq!(std::fs::read_dir(dest.join(&half)).unwrap().count(), 0);
    apply_layer(
        Cursor::new(&tar_of(&[("d/.wh.d", b"")])),
        &dest,
        &mut applied,
    )
    .unwrap();
    apply_layer(Cursor::new(&tar_of(&[(".wh.d", b"")])), &dest, &mut applied).unwrap();
    assert_eq!(std::fs::read_dir(&dest).unwrap().count(), 0);
}

#[test]
fn check_id_refuses_a_different_directory() {
    // The check that each step back up through `..` runs, in `walk_in_root` and in
    // `clear_dir`. Moving a directory in the middle of a walk would need a race, so this
    // tests the check itself and not the call sites.
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir(tmp.path().join("a")).unwrap();
    std::fs::create_dir(tmp.path().join("b")).unwrap();
    let a = open_dir(rustix::fs::CWD, tmp.path().join("a").as_os_str()).unwrap();
    let b = open_dir(rustix::fs::CWD, tmp.path().join("b").as_os_str()).unwrap();
    let b_id = DirId::of(&rustix::fs::fstat(&b).unwrap());
    check_id(&b, b_id, Path::new("/b")).unwrap();
    let err = check_id(&a, b_id, Path::new("/b")).unwrap_err();
    assert!(err.to_string().contains("moved while unpacking"), "{err}");
}

#[test]
fn a_symlink_that_climbs_above_the_root_is_refused() {
    use tar::EntryType::{Regular, Symlink};
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(dest.join("a")).unwrap();
    let layer = tar_entries(&[
        ("a/up", Symlink, 0o777, "../.."),
        ("a/up/x", Regular, 0o644, "x"),
    ]);
    let err = apply_layer(Cursor::new(&layer), &dest, &mut Applied::default()).unwrap_err();
    assert!(
        format!("{err:#}").contains("symlink that leaves the target"),
        "{err:#}"
    );
    assert!(!tmp.path().join("x").exists());
}

#[test]
fn a_symlink_loop_on_the_way_is_named_as_one() {
    use tar::EntryType::{Regular, Symlink};
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    let layer = tar_entries(&[
        ("l1", Symlink, 0o777, "l2"),
        ("l2", Symlink, 0o777, "l1"),
        ("l1/x", Regular, 0o644, "x"),
    ]);
    let err = apply_layer(Cursor::new(&layer), &dest, &mut Applied::default()).unwrap_err();
    assert!(
        format!("{err:#}").contains("too many levels of symlinks"),
        "{err:#}"
    );
}

#[test]
fn a_whiteout_deletes_in_the_directory_it_opened_not_by_path() {
    // The race: the walk has opened `a`, and then someone swaps `a` for a symlink to a
    // directory outside. The deletion must still land in the directory that was opened.
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(dest.join("a")).unwrap();
    std::fs::write(dest.join("a/secret"), b"in").unwrap();
    let outside = tmp.path().join("victim");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("secret"), b"out").unwrap();

    let Walked { dir, .. } = open_dir_in_root(&dest, Path::new("a")).unwrap().unwrap();
    std::fs::rename(dest.join("a"), dest.join("b")).unwrap();
    std::os::unix::fs::symlink(&outside, dest.join("a")).unwrap();
    remove_at(&dir, OsStr::new("secret"), &dest.join("a")).unwrap();

    assert!(
        outside.join("secret").exists(),
        "the deletion followed the swap"
    );
    assert!(
        !dest.join("b/secret").exists(),
        "the opened directory lost the file"
    );
}

// TASK-351 (F55): a symlink adds its target to the path an entry resolves to in the image,
// and records keep that path. The walk refuses a resolved path past MAX_IMAGE_PATH.
#[test]
fn a_walk_refuses_a_resolved_image_path_past_the_limit() {
    required!(deep_paths(), NO_DEEP_PATHS);
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir(&dest).unwrap();
    let part = "y".repeat(255);
    let target = vec![part.as_str(); 16].join("/");
    std::os::unix::fs::symlink(&target, dest.join("s")).unwrap();
    let dest = std::fs::canonicalize(&dest).unwrap();
    // 4 KiB of link text and 61 KiB of entry path: each under the limit, past it together.
    let rel = format!("s/{}", vec![part.as_str(); 241].join("/"));
    assert!(rel.len() < MAX_IMAGE_PATH);
    let err = walk_in_root(&dest, Path::new(&rel), Walk::Make, None).unwrap_err();
    assert!(
        format!("{err:#}").contains(&format!("runs past {MAX_IMAGE_PATH} bytes")),
        "{err:#}"
    );
    // Without the link the same entry path resolves within the limit.
    let other = "z".repeat(255);
    let rel = vec![other.as_str(); 241].join("/");
    let Walked { made, .. } = walk_in_root(&dest, Path::new(&rel), Walk::Make, None)
        .unwrap()
        .unwrap();
    assert_eq!(made, 241);
    clear(&tmp);
}

// TASK-352 (F56): an entry path far longer than any image holds is refused, and so is one
// whose parents would make more than MAX_DIRS_PER_ENTRY directories.
#[test]
fn an_entry_path_too_long_or_too_deep_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir(&dest).unwrap();
    let long = format!("{}/f", "d".repeat(MAX_IMAGE_PATH));
    let err = apply_layer(
        Cursor::new(&tar_of(&[(&long, b"x")])),
        &dest,
        &mut Applied::default(),
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").contains(&format!("its path runs past {MAX_IMAGE_PATH} bytes")),
        "{err:#}"
    );
    assert_eq!(std::fs::read_dir(&dest).unwrap().count(), 0);

    // `scan_layer` refuses a path that names so many. A walk can still make them through a link.
    let dirs = "d/".repeat(MAX_DIRS_PER_ENTRY);
    std::os::unix::fs::symlink(&dirs[..dirs.len() / 2], dest.join("l")).unwrap();
    let deep = format!("l/{}d", &dirs[..dirs.len() / 2]);
    let err = walk_in_root(&dest, Path::new(&deep), Walk::Make, None).unwrap_err();
    assert!(
        format!("{err:#}").contains(&format!("makes more than {MAX_DIRS_PER_ENTRY} directories")),
        "{err:#}"
    );
    let ok = format!("{}f", "e/".repeat(MAX_DIRS_PER_ENTRY));
    apply_layer(
        Cursor::new(&tar_of(&[(&ok, b"x")])),
        &dest,
        &mut Applied::default(),
    )
    .unwrap();
    clear(&tmp);
}

// TASK-489: a link to an absolute path starts the image path over, so its length does too.
#[test]
fn an_absolute_link_starts_the_image_path_length_over() {
    required!(deep_paths(), NO_DEEP_PATHS);
    let tmp = tempfile::tempdir().unwrap();
    // 200 parts of 256 bytes: one fits in MAX_IMAGE_PATH, two do not.
    let deep = vec!["x".repeat(255); 200].join("/");
    let Walked { dir, .. } = walk_in_root(tmp.path(), Path::new(&deep), Walk::Make, None)
        .unwrap()
        .unwrap();
    rustix::fs::symlinkat("/", &dir, "up").unwrap();
    let rel = format!("{deep}/up/{deep}");
    let Walked { image, .. } = walk_in_root(tmp.path(), Path::new(&rel), Walk::Make, None)
        .unwrap()
        .unwrap();
    assert_eq!(image, Path::new("/").join(&deep));
    clear(&tmp);
}

// TASK-489: 40 symlinks in one path resolve, as in the kernel, and one more does not.
#[test]
fn a_walk_follows_forty_symlinks_and_no_more() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir(tmp.path().join("l0")).unwrap();
    for i in 1..=41 {
        let link = tmp.path().join(format!("l{i}"));
        std::os::unix::fs::symlink(format!("l{}", i - 1), link).unwrap();
    }
    let walk = |rel, mode| walk_in_root(tmp.path(), Path::new(rel), mode, None);
    for mode in [Walk::Make, Walk::Lookup] {
        assert_eq!(walk("l40", mode).unwrap().unwrap().image, Path::new("/l0"));
    }
    assert!(walk("l41", Walk::Lookup).unwrap().is_none());
    assert_eq!(
        walk("l41", Walk::Make).unwrap_err().to_string(),
        "too many levels of symlinks in the image resolving \"l41\""
    );
}

// TASK-489: a directory that another process made first is not one the walk made.
#[test]
fn make_dir_counts_only_what_it_made() {
    let tmp = tempfile::tempdir().unwrap();
    let root = open_root(tmp.path()).unwrap();
    let name = OsStr::new("d");
    assert_eq!(make_dir(root.as_fd(), name), Ok(1));
    assert_eq!(make_dir(root.as_fd(), name), Ok(0));
}

// TASK-489: `..` that lands in another directory than the one walked through stops the walk.
#[test]
fn a_step_up_into_a_moved_directory_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("a/b")).unwrap();
    std::fs::create_dir(tmp.path().join("other")).unwrap();
    let open = |rel: &str| open_dir(rustix::fs::CWD, tmp.path().join(rel).as_os_str()).unwrap();
    let id = |fd: &OwnedFd| DirId::of(&rustix::fs::fstat(fd).unwrap());
    let mut chain = Chain::default();
    chain.step_down(("a".into(), id(&open("a"))), open("a"));
    chain.step_down(("b".into(), id(&open("a/b"))), open("a/b"));
    std::fs::rename(tmp.path().join("a/b"), tmp.path().join("other/b")).unwrap();
    let err = chain.step_up(|| "opening".to_string()).unwrap_err();
    assert_eq!(
        err.to_string(),
        "\"/a\" moved while unpacking, so unpack stopped"
    );
}

// TASK-515: a stat that fails names the path, and an absent one is no error. A symlink is
// itself, not its target.
#[test]
fn stat_nofollow_reads_a_link_itself_and_names_a_failure() {
    let tmp = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink("absent", tmp.path().join("l")).unwrap();
    let dir = open_root(tmp.path()).unwrap();
    let stat = |name: &str| stat_nofollow(&dir, OsStr::new(name), Path::new("/shown"));
    let link = stat("l").unwrap().unwrap();
    assert_eq!(
        rustix::fs::FileType::from_raw_mode(link.st_mode),
        rustix::fs::FileType::Symlink
    );
    assert!(stat("absent").unwrap().is_none());
    // A name past NAME_MAX, so the stat fails, as root too.
    let long = "n".repeat(300);
    assert_eq!(
        stat(&long).unwrap_err().to_string(),
        format!("stat \"/shown/{long}\"")
    );
}
