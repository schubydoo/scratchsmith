use super::*;
use crate::test_support::required;
use crate::unpack::fixtures::{tar_mixed, tar_of, tar_shapes};
use crate::unpack::layer::{apply_layer, Applied};
use std::io::Cursor;

// TASK-427 (criterion 3): a link that walks down two directories and back up one with `..`
// counts the image path as it lands, so a path of exactly MAX_IMAGE_PATH bytes resolves and
// one byte more is refused.
#[test]
fn a_walk_through_dot_dot_counts_the_path_where_it_lands() {
    let long = "x".repeat(255);
    let link = format!("{long}/{long}/../{long}");
    // The link lands on two parts of 256 bytes each, with their `/`. Then 254 more make
    // exactly 64 KiB, and 253 with one part of 127 and one of 128 bytes make one byte more.
    let at = vec![long.as_str(); 254].join("/");
    let past = format!(
        "{}/{}/{}",
        vec![long.as_str(); 253].join("/"),
        "y".repeat(127),
        "z".repeat(128)
    );
    for (rel, fits) in [(at, true), (past, false)] {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir(&dest).unwrap();
        std::os::unix::fs::symlink(&link, dest.join("s")).unwrap();
        let dest = std::fs::canonicalize(&dest).unwrap();
        let rel = format!("s/{rel}");
        let walked = walk_in_root(&dest, Path::new(&rel), Walk::Make, None);
        if fits {
            let Walked { image, .. } = walked.unwrap().unwrap();
            assert_eq!(image.as_os_str().len(), MAX_IMAGE_PATH);
        } else {
            let err = walked.unwrap_err();
            assert!(
                format!("{err:#}").contains(&format!("runs past {MAX_IMAGE_PATH} bytes")),
                "{err:#}"
            );
        }
    }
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
    required!(openat2_answers(), NO_OPENAT2);
    use tar::EntryType::{Directory, Regular};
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
    required!(openat2_answers(), NO_OPENAT2);
    use tar::EntryType::{Directory, Regular};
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

// TASK-466: each case that the fast path cannot answer reaches the walk, with the walk's
// result or error. Without the fallback, each of these fails with the openat2 error.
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

// A path past PATH_MAX goes to the walk without an openat2 call that must fail.
#[test]
fn a_path_past_path_max_skips_the_fast_path() {
    let long: PathBuf = std::iter::repeat_n("d".repeat(200), 21).collect();
    assert!(long.as_os_str().len() >= 4096);
    assert!(!plain_parts(&long));
    let short: PathBuf = std::iter::repeat_n("d".repeat(200), 20).collect();
    assert!(plain_parts(&short));
    assert!(!plain_parts(Path::new("a/../b")) && !plain_parts(Path::new("")));
}

#[test]
fn the_walk_makes_a_missing_parent() {
    use tar::EntryType::{Directory, Regular};
    let (tmp, done) = falls_back(&[&[("a/", Directory, ""), ("a/b/c/f", Regular, "1")]]);
    done.unwrap();
    assert_eq!(std::fs::read(tmp.path().join("a/b/c/f")).unwrap(), b"1");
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

// TASK-466: after ENOSYS or EPERM, the rest of the layer takes the walk without a new try.
// Any other error keeps the fast path for each next file (the root-level `a/` tries none).
#[test]
fn openat2_is_not_tried_again_after_enosys_or_eperm() {
    allow_fast_path();
    use rustix::io::Errno;
    use tar::EntryType::{Directory, Regular};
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

// TASK-430 (S-F6): an entry that the walk reaches through a symlink from a lower layer is
// refused, also by way of a link that the same layer adds. Pass 1 reads only the path's
// text, so each of these got past it and wrote into the lower link's target.
#[test]
fn an_entry_reached_through_a_lower_link_by_way_of_the_layers_own_link_is_refused() {
    use tar::EntryType::{Directory, Link, Regular, Symlink};
    let lower = tar_shapes(&[
        ("elsewhere/", Directory, ""),
        ("a/", Directory, ""),
        ("d/", Directory, ""),
        ("x", Symlink, "elsewhere"),
        ("d/x", Symlink, "../elsewhere"),
    ]);
    type Layer<'a> = &'a [(&'a str, tar::EntryType, &'a str)];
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
fn in_child_with_fd_limit(test: &str, limit: u32) -> bool {
    const CHILD: &str = "SCRATCHSMITH_FD_LIMIT_CHILD";
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let out = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!("ulimit -n {limit} && exec \"$0\" \"$@\""))
        .arg(std::env::current_exe().unwrap())
        .args([
            &format!("unpack::walk::tests::{test}"),
            "--exact",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout) + String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{text}");
    assert!(
        text.contains("1 passed"),
        "the child must run the test: {text}"
    );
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
    let mut ar = tar::Builder::new(Vec::new());
    for (name, body) in [
        (format!("{deep}f"), &b"f"[..]),
        (format!("{deep}x/g"), b"g"),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_size(body.len() as u64);
        header.set_mode(0o644);
        ar.append_data(&mut header, name, body).unwrap();
    }
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Symlink);
    header.set_size(0);
    header.set_mode(0o777);
    ar.append_link(&mut header, format!("{deep}up"), "../d/x")
        .unwrap();
    let mut header = tar::Header::new_gnu();
    header.set_size(0);
    header.set_mode(0o644);
    ar.append_data(&mut header, format!("{deep}up/h"), &b""[..])
        .unwrap();
    apply_layer(Cursor::new(&ar.into_inner().unwrap()), &dest, &mut applied).unwrap();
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
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(dest.join("a")).unwrap();
    use tar::EntryType::{Regular, Symlink};
    let layer = tar_mixed(&[("a/up", Symlink, "../.."), ("a/up/x", Regular, "x")]);
    let err = apply_layer(Cursor::new(&layer), &dest, &mut Default::default()).unwrap_err();
    assert!(
        format!("{err:#}").contains("symlink that leaves the target"),
        "{err:#}"
    );
    assert!(!tmp.path().join("x").exists());
}

#[test]
fn a_symlink_loop_on_the_way_is_named_as_one() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    use tar::EntryType::{Regular, Symlink};
    let layer = tar_mixed(&[
        ("l1", Symlink, "l2"),
        ("l2", Symlink, "l1"),
        ("l1/x", Regular, "x"),
    ]);
    let err = apply_layer(Cursor::new(&layer), &dest, &mut Default::default()).unwrap_err();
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

    let deep = format!("{}f", "d/".repeat(MAX_DIRS_PER_ENTRY + 1));
    let err = apply_layer(
        Cursor::new(&tar_of(&[(&deep, b"x")])),
        &dest,
        &mut Applied::default(),
    )
    .unwrap_err();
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
}

// TASK-489: a link to an absolute path starts the image path over, so its length does too.
#[test]
fn an_absolute_link_starts_the_image_path_length_over() {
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
