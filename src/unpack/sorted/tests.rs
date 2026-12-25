use super::*;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

const PATHS: [&[u8]; 14] = [
    b"a",
    b"a/a-long-name-that-fills-a-block/b",
    b"a/a-long-name-that-fills-a-block/b/c",
    b"a/a-long-name-that-fills-a-block/b-",
    b"a/a-long-name-that-fills-a-bloc",
    b"a/b",
    b"a/b/c",
    b"a!",
    b"a-/b",
    b"a-b",
    b"a\x01",
    b"ab",
    b"b/a",
    b"\xff",
];

fn as_path(bytes: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(bytes))
}

#[test]
fn paths_sort_as_path_sorts_them() {
    for a in PATHS {
        for b in PATHS {
            let want = as_path(a).cmp(as_path(b));
            assert_eq!(path_order(a, b), want, "{:?} {:?}", as_path(a), as_path(b));
        }
    }
}

// Each step down finds what a look at every path finds.
#[test]
fn a_walk_down_finds_what_lies_at_and_beneath_each_part() {
    let mut sorted = PATHS;
    sorted.sort_unstable_by(|a, b| path_order(a, b));
    for path in PATHS.into_iter().chain([&b"a/b/x/y"[..], b"c", b"0/a"]) {
        let mut at = Beneath::new(&sorted, |item| *item);
        for end in ends_above(path).chain([path.len()]) {
            let dir = &path[..end];
            at.enter(dir);
            let within = |item: &[u8]| as_path(item).starts_with(as_path(dir));
            let want: Vec<_> = sorted.into_iter().filter(|item| within(item)).collect();
            assert_eq!(at.inside, want, "{:?}", as_path(dir));
            assert_eq!(at.here().copied(), PATHS.into_iter().find(|p| *p == dir));
            for name in [&b"b"[..], b"c", b"b-", b"x"] {
                let child = [dir, b"/", name].concat();
                let (start, rest) = name.split_at(1);
                let held = PATHS.contains(&&child[..]);
                assert_eq!(at.holds(&[start, rest]), held, "{:?}", as_path(&child));
            }
        }
    }
    assert!(Beneath::new(&sorted, |item| *item).holds(&[b"a-", b"b"]));
}
