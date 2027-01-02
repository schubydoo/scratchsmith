#![no_main]
use libfuzzer_sys::fuzz_target;
use scratchsmith::packages::apk::parse_installed;
use std::collections::HashSet;

// Fuzz the reader of apk's installed database behind `--packages`. With `--sysroot` it is a file of a
// root that someone else may have made. The target asks for the first files that a plain reading of the
// text finds, and for a name. An accepted database must give the owners that the plain reading gives,
// each with one word as its name, version, architecture and source. The records, which go into the image
// and to the scanners, must read back as the same packages, with no file.
fuzz_target!(|data: &[u8]| {
    let plain = plainly(data);
    let asked: Vec<&[u8]> = plain
        .iter()
        .flat_map(|package| &package.files)
        .map(Vec::as_slice)
        .take(64)
        .collect();
    let Ok(found) = parse_installed(data, &asked, &["a"]) else {
        return;
    };
    let mut records = Vec::new();
    let mut names = HashSet::new();
    let mut left = found.iter();
    for package in &plain {
        let mut files: Vec<&[u8]> = package
            .files
            .iter()
            .map(Vec::as_slice)
            .filter(|file| asked.contains(file))
            .collect();
        files.sort_unstable();
        files.dedup();
        if files.is_empty() && package.name != b"a" {
            continue;
        }
        let got = left.next().expect("an owner is missing");
        assert_eq!(got.name.as_bytes(), package.name);
        assert_eq!(got.version.as_bytes(), package.version);
        assert_eq!(got.files, files);
    }
    assert_eq!(left.next(), None, "a package that owns nothing");
    for package in &found {
        for word in [package.name, package.version] {
            assert!(!word.is_empty() && word.bytes().all(|b| b.is_ascii_graphic()));
        }
        for word in [package.arch, package.origin.unwrap_or_default()] {
            assert!(word.bytes().all(|b| b.is_ascii_graphic()), "{word:?}");
        }
        records.extend_from_slice(package.record);
        records.push(b'\n');
        names.insert(package.name);
    }
    if found.is_empty() {
        return;
    }
    assert!(!records.starts_with(b"F:") && !records.windows(3).any(|w| w == b"\nF:"));
    let names: Vec<&str> = names.into_iter().collect();
    let again = parse_installed(&records, &asked, &names).expect("the records read back");
    assert_eq!(again.len(), found.len());
    for (again, first) in again.iter().zip(&found) {
        assert_eq!(
            (again.name, again.version, again.arch, again.origin),
            (first.name, first.version, first.arch, first.origin)
        );
        assert_eq!(again.files.len(), 0);
    }
});

#[derive(Default)]
struct Plain<'a> {
    name: &'a [u8],
    version: &'a [u8],
    files: Vec<Vec<u8>>,
}

// The packages of a sound database, read line by line with no check.
fn plainly(data: &[u8]) -> Vec<Plain<'_>> {
    let mut packages = Vec::new();
    for block in data
        .split(|b| *b == b'\n')
        .collect::<Vec<_>>()
        .split(|line| line.is_empty())
    {
        if block.is_empty() {
            continue;
        }
        let mut package = Plain::default();
        let mut dir: &[u8] = b"";
        for line in block {
            match line {
                [b'P', b':', value @ ..] => package.name = value,
                [b'V', b':', value @ ..] => package.version = value,
                [b'F', b':', value @ ..] => dir = value,
                [b'R', b':', value @ ..] => {
                    let slash: &[u8] = if dir.is_empty() { b"" } else { b"/" };
                    package.files.push([slash, dir, b"/", value].concat());
                }
                _ => {}
            }
        }
        packages.push(package);
    }
    packages
}
