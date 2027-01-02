//! The apk half of `--packages` (Alpine, Wolfi). The installed database is one text file, so it is read
//! here, and no `apk` is needed. A `--sysroot` root or an image can bring any file in its place.

use super::{in_db, same_file, Owners, Package, Records};
use crate::display::printable;
use anyhow::{bail, Context, Result};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

pub(super) const INSTALLED: &str = "lib/apk/db/installed";

// Alpine's base image has 15 KB, and a desktop some megabytes.
const MAX_BYTES: u64 = 64 << 20;
// A line of the record goes to the scanners too. The longest real ones list what a package provides.
const MAX_LINE: usize = 1 << 20;
// A real file has one owner, or a few if one package took it from another.
const MAX_OWNERS: usize = 64;

/// Whether `root` has an apk database, or anything else at its path.
pub(crate) fn has_database(root: &Path) -> bool {
    crate::resolver::canonical_in(root, &root.join(INSTALLED))
        .is_some_and(|db| crate::resolver::meta_of(&db).is_some())
}

/// A package of an installed database that owns an asked file, or that was asked for by name.
#[derive(Debug, PartialEq, Eq)]
pub struct Installed<'a> {
    pub name: &'a str,
    pub version: &'a str,
    /// Empty if the database gives none.
    pub arch: &'a str,
    /// The source package, if the database gives one.
    pub origin: Option<&'a str>,
    /// Its lines up to the first directory. A scanner needs no more, and most of the files are not in
    /// the image.
    pub record: &'a [u8],
    /// The asked files that it owns, in order. Each is there once, however often the database has it.
    pub files: Vec<&'a [u8]>,
}

// The asked paths in one directory, by file name.
type Names<'a> = HashMap<&'a [u8], &'a [u8]>;

#[derive(Default)]
struct Block<'a, 'n> {
    line: usize,
    start: usize,
    // Where its first directory starts.
    head: Option<usize>,
    name: Option<&'a str>,
    version: Option<&'a str>,
    arch: Option<&'a str>,
    origin: Option<&'a str>,
    // The names asked for in the current directory. Looked up once, because its name can be long.
    dir: Option<&'n Names<'a>>,
    files: BTreeSet<&'a [u8]>,
}

/// The packages in `db`, the bytes of an installed database, that own one of the absolute paths `asked`
/// or have one of the names `named`.
///
/// # Errors
///
/// Fails for a database that apk does not write, such as one that was cut, so a damaged one never reads
/// as "no owner". The error names the line.
pub fn parse_installed<'a>(
    db: &'a [u8],
    asked: &[&'a [u8]],
    named: &[&str],
) -> Result<Vec<Installed<'a>>> {
    let mut by_dir: HashMap<&[u8], Names> = HashMap::new();
    for path in asked {
        let Some(slash) = path.iter().rposition(|b| *b == b'/') else {
            continue;
        };
        let dir = path[..slash].strip_prefix(b"/").unwrap_or_default();
        let in_dir = by_dir.entry(dir).or_default();
        in_dir.insert(&path[slash + 1..], path);
    }
    if db.trim_ascii().is_empty() {
        bail!("it holds no package");
    }
    let Some(text) = db.strip_suffix(b"\n") else {
        bail!("it ends in the middle of a line");
    };
    let mut found = Vec::new();
    let mut known = HashSet::new();
    let mut owners: HashMap<&[u8], usize> = HashMap::new();
    let mut add = |block: Block<'a, '_>, end| -> Result<()> {
        let line = block.line;
        let package = close(db, block, end)?;
        if !known.insert(package.name) {
            bail!("the package at line {line} has the name of an earlier one");
        }
        for file in &package.files {
            let count = owners.entry(*file).or_default();
            *count += 1;
            if *count > MAX_OWNERS {
                bail!(
                    "the package at line {line} is one of more than {MAX_OWNERS} that own the same file"
                );
            }
        }
        if !package.files.is_empty() || named.contains(&package.name) {
            found.push(package);
        }
        Ok(())
    };
    let mut open: Option<Block> = None;
    let mut at = 0;
    for (n, line) in text.split(|b| *b == b'\n').enumerate() {
        let (n, start) = (n + 1, at);
        at += line.len() + 1;
        if line.is_empty() {
            if let Some(block) = open.take() {
                add(block, start)?;
            }
            continue;
        }
        if line.len() > MAX_LINE {
            bail!("line {n} is longer than 1 MiB");
        }
        let [key, b':', value @ ..] = line else {
            bail!("line {n} is no field");
        };
        let block = open.get_or_insert_with(|| Block {
            line: n,
            start,
            ..Block::default()
        });
        let field = match key {
            b'P' => &mut block.name,
            b'V' => &mut block.version,
            b'A' => &mut block.arch,
            b'o' => &mut block.origin,
            b'F' => {
                block.head.get_or_insert(start);
                block.dir = by_dir.get(value);
                continue;
            }
            b'R' => {
                if block.head.is_none() {
                    bail!("line {n} names a file before its directory");
                }
                // It would be the path of a file in another directory.
                if value.contains(&b'/') {
                    bail!("line {n} has a value that apk does not write");
                }
                block.files.extend(block.dir.and_then(|dir| dir.get(value)));
                continue;
            }
            _ if key.is_ascii_alphabetic() => continue,
            _ => bail!("line {n} is no field"),
        };
        // Without the empty line between two packages, the files of one would count for the other.
        if block.head.is_some() || field.is_some() {
            bail!("line {n} is not where apk writes it");
        }
        let word = std::str::from_utf8(value).ok();
        let word = word.filter(|word| word.bytes().all(|b| b.is_ascii_graphic()));
        *field =
            Some(word.with_context(|| format!("line {n} has a value that apk does not write"))?);
    }
    if let Some(block) = open {
        add(block, db.len())?;
    }
    Ok(found)
}

// The package of `block`, which ends at `end`.
fn close<'a>(db: &'a [u8], block: Block<'a, '_>, end: usize) -> Result<Installed<'a>> {
    let given = |field: Option<&'a str>| field.filter(|value| !value.is_empty());
    let (Some(name), Some(version)) = (given(block.name), given(block.version)) else {
        bail!(
            "the package at line {} has no name or no version",
            block.line
        );
    };
    Ok(Installed {
        name,
        version,
        arch: block.arch.unwrap_or_default(),
        origin: given(block.origin),
        record: &db[block.start..block.head.unwrap_or(end)],
        files: block.files.into_iter().collect(),
    })
}

fn read(root: &Path, shown: &Path) -> Result<Vec<u8>> {
    let real = crate::resolver::canonical_in(root, shown).context("it is missing")?;
    let file = crate::resolver::open_in(root, &real, true)?;
    if !file.metadata()?.is_file() {
        bail!("it is not a regular file");
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BYTES {
        bail!("it is larger than 64 MiB");
    }
    Ok(bytes)
}

/// [`super::owners_in`] for the apk database under `root`.
pub(crate) fn owners(
    root: &Path,
    files: &[(PathBuf, PathBuf)],
    conventions: &[(&str, PathBuf)],
) -> Result<Owners> {
    let path = root.join(INSTALLED);
    let cannot = || format!("cannot read the apk database {}", printable(&path));
    let db = read(root, &path).with_context(cannot)?;
    // Each path that the database can know the file by: a merged /usr has two.
    // The CA bundle is not in `files`, because Debian's has no owner. Alpine's has one.
    let by_convention = conventions.iter().map(|(_, image)| {
        let inside = image.strip_prefix("/").unwrap_or(image);
        (root.join(inside), image)
    });
    let files = files.iter().map(|(host, image)| (host.clone(), image));
    let known: Vec<(PathBuf, Option<PathBuf>, &Path)> = files
        .chain(by_convention)
        .filter_map(|(host, image)| {
            let host = host.as_path();
            let host = in_db(root, host)?;
            let short = host.to_str().and_then(|full| {
                let short = format!("/{}", full.strip_prefix("/usr/")?);
                same_file(root, &short, full).then(|| PathBuf::from(short))
            });
            Some((host, short, image.as_path()))
        })
        .collect();
    let bytes = |path: &'_ PathBuf| path.as_os_str().as_bytes().to_vec();
    let asked: Vec<Vec<u8>> = known
        .iter()
        .flat_map(|(host, short, _)| std::iter::once(host).chain(short))
        .map(bytes)
        .collect();
    let asked: Vec<&[u8]> = asked.iter().map(Vec::as_slice).collect();
    let named: Vec<&str> = conventions.iter().map(|(package, _)| *package).collect();
    let found = parse_installed(&db, &asked, &named).with_context(cannot)?;

    let owned: HashSet<&[u8]> = found
        .iter()
        .flat_map(|package| package.files.iter().copied())
        .collect();
    // As for dpkg, the short path counts only if no package has the file under its own.
    let places: Vec<(&[u8], &Path)> = known
        .iter()
        .filter_map(|(host, short, image)| {
            let mut paths = std::iter::once(host).chain(short);
            let path = paths.find(|path| owned.contains(path.as_os_str().as_bytes()))?;
            Some((path.as_os_str().as_bytes(), *image))
        })
        .collect();
    let mut packages = Vec::new();
    let mut records = Vec::new();
    for package in &found {
        let own = places
            .iter()
            .filter(|(path, _)| package.files.iter().any(|file| file == path))
            .map(|(_, image)| *image);
        // `ca-certificates-bundle` owns Alpine's bundle, so the convention is for a root without it.
        let by_name = conventions
            .iter()
            .filter(|(name, image)| {
                *name == package.name && !places.iter().any(|(_, owned)| owned == image)
            })
            .map(|(_, image)| image.as_path());
        let mut files: Vec<String> = own
            .chain(by_name)
            .map(|image| image.to_string_lossy().into_owned())
            .collect();
        if files.is_empty() {
            continue;
        }
        files.sort();
        files.dedup();
        records.extend_from_slice(package.record);
        records.push(b'\n');
        packages.push(Package {
            name: package.name.to_string(),
            version: package.version.to_string(),
            arch: package.arch.to_string(),
            source: package.origin.unwrap_or(package.name).to_string(),
            kind: "apk",
            files,
        });
    }
    packages.sort_by(|a, b| (&a.name, &a.arch).cmp(&(&b.name, &b.arch)));
    Ok(Owners {
        packages,
        records: Records::Apk(records),
        ..Owners::default()
    })
}

fn record_dirs(rootfs: &Path) -> [PathBuf; 2] {
    ["lib/apk/db", "usr/lib/apk/db"].map(|dir| rootfs.join(dir))
}

/// Whether a link at `at` in the image would take the place of the record of an apk database under
/// `root`. One on the way to the first place does not while the second is free: a merged /usr has it.
pub(crate) fn blocks_record(rootfs: &Path, root: &Path, at: &Path) -> bool {
    if !has_database(root) {
        return false;
    }
    let at = rootfs.join(at.strip_prefix("/").unwrap_or(at));
    let dirs = record_dirs(rootfs);
    let free = |dir: &PathBuf| !dir.starts_with(&at) && super::dirs_free(rootfs, dir).is_ok();
    dirs.iter().any(|dir| at.starts_with(dir))
        || dirs.iter().any(|dir| dir.starts_with(&at)) && !dirs.iter().any(free)
}

/// Where the record goes under `rootfs`. Scanners read both places.
pub(super) fn record_path(rootfs: &Path) -> Result<PathBuf> {
    let [lib, usr] = record_dirs(rootfs);
    let dir = match super::dirs_free(rootfs, &lib) {
        Err(_) if super::dirs_free(rootfs, &usr).is_ok() => usr,
        free => free.map(|()| lib)?,
    };
    Ok(dir.join("installed"))
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    // The form of Alpine 3.25, shortened.
    const DB: &str = "C:Q1VPLhJlEs16glt3PVwsn8AmZb1OI=\nP:musl\nV:1.2.6-r7\nA:x86_64\nS:415472\n\
        T:the musl c library (libc) implementation\nU:\no:musl\nm:S\u{f6}ren <s@example.invalid>\n\
        p:so:libc.musl-x86_64.so.1=1\nF:lib\nR:ld-musl-x86_64.so.1\na:0:0:755\nZ:Q1tmzMaXv=\n\
        R:libc.musl-x86_64.so.1\na:0:0:777\n\n\
        P:libssl3\nV:3.5.1-r0\nA:x86_64\no:openssl\nF:\nM:0:0:755\nR:top\nF:usr\nF:usr/lib\n\
        R:libssl.so.3\n\n\
        P:.build-deps\nV:20270101.000000\n\n";

    fn parse<'a>(db: &'a str, asked: &[&'a str], named: &[&str]) -> Result<Vec<Installed<'a>>> {
        let asked: Vec<&[u8]> = asked.iter().map(|path| path.as_bytes()).collect();
        parse_installed(db.as_bytes(), &asked, named)
    }

    #[test]
    fn the_owners_of_the_asked_files_are_read() {
        let asked = [
            "/lib/ld-musl-x86_64.so.1",
            "/top",
            "/usr/lib/libssl.so.3",
            "/usr/lib/ld-musl-x86_64.so.1",
            "/libssl.so.3",
        ];
        let found = parse(DB, &asked, &[".build-deps"]).unwrap();
        let [musl, ssl, deps] = &found[..] else {
            panic!("{found:?}");
        };
        assert_eq!(
            (musl.name, musl.version, musl.arch, musl.origin),
            ("musl", "1.2.6-r7", "x86_64", Some("musl"))
        );
        assert_eq!(musl.files, [&b"/lib/ld-musl-x86_64.so.1"[..]]);
        let record = std::str::from_utf8(musl.record).unwrap();
        assert!(record.starts_with("C:Q1VPLh"), "{record}");
        assert!(
            record.ends_with("p:so:libc.musl-x86_64.so.1=1\n"),
            "{record}"
        );
        assert_eq!(ssl.origin, Some("openssl"));
        assert_eq!(ssl.files, [&b"/top"[..], b"/usr/lib/libssl.so.3"]);
        // It has no architecture, source and files.
        assert_eq!((deps.arch, deps.origin, deps.files.len()), ("", None, 0));
        assert_eq!(deps.record, b"P:.build-deps\nV:20270101.000000\n");
        assert_eq!(parse(DB, &["/lib"], &[]).unwrap(), []);
    }

    // So a small database cannot make a large answer, or a slow one.
    #[test]
    fn a_repeated_file_counts_once() {
        let asked = ["/lib/a", "/lib/b"];
        let twice = "P:x\nV:1\nF:lib\nR:b\nR:a\nR:a\nF:usr\nR:a\nF:lib\nR:a\nR:b\n\n";
        let found = parse(twice, &asked, &[]).unwrap();
        assert_eq!(found[0].files, [&b"/lib/a"[..], b"/lib/b"]);
        // Read for each file, this directory would take minutes.
        let (dir, files) = ("d".repeat(MAX_LINE - 2), "R:a\n".repeat(200_000));
        let db = format!("P:x\nV:1\nF:{dir}\n{files}\n");
        assert_eq!(parse(&db, &asked, &[]).unwrap(), []);
    }

    #[test]
    fn one_file_has_a_bounded_number_of_owners() {
        let owners = |n: usize| -> String {
            let package = |i| format!("P:p{i}\nV:1\nF:lib\nR:a\n\n");
            (0..n).map(package).collect()
        };
        let found = parse(&owners(MAX_OWNERS), &["/lib/a"], &[]).map(|found| found.len());
        assert_eq!(found.unwrap(), MAX_OWNERS);
        let too_many = owners(MAX_OWNERS + 1);
        assert_eq!(parse(&too_many, &["/lib/b"], &[]).unwrap(), []);
        let err = parse(&too_many, &["/lib/a"], &[]).unwrap_err().to_string();
        assert_eq!(
            err,
            "the package at line 321 is one of more than 64 that own the same file"
        );
    }

    // A cut or damaged database must never read as "no package owns it".
    #[test]
    fn a_damaged_database_is_an_error_that_names_the_line() {
        let long = format!("P:a\nV:1\nD:{}\n", "x".repeat(MAX_LINE));
        for (db, why) in [
            ("", "it holds no package"),
            ("\n\n", "it holds no package"),
            ("P:a\nV:1", "it ends in the middle of a line"),
            ("P:a\nV:1\n\nno field\n", "line 4 is no field"),
            ("P:a\nV:1\n1:x\n", "line 3 is no field"),
            ("\0\0\n", "line 1 is no field"),
            (
                "P:a\nV:1\nR:x\n",
                "line 3 names a file before its directory",
            ),
            (
                "P:a\nV:1\nF:lib\nR:a/b\n",
                "line 4 has a value that apk does not write",
            ),
            ("P:a\nV:1\nP:b\n", "line 3 is not where apk writes it"),
            ("P:a\nV:1\nF:x\nA:b\n", "line 4 is not where apk writes it"),
            ("P:a b\nV:1\n", "line 1 has a value that apk does not write"),
            ("P:a\nV:1\r\n", "line 2 has a value that apk does not write"),
            (
                "\nP:a\n\n",
                "the package at line 2 has no name or no version",
            ),
            (
                "P:\nV:1\n\n",
                "the package at line 1 has no name or no version",
            ),
            (
                "P:a\nV:1\n\nP:b\nV:1\n\nP:a\nV:2\n\n",
                "the package at line 7 has the name of an earlier one",
            ),
            (&long, "line 3 is longer than 1 MiB"),
        ] {
            let err = parse(db, &[], &[]).unwrap_err();
            assert_eq!(err.to_string(), why, "{:?}", db.get(..40));
        }
    }

    fn root_with(db: &[u8]) -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir_all(root.join("usr/lib")).unwrap();
        symlink("usr/lib", root.join("lib")).unwrap();
        std::fs::create_dir_all(root.join("lib/apk/db")).unwrap();
        std::fs::write(root.join(INSTALLED), db).unwrap();
        (tmp, root)
    }

    #[test]
    fn a_merged_root_knows_a_file_by_both_paths() {
        let db = "P:old\nV:1\nA:x\nF:lib\nR:libold.so\nR:libboth.so\n\n\
                  P:new\nV:2\nA:x\no:src\nF:usr/lib\nR:libboth.so\nR:libnew.so\n\n\
                  P:also\nV:3\nF:usr/lib\nR:libnew.so\n\n";
        let (_tmp, root) = root_with(db.as_bytes());
        let mut files = Vec::new();
        for name in ["libold.so", "libboth.so", "libnew.so", "libown.so"] {
            let host = root.join("usr/lib").join(name);
            std::fs::write(&host, "x").unwrap();
            files.push((host, Path::new("/image").join(name)));
        }
        // From outside the root, at a path that the database has.
        files.push(("/usr/lib/libnew.so".into(), "/image/host".into()));
        let owners = owners(&root, &files, &[]).unwrap();
        let named: Vec<_> = owners
            .packages
            .iter()
            .map(|p| (&*p.name, &*p.source, p.kind, p.files.join(" ")))
            .collect();
        assert_eq!(
            named,
            [
                ("also", "also", "apk", "/image/libnew.so".to_string()),
                (
                    "new",
                    "src",
                    "apk",
                    "/image/libboth.so /image/libnew.so".into()
                ),
                ("old", "old", "apk", "/image/libold.so".into()),
            ]
        );
        let Records::Apk(records) = &owners.records else {
            panic!("{owners:?}");
        };
        assert_eq!(
            std::str::from_utf8(records).unwrap(),
            "P:old\nV:1\nA:x\n\nP:new\nV:2\nA:x\no:src\n\nP:also\nV:3\n\n"
        );
    }

    #[test]
    fn the_ca_bundle_is_credited_by_name_only_without_an_owner() {
        let image = PathBuf::from("/etc/ssl/certs/ca-certificates.crt");
        let named = |db: &str| {
            let (_tmp, root) = root_with(db.as_bytes());
            let owners = owners(&root, &[], &[("ca-certificates", image.clone())]).unwrap();
            let names = owners.packages.into_iter().map(|p| p.name);
            names.collect::<Vec<_>>()
        };
        let tool = "P:ca-certificates\nV:1\n\n";
        assert_eq!(named(tool), ["ca-certificates"]);
        let owner = "P:ca-certificates-bundle\nV:1\nF:etc/ssl/certs\nR:ca-certificates.crt\n\n";
        assert_eq!(named(&format!("{tool}{owner}")), ["ca-certificates-bundle"]);
        assert_eq!(named("P:x\nV:1\n\n"), [""; 0]);
    }

    #[test]
    fn only_a_regular_file_of_a_sane_size_in_the_root_is_read() {
        let (_tmp, root) = root_with(b"");
        let db = root.join("usr/lib/apk/db/installed");
        let why = || {
            assert!(has_database(&root));
            let err = owners(&root, &[], &[]).unwrap_err();
            let start = format!(
                "cannot read the apk database {}/lib/apk/db/installed: ",
                root.display()
            );
            let err = format!("{err:#}");
            err.strip_prefix(&start).expect(&err).to_string()
        };
        assert_eq!(why(), "it holds no package");
        let file = std::fs::File::create(&db).unwrap();
        file.set_len(MAX_BYTES + 1).unwrap();
        assert_eq!(why(), "it is larger than 64 MiB");
        std::fs::remove_file(&db).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &db,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR,
            0,
        )
        .unwrap();
        assert_eq!(why(), "it is not a regular file");
        // A link out of the root leads to nothing in it.
        std::fs::remove_file(&db).unwrap();
        symlink("/etc/passwd", &db).unwrap();
        assert!(!has_database(&root));
    }

    #[test]
    fn the_record_goes_where_no_link_is_on_the_way() {
        let tmp = tempfile::tempdir().unwrap();
        let image = tmp.path();
        let at = || record_path(image).map(|path| path.strip_prefix(image).unwrap().to_path_buf());
        assert_eq!(at().unwrap(), Path::new("lib/apk/db/installed"));
        symlink("usr/lib", image.join("lib")).unwrap();
        assert_eq!(at().unwrap(), Path::new("usr/lib/apk/db/installed"));
        std::fs::create_dir_all(image.join("usr/lib")).unwrap();
        std::fs::write(image.join("usr/lib/apk"), "x").unwrap();
        let err = at().unwrap_err().to_string();
        assert!(err.contains("/lib is a symlink in the image"), "{err}");
    }
}
