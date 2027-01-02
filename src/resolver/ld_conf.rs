//! The library folders that the `/etc/ld.so.conf` of a root names, for the walk by glibc's rules. glibc's
//! loader knows them only through `ld.so.cache`, so the reference is how ldconfig reads the file. The root
//! is untrusted: each file and folder is opened inside it, and all that is read has a limit. What cannot be
//! read gives a warning, and the walk goes on without it.

use super::{canonical_by, is_host, open_dir, open_in, root_option, Way, PATH_MAX};
use crate::display::{escape_for_display, printable};
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::io::{ErrorKind, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

const CONF: &str = "/etc/ld.so.conf";

// A normal root has a handful of files and folders, and some thousand libraries.
const BYTES_MAX: u64 = 1 << 20;
const FILES_MAX: usize = 1000;
// Each one that another includes takes more of the stack.
const NESTED_MAX: usize = 100;
const PATTERNS_MAX: usize = 1000;
const FOLDERS_MAX: usize = 1000;
// The names that the patterns look at, and those in the library folders.
const LISTED_MAX: usize = 10_000;
const LIBRARIES_MAX: usize = 200_000;
// The parts of all paths, as `Way` counts them. A line costs about 10, but each of 40 links can add
// 2,000.
const PARTS_MAX: usize = 100_000;
// Past it, a folder gets its real path.
const WAY_MAX: usize = 1000;
const WARNINGS_MAX: usize = 10;

/// What one line of an `ld.so.conf` file asks ldconfig for.
#[derive(Debug, PartialEq, Eq)]
pub enum LdConfLine<'a> {
    /// A folder, as written. It can be relative, or end in the `=TYPE` of an older glibc.
    Folder(&'a [u8]),
    /// The patterns of an `include`.
    Include(Vec<&'a [u8]>),
}

/// The lines of an `ld.so.conf` file that name something, as ldconfig reads them. The bytes are not
/// trusted: any input gives lines, never a panic.
pub fn parse_ld_conf(bytes: &[u8]) -> impl Iterator<Item = LdConfLine<'_>> {
    bytes.split(|&b| b == b'\n').filter_map(|line| {
        let end = line.iter().position(|b| matches!(b, b'#' | 0));
        let line = &line[..end.unwrap_or(line.len())];
        let start = line.iter().position(|&b| !is_space(b))?;
        let line = &line[start..];
        let is_blank = |b: &u8| matches!(b, b' ' | b'\t');
        if let Some(patterns) = line.strip_prefix(b"include") {
            if patterns.first().is_some_and(is_blank) {
                let patterns = patterns.split(is_blank).filter(|p| !p.is_empty());
                return Some(LdConfLine::Include(patterns.collect()));
            }
        }
        // A setting of an older glibc, which names no folder.
        let is_hwcap = line.len() > 5 && line[..5].eq_ignore_ascii_case(b"hwcap");
        if is_hwcap && is_blank(&line[5]) {
            return None;
        }
        Some(LdConfLine::Folder(trim_end(line)))
    })
}

// C's `isspace`, which has the vertical tab too.
fn is_space(b: u8) -> bool {
    b.is_ascii_whitespace() || b == 0x0b
}

fn trim_end(mut text: &[u8]) -> &[u8] {
    while let Some((_, rest)) = text.split_last().filter(|(b, _)| is_space(**b)) {
        text = rest;
    }
    text
}

// One part of a path in a pattern, by the rules of glibc's `fnmatch` in the C locale.
enum Token {
    Byte(u8),
    One,
    Any,
    Set(Box<[bool; 256]>),
}

// A class such as `[[:digit:]]`.
struct Unsupported;

fn tokens(mut part: &[u8]) -> Result<Vec<Token>, Unsupported> {
    let mut tokens = Vec::new();
    while let Some((&first, rest)) = part.split_first() {
        part = rest;
        tokens.push(match first {
            b'?' => Token::One,
            b'*' => Token::Any,
            b'[' => match set(rest)? {
                Some((set, rest)) => {
                    part = rest;
                    Token::Set(set)
                }
                // With no end, it is the byte itself.
                None => Token::Byte(b'['),
            },
            b'\\' if !rest.is_empty() => {
                part = &rest[1..];
                Token::Byte(rest[0])
            }
            byte => Token::Byte(byte),
        });
    }
    Ok(tokens)
}

type Set<'a> = (Box<[bool; 256]>, &'a [u8]);

// The set after a `[`, and what follows it. `None` for one that does not end.
fn set(text: &[u8]) -> Result<Option<Set<'_>>, Unsupported> {
    let negates = matches!(text.first(), Some(b'!' | b'^'));
    let mut set = Box::new([negates; 256]);
    let mut at = usize::from(negates);
    let first = at;
    let byte = |at: &mut usize| {
        *at += usize::from(text.get(*at) == Some(&b'\\'));
        let byte = text.get(*at).copied();
        *at += 1;
        byte
    };
    loop {
        match text.get(at..).unwrap_or_default() {
            [] => return Ok(None),
            [b']', rest @ ..] if at > first => return Ok(Some((set, rest))),
            [b'[', b':' | b'.' | b'=', ..] => return Err(Unsupported),
            _ => {}
        }
        let Some(from) = byte(&mut at) else {
            return Ok(None);
        };
        let mut to = from;
        if text.get(at) == Some(&b'-') && text.get(at + 1).is_some_and(|&b| b != b']') {
            at += 1;
            let Some(end) = byte(&mut at) else {
                return Ok(None);
            };
            to = end;
        }
        for b in from..=to {
            set[usize::from(b)] = !negates;
        }
    }
}

fn matches(tokens: &[Token], name: &[u8]) -> bool {
    // glob matches a leading dot only with a dot.
    if name.first() == Some(&b'.') && !matches!(tokens.first(), Some(Token::Byte(b'.'))) {
        return false;
    }
    let (mut t, mut n) = (0, 0);
    // The last `*`, and where the name goes on after it.
    let mut star = None;
    while n < name.len() {
        let fits = match tokens.get(t) {
            Some(Token::Any) => {
                star = Some((t, n));
                t += 1;
                continue;
            }
            Some(Token::One) => true,
            Some(Token::Byte(b)) => *b == name[n],
            Some(Token::Set(set)) => set[usize::from(name[n])],
            None => false,
        };
        if fits {
            (t, n) = (t + 1, n + 1);
        } else if let Some((at, from)) = star {
            star = Some((at, from + 1));
            (t, n) = (at + 1, from + 1);
        } else {
            return false;
        }
    }
    tokens[t..].iter().all(|token| matches!(token, Token::Any))
}

/// The folders that the `/etc/ld.so.conf` of a root names, in order, and the files in them.
#[derive(Clone, Default)]
pub(super) struct LdConf {
    // As the walk looks in them, each once.
    folders: Vec<PathBuf>,
    // The folders that hold each name. ldconfig lists them too.
    names: HashMap<String, Vec<usize>>,
}

impl LdConf {
    /// Read the file of `root`. The host has none: the walk never trusts its loader state.
    pub(super) fn read(root: &Path) -> Self {
        if is_host(root) {
            return Self::default();
        }
        let warnings = Warnings::new(root);
        let mut reader = Reader {
            root,
            warnings: &warnings,
            way: Way::with_limit(PARTS_MAX),
            bytes: BYTES_MAX,
            files: FILES_MAX,
            patterns: PATTERNS_MAX,
            folders: FOLDERS_MAX,
            listed: LISTED_MAX,
            open: Vec::new(),
            read: HashSet::new(),
            real: HashSet::new(),
            found: Vec::new(),
        };
        // Past a limit, those found before it count.
        let _ = reader.file(Path::new(CONF));
        Self::list(&warnings, reader.found, LIBRARIES_MAX)
    }

    // With the names in `folders`, at most `left`.
    fn list(warnings: &Warnings, folders: Vec<PathBuf>, mut left: usize) -> Self {
        let root = warnings.root;
        let mut conf = LdConf {
            folders,
            names: HashMap::new(),
        };
        for (i, folder) in conf.folders.iter().enumerate() {
            let listed = names_in(root, folder, &mut left);
            let Ok(Some(names)) = listed else {
                let shown = printable(&in_image(root, folder));
                let what = format!("{shown}, a folder that {CONF} names,");
                let Err(e) = listed else {
                    let why = format!(
                        "has too many files (more than {LIBRARIES_MAX} in all), and Scratchsmith reads \
                         no more"
                    );
                    warn(root, &what, &why);
                    break;
                };
                warnings.add(&what, &format!("cannot be read ({e})"));
                continue;
            };
            for name in names {
                if let Ok(name) = String::from_utf8(name) {
                    conf.names.entry(name).or_default().push(i);
                }
            }
        }
        conf
    }

    pub(super) fn folders(&self) -> &[PathBuf] {
        &self.folders
    }

    /// The folders that hold one of `names`, in order.
    pub(super) fn with(&self, names: &[&str]) -> impl Iterator<Item = &Path> {
        let found = names.iter().filter_map(|name| self.names.get(*name));
        let mut found: Vec<_> = found.flatten().copied().collect();
        found.sort_unstable();
        found.dedup();
        found.into_iter().map(|i| &*self.folders[i])
    }
}

// The path in the image of `path` under `root`.
pub(super) fn in_image(root: &Path, path: &Path) -> PathBuf {
    Path::new("/").join(path.strip_prefix(root).unwrap_or(path))
}

fn warn(root: &Path, what: &str, why: &str) {
    crate::stderr::once(format_args!(
        "warning: in the root of {}, {what} {why}. So a library that only ld.so.conf leads to can be \
         missing",
        root_option(root)
    ));
}

// The warnings that do not end the read. An untrusted root can have one for each file.
struct Warnings<'a> {
    root: &'a Path,
    left: Cell<usize>,
}

impl<'a> Warnings<'a> {
    fn new(root: &'a Path) -> Self {
        let left = Cell::new(WARNINGS_MAX);
        Self { root, left }
    }

    fn add(&self, what: &str, why: &str) {
        match self.left.get().checked_sub(1) {
            Some(left) => {
                self.left.set(left);
                warn(self.root, what, why);
            }
            None => warn(
                self.root,
                CONF,
                "leads to more that Scratchsmith cannot read, and it does not name the rest",
            ),
        }
    }
}

// The names in `folder`, or `None` if there are more than `left`.
fn names_in(
    root: &Path,
    folder: &Path,
    left: &mut usize,
) -> rustix::io::Result<Option<Vec<Vec<u8>>>> {
    // An empty path does not open, and `..` of the root is the root.
    let up = root.join("..");
    let dir = open_dir(root, if folder == root { &up } else { folder })?;
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::new(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if matches!(name, b"." | b"..") {
            continue;
        }
        let Some(rest) = left.checked_sub(1) else {
            return Ok(None);
        };
        *left = rest;
        names.push(name.to_vec());
    }
    Ok(Some(names))
}

struct Reader<'a> {
    root: &'a Path,
    warnings: &'a Warnings<'a>,
    // What is left of each limit.
    way: Way,
    bytes: u64,
    files: usize,
    patterns: usize,
    folders: usize,
    listed: usize,
    // The files that the one being read was included from.
    open: Vec<FileKey>,
    read: HashSet<FileKey>,
    // The real path of each folder.
    real: HashSet<PathBuf>,
    found: Vec<PathBuf>,
}

// The real folder of a file, which a relative pattern in it starts from, its device and its inode.
type FileKey = (Option<PathBuf>, u64, u64);

// A limit that ends the whole read.
struct Full;

impl Reader<'_> {
    fn host(&self, path: &Path) -> PathBuf {
        self.root.join(path.strip_prefix("/").unwrap_or(path))
    }

    fn full(&self, at: &Path, what: &str) -> Full {
        let why = format!("leads to more than {what}, and Scratchsmith reads no more");
        warn(self.root, &printable(at), &why);
        Full
    }

    // The real path of `path` for the file `from`. An open of a path that this walked costs no more.
    fn real(&mut self, from: &Path, path: &Path) -> Result<Option<PathBuf>, Full> {
        let real = canonical_by(self.root, path, &mut self.way);
        if self.way.is_spent() {
            return Err(self.full(from, &format!("{PARTS_MAX} parts of paths")));
        }
        Ok(real)
    }

    // `path` is as the image names it.
    fn file(&mut self, path: &Path) -> Result<(), Full> {
        let host = self.host(path);
        self.real(path, &host)?;
        let folder = match host.parent() {
            Some(dir) => self.real(path, dir)?,
            None => None,
        };
        let warnings = self.warnings;
        let fails = |why: &str| warnings.add(&printable(path), why);
        let opened = open_in(self.root, &host, true);
        let opened = opened.and_then(|file| Ok((file.metadata()?, file)));
        let (meta, mut file) = match opened {
            Ok((meta, _)) if meta.is_dir() => return Ok(()),
            Ok((meta, file)) if meta.is_file() => (meta, file),
            Ok(_) => {
                fails("is no regular file");
                return Ok(());
            }
            Err(e) if is_absent(e.kind()) => return Ok(()),
            Err(e) => {
                fails(&format!("cannot be read ({e})"));
                return Ok(());
            }
        };
        let key = (folder, meta.dev(), meta.ino());
        if self.open.contains(&key) {
            fails("includes itself");
            return Ok(());
        }
        if !self.read.insert(key.clone()) {
            return Ok(());
        }
        let mut text = Vec::new();
        let read = (&mut file).take(self.bytes + 1).read_to_end(&mut text);
        if let Err(e) = read {
            fails(&format!("cannot be read ({e})"));
            return Ok(());
        }
        let Some(bytes) = self.bytes.checked_sub(text.len() as u64) else {
            return Err(self.full(path, "1 MiB of text"));
        };
        self.bytes = bytes;
        self.open.push(key);
        if self.open.len() > NESTED_MAX {
            return Err(self.full(path, &format!("{NESTED_MAX} files inside each other")));
        }
        for line in parse_ld_conf(&text) {
            match line {
                LdConfLine::Folder(folder) => self.folder(path, folder)?,
                LdConfLine::Include(patterns) => {
                    for pattern in patterns {
                        for included in self.included(path, pattern)? {
                            // Also one that is no file, or was read before.
                            let Some(files) = self.files.checked_sub(1) else {
                                return Err(self.full(path, &format!("{FILES_MAX} files")));
                            };
                            self.files = files;
                            self.file(&included)?;
                        }
                    }
                }
            }
        }
        self.open.pop();
        Ok(())
    }

    fn folder(&mut self, from: &Path, text: &[u8]) -> Result<(), Full> {
        // ldconfig reads a relative one from its working directory, which cannot be known.
        if !text.starts_with(b"/") || text.len() >= PATH_MAX {
            return Ok(());
        }
        let Some(folders) = self.folders.checked_sub(1) else {
            return Err(self.full(from, &format!("{FOLDERS_MAX} folders")));
        };
        self.folders = folders;
        // glibc took a `=TYPE` off up to 2.36. Since 2.37 it is a part of the name.
        let named = text.iter().position(|&b| b == b'=');
        let named = named.map(|end| trim_end(&text[..end]));
        for text in [Some(text), named].into_iter().flatten() {
            let path = Path::new(OsStr::from_bytes(text));
            let host = self.host(path);
            // Also for `/`, which ldconfig skips.
            let before = self.way.left;
            let real = self.real(from, &host)?.filter(|real| real.is_dir());
            let Some(real) = real.filter(|_| host != self.root) else {
                continue;
            };
            if self.real.insert(real.clone()) {
                // Without the links, a `..` leads to another folder. And each search there takes the same way.
                let climbs = host.components().any(|part| part == Component::ParentDir);
                let is_long = before > self.way.left.map(|left| left + WAY_MAX);
                self.found.push(if climbs || is_long { real } else { host });
            }
            break;
        }
        Ok(())
    }

    // The paths that `pattern` in the file `from` gives, in the order of glob.
    fn included(&mut self, from: &Path, pattern: &[u8]) -> Result<Vec<PathBuf>, Full> {
        let Some(patterns) = self.patterns.checked_sub(1) else {
            return Err(self.full(from, &format!("{PATTERNS_MAX} include patterns")));
        };
        self.patterns = patterns;
        let parts = pattern.split(|&b| b == b'/').filter(|p| !p.is_empty());
        // No name is longer. The lengths come first, because many `[` with no end take `tokens` quadratic time.
        let parts = parts.map(|part| (part.len() <= 255).then(|| tokens(part).ok()).flatten());
        let parts = (pattern.len() < PATH_MAX).then(|| parts.collect::<Option<Vec<_>>>());
        let Some(parts) = parts.flatten() else {
            let shown = String::from_utf8_lossy(pattern);
            let shown = escape_for_display(&shown[..shown.floor_char_boundary(200)]);
            let why = format!("has an include pattern that Scratchsmith cannot read (`{shown}`)");
            self.warnings.add(&printable(from), &why);
            return Ok(Vec::new());
        };
        let start = if pattern.starts_with(b"/") {
            Path::new("/")
        } else {
            from.parent().unwrap_or(Path::new("/"))
        };
        let mut paths = vec![start.to_path_buf()];
        for part in parts {
            let literal = part.iter().map(|token| match token {
                Token::Byte(b) => Some(*b),
                _ => None,
            });
            if let Some(name) = literal.collect::<Option<Vec<u8>>>() {
                for path in &mut paths {
                    path.push(OsStr::from_bytes(&name));
                }
                continue;
            }
            let mut found = Vec::new();
            for path in &paths {
                let host = self.host(path);
                self.real(from, &host)?;
                let names = match names_in(self.root, &host, &mut self.listed) {
                    Ok(Some(names)) => names,
                    Ok(None) => {
                        return Err(self.full(from, &format!("{LISTED_MAX} names for its patterns")))
                    }
                    Err(e) if is_absent(std::io::Error::from(e).kind()) => continue,
                    Err(e) => {
                        let why = format!("cannot be read ({e})");
                        self.warnings.add(&printable(path), &why);
                        continue;
                    }
                };
                let names = names.iter().filter(|name| matches(&part, name));
                found.extend(names.map(|name| path.join(OsStr::from_bytes(name))));
            }
            paths = found;
        }
        paths.sort_unstable_by(|a, b| a.as_os_str().cmp(b.as_os_str()));
        Ok(paths)
    }
}

fn is_absent(kind: ErrorKind) -> bool {
    matches!(kind, ErrorKind::NotFound | ErrorKind::NotADirectory)
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use crate::resolver::tests::PARTS;
    use std::fs;
    use std::os::unix::fs::symlink;

    // A root with these files, and the folders `/d/a` to `/d/e`.
    struct Tree(tempfile::TempDir, PathBuf);

    impl Tree {
        fn new(files: &[(&str, &str)]) -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let root = fs::canonicalize(tmp.path()).unwrap().join("root");
            for dir in ["etc/c", "d/a", "d/b", "d/c", "d/d", "d/e"] {
                fs::create_dir_all(root.join(dir)).unwrap();
            }
            let tree = Self(tmp, root);
            for (at, text) in files {
                fs::write(tree.at(at), text).unwrap();
            }
            tree
        }

        fn at(&self, path: &str) -> PathBuf {
            self.1.join(path.trim_start_matches('/'))
        }

        // The folders, as the image names them, and the warnings.
        fn read(&self) -> (Vec<String>, Vec<String>) {
            crate::stderr::new_run();
            let conf = LdConf::read(&self.1);
            let folders = conf.folders().iter().map(|dir| in_image(&self.1, dir));
            let folders = folders.map(|dir| dir.to_str().unwrap().to_owned());
            (folders.collect(), crate::stderr::said())
        }

        fn warns(&self, folders: &[&str], start: &str) {
            let (found, said) = self.read();
            assert_eq!(found, folders);
            let root = self.1.display();
            let end = "So a library that only ld.so.conf leads to can be missing";
            let want = format!("warning: in the root of --sysroot {root}, {start}. {end}");
            assert_eq!(said, [want]);
        }
    }

    #[test]
    fn a_warning_names_the_image_of_the_root() {
        let tree = Tree::new(&[("/etc/ld.so.conf", "include /etc/ld.so.conf\n/d/a\n")]);
        let _held = crate::resolver::hold_root(&tree.1, Some("img@sha256:0"));
        let want = "warning: in the root of --sysroot-image img@sha256:0, /etc/ld.so.conf includes itself. \
                    So a library that only ld.so.conf leads to can be missing";
        assert_eq!(
            tree.read(),
            (vec!["/d/a".to_owned()], vec![want.to_owned()])
        );
    }

    // What ldconfig of glibc 2.17 to 2.41 reads, but for a `=TYPE`, which it takes off only up to 2.36.
    #[test]
    fn the_lines_are_those_of_ldconfig() {
        use LdConfLine::{Folder, Include};
        for (line, want) in [
            ("", None),
            (" \t\x0b\x0c", None),
            ("# /d/a", None),
            ("\t/d/a # b", Some(Folder(b"/d/a"))),
            ("\x0b/d/a \t\r", Some(Folder(b"/d/a"))),
            ("/d/a\0/d/b", Some(Folder(b"/d/a"))),
            ("/d/a /d/b", Some(Folder(b"/d/a /d/b"))),
            ("/d/a:/d/b,c", Some(Folder(b"/d/a:/d/b,c"))),
            ("include a\t b # c", Some(Include(vec![b"a", b"b"]))),
            ("include\ta\r", Some(Include(vec![b"a\r"]))),
            ("include ", Some(Include(vec![]))),
            ("include", Some(Folder(b"include"))),
            ("INCLUDE a", Some(Folder(b"INCLUDE a"))),
            ("hwcap 1 a", None),
            ("HwCap\ta", None),
            ("hwcap", Some(Folder(b"hwcap"))),
        ] {
            let found: Vec<_> = parse_ld_conf(line.as_bytes()).collect();
            assert_eq!(found, Vec::from_iter(want), "{line:?}");
        }
        let found: Vec<_> = parse_ld_conf(b"/d/b\n\n/d/a").collect();
        assert_eq!(found, [Folder(b"/d/b"), Folder(b"/d/a")]);
    }

    #[test]
    fn a_pattern_matches_as_in_glob() {
        for (pattern, name, want) in [
            ("*.conf", "a.conf", true),
            ("*.conf", "a.conf.b", false),
            ("*.conf", ".a.conf", false),
            ("?a", ".a", false),
            ("[.]a", ".a", false),
            (".*", ".a", true),
            ("*a*b", "xaxbab", true),
            ("*a*b", "xaxba", false),
            ("**", "a", true),
            ("x[1-3]", "x2", true),
            ("x[3-1]", "x2", false),
            ("x[!1-3]", "x2", false),
            ("x[^1-3]", "x4", true),
            ("x[]a]", "x]", true),
            ("x[a-]", "x-", true),
            ("x[\\]]", "x]", true),
            ("x[1", "x[1", true),
            ("x[", "x[", true),
            ("x[a-", "x[a-", true),
            ("x[a\\", "x[a", false),
            ("\\*", "*", true),
            ("\\*", "a", false),
            ("a\\", "a\\", true),
        ] {
            let tokens = tokens(pattern.as_bytes()).ok().unwrap();
            assert_eq!(matches(&tokens, name.as_bytes()), want, "{pattern} {name}");
        }
        assert!(tokens(b"[[:digit:]]").is_err());
    }

    #[test]
    fn the_folders_come_in_the_order_of_the_files() {
        let tree = Tree::new(&[
            (
                CONF,
                "include c/*.conf\n/d/e/\n/d/./a\nd/b\n/d/none\n/etc/passwd\n//\n/d/../d/b=libc6\n\
                 include none.conf\n/d/link\n",
            ),
            ("/etc/passwd", ""),
            ("/etc/c/2.conf", "/d/c"),
            (
                "/etc/c/1.conf",
                "include ../../etc/?/x[1].cnf\n/d/d\n/d/c\n",
            ),
            ("/etc/c/x1.cnf", "/d/a"),
            ("/etc/c/.0.conf", "/d/b"),
        ]);
        symlink("/d/b", tree.at("/d/link")).unwrap();
        fs::create_dir(tree.at("/etc/c/3.conf")).unwrap();
        let want = ["/d/a", "/d/d", "/d/c", "/d/e", "/d/b"];
        assert_eq!(tree.read(), (want.map(str::to_owned).into(), vec![]));
        // The name of a folder can hold a `=`.
        fs::create_dir(tree.at("/d/a=b")).unwrap();
        fs::write(tree.at(CONF), "/d/a=b\n").unwrap();
        assert_eq!(tree.read(), (vec!["/d/a=b".to_owned()], vec![]));
        fs::remove_file(tree.at(CONF)).unwrap();
        assert_eq!(tree.read(), (vec![], vec![]));
    }

    #[test]
    fn only_the_root_is_read() {
        let tree = Tree::new(&[(CONF, "include /etc/c/*\n/d/out\n/../d/a\n")]);
        let outside = tree.0.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("x.conf"), "/d/b").unwrap();
        // Each leads to the file or the folder only on the host.
        symlink(outside.join("x.conf"), tree.at("/etc/c/1")).unwrap();
        symlink("../../../outside/x.conf", tree.at("/etc/c/2")).unwrap();
        symlink(&outside, tree.at("/d/out")).unwrap();
        assert_eq!(tree.read(), (vec!["/d/a".to_owned()], vec![]));
        assert_eq!(LdConf::read(Path::new("/")).folders().len(), 0);
    }

    #[test]
    fn what_cannot_be_read_warns_and_the_rest_counts() {
        let tree = Tree::new(&[(CONF, "/d/a\ninclude c/*\n/d/b\n"), ("/etc/c/x", "")]);
        let x = tree.at("/etc/c/x");
        let both = ["/d/a", "/d/b"];
        // An open that waits for a writer would hang.
        fs::remove_file(&x).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &x,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RWXU,
            0,
        )
        .unwrap();
        tree.warns(&both, "/etc/c/x is no regular file");
        fs::remove_file(&x).unwrap();
        fs::write(&x, "include ../ld.so.conf\n/d/c\n").unwrap();
        tree.warns(
            &["/d/a", "/d/c", "/d/b"],
            "/etc/c/../ld.so.conf includes itself",
        );
        fs::remove_file(&x).unwrap();
        symlink("x", &x).unwrap();
        let (found, said) = tree.read();
        assert_eq!(found, both);
        assert!(
            said[0].contains("/root, /etc/c/x cannot be read ("),
            "{said:?}"
        );
        fs::remove_file(&x).unwrap();
        fs::write(
            tree.at(CONF),
            "/d/a\ninclude c/[[:digit:]] c/\x1b[[.a.]]\n/d/b",
        )
        .unwrap();
        let (found, said) = tree.read();
        assert_eq!((found.len(), said.len()), (2, 2), "{said:?}");
        let why =
            "/root, /etc/ld.so.conf has an include pattern that Scratchsmith cannot read (`c/";
        assert!(said.iter().all(|line| line.contains(why)), "{said:?}");
        assert!(!said.concat().contains('\x1b'), "{said:?}");
        // Read before its length is checked, each of these would take minutes.
        for sep in ["", "/"] {
            let text = format!("/d/a\ninclude {sep}{}\n/d/b\n", "[".repeat(1_000_000));
            fs::write(tree.at(CONF), text).unwrap();
            let (found, said) = tree.read();
            assert_eq!((found.len(), said.len()), (2, 1), "{said:?}");
            assert!(said[0].contains(why.trim_end_matches("c/")), "{said:?}");
        }
    }

    #[test]
    fn each_limit_ends_the_read_with_one_warning() {
        let more =
            |what: &str| format!("leads to more than {what}, and Scratchsmith reads no more");
        let conf = |text: &str| Tree::new(&[(CONF, text)]);
        let limit = usize::try_from(BYTES_MAX).unwrap();
        let full = "/d/a\n".to_owned() + &"#".repeat(limit - 5);
        assert_eq!(conf(&full).read(), (vec!["/d/a".to_owned()], vec![]));
        let warns = |tree: &Tree, folders: &[&str], at: &str, what: &str| {
            tree.warns(folders, &format!("{at} {}", more(what)));
        };
        warns(&conf(&(full + "#")), &[], CONF, "1 MiB of text");
        let lines = "/d/a\n".repeat(FOLDERS_MAX);
        assert_eq!(conf(&lines).read().1, [""; 0]);
        warns(&conf(&(lines + "/d/b")), &["/d/a"], CONF, "1000 folders");
        let lines = "/d/a\n".to_owned() + &"include none\n".repeat(PATTERNS_MAX);
        assert_eq!(conf(&lines).read().1, [""; 0]);
        warns(
            &conf(&(lines + "include x")),
            &["/d/a"],
            CONF,
            "1000 include patterns",
        );
        let tree = conf("include c/*\n");
        for i in 1..=FILES_MAX {
            fs::write(tree.at(&format!("/etc/c/{i:04}")), "/d/a").unwrap();
        }
        // An ordinary large root is far from the limit of the parts.
        PARTS.set(0);
        assert_eq!(tree.read(), (vec!["/d/a".to_owned()], vec![]));
        assert!(PARTS.get() < PARTS_MAX / 10, "{}", PARTS.get());
        fs::write(tree.at("/etc/c/1001"), "/d/b").unwrap();
        warns(&tree, &["/d/a"], CONF, "1000 files");
        // A file counts each time.
        for i in 501..=1001 {
            fs::remove_file(tree.at(&format!("/etc/c/{i:04}"))).unwrap();
        }
        fs::write(tree.at(CONF), "include c/* c/*\ninclude c/0001\n/d/b").unwrap();
        warns(&tree, &["/d/a"], CONF, "1000 files");
        let tree = conf("include c/*\n");
        for i in 0..100 {
            fs::write(tree.at(&format!("/etc/c/{i}")), "").unwrap();
        }
        // Each pattern looks at all of the folder.
        fs::write(
            tree.at(CONF),
            "/d/a\n".to_owned() + &"include c/x*\n".repeat(101),
        )
        .unwrap();
        warns(&tree, &["/d/a"], CONF, "10000 names for its patterns");
    }

    // TASK-1111. Each of 40 links can lead through 1,000 folders and back, and each line walks them again.
    #[test]
    fn the_walks_of_all_paths_have_one_limit() {
        let tree = Tree::new(&[]);
        fs::create_dir(tree.at("/x")).unwrap();
        let detour = "d/../e/../".repeat(400);
        for i in 0..40 {
            let to = if i == 0 {
                "../d/a".into()
            } else {
                format!("l{}", i - 1)
            };
            let to = format!("../{}x/{to}", detour.replace('e', "x"));
            symlink(to, tree.at(&format!("/x/l{i}"))).unwrap();
        }
        fs::write(tree.at("/d/a/f"), "/d/b\n").unwrap();
        let folders = "/x/l39\n".repeat(FOLDERS_MAX);
        for (text, found) in [
            (folders.as_str(), &["/d/a"][..]),
            ("/d/c\ninclude /x/*/f\n", &["/d/c", "/d/b"]),
            ("/d/c\ninclude /x/*/*\n", &["/d/c"]),
        ] {
            fs::write(tree.at(CONF), text).unwrap();
            PARTS.set(0);
            let (folders, said) = tree.read();
            assert!(PARTS.get() <= PARTS_MAX, "{}", PARTS.get());
            assert_eq!(folders, found, "{text:.20}");
            assert_eq!(said.len(), 1, "{said:?}");
            let why = "leads to more than 100000 parts of paths, and Scratchsmith reads no more.";
            assert!(said[0].contains(why), "{said:?}");
        }
    }

    #[test]
    fn a_long_chain_of_files_ends_the_read() {
        let tree = Tree::new(&[(CONF, "/d/a\ninclude c/1\n")]);
        for i in 1..NESTED_MAX {
            let text = format!("include {}\n/d/b\n", i + 1);
            fs::write(tree.at(&format!("/etc/c/{i}")), text).unwrap();
        }
        assert_eq!(tree.read().1, [""; 0]);
        let last = format!("/etc/c/{NESTED_MAX}");
        fs::write(tree.at(&last), "/d/c").unwrap();
        let why = "leads to more than 100 files inside each other, and Scratchsmith reads no more";
        tree.warns(&["/d/a"], &format!("{last} {why}"));
    }

    #[test]
    fn many_warnings_end_with_one_line() {
        let tree = Tree::new(&[(CONF, "include c/*\n/d/a\n")]);
        for i in 0..WARNINGS_MAX + 5 {
            symlink("loop", tree.at(&format!("/etc/c/{i:02}"))).unwrap();
        }
        symlink("loop", tree.at("/etc/c/loop")).unwrap();
        let (folders, said) = tree.read();
        assert_eq!(folders, ["/d/a"]);
        assert_eq!(said.len(), WARNINGS_MAX + 1, "{said:?}");
        let why = "/etc/ld.so.conf leads to more that Scratchsmith cannot read, and it does not name the rest.";
        assert!(said.iter().any(|line| line.contains(why)), "{said:?}");
    }

    #[test]
    fn too_many_libraries_end_the_read_with_one_warning() {
        let tree = Tree::new(&[("/d/a/x", ""), ("/d/b/x", ""), ("/d/c/x", "")]);
        crate::stderr::new_run();
        let conf = LdConf::list(
            &Warnings::new(&tree.1),
            ["/d/a", "/d/b", "/d/c"].map(|d| tree.at(d)).into(),
            1,
        );
        let found: Vec<_> = conf.with(&["x"]).collect();
        assert_eq!(found, [tree.at("/d/a")]);
        let said = crate::stderr::said();
        assert_eq!(said.len(), 1, "{said:?}");
        let why = "/d/b, a folder that /etc/ld.so.conf names, has too many files (more than 200000 in all), \
                   and Scratchsmith reads no more. ";
        assert!(said[0].contains(why), "{said:?}");
    }

    #[test]
    fn a_name_leads_to_the_folders_that_hold_it() {
        let tree = Tree::new(&[(CONF, "/d/b\n/d/a\n/d/c\n"), ("/d/a/x", ""), ("/d/b/x", "")]);
        fs::write(tree.at("/d/c/y"), "").unwrap();
        let conf = LdConf::read(&tree.1);
        let with = |names: &[&str]| -> Vec<_> { conf.with(names).map(Path::to_path_buf).collect() };
        assert_eq!(with(&["x"]), [tree.at("/d/b"), tree.at("/d/a")]);
        assert_eq!(
            with(&["y", "x"]),
            ["/d/b", "/d/a", "/d/c"].map(|dir| tree.at(dir))
        );
        assert_eq!(with(&["z"]).len(), 0);
        let mut left = 1;
        assert!(names_in(&tree.1, &tree.at("/d/a"), &mut left)
            .unwrap()
            .is_some());
        assert!(names_in(&tree.1, &tree.at("/d/a"), &mut left)
            .unwrap()
            .is_none());
    }
}
