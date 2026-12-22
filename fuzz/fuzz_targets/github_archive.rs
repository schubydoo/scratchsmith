#![no_main]
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use scratchsmith::fetch::github::{extract_member, NamedIn};

// Fuzz the pick of one program out of a release's tar behind `pack github`. The headers are built
// with their checksums, so the fuzzer reaches the checks on the paths, the entry types and the
// extension records, and not only tar's own header check.
#[derive(Arbitrary, Debug)]
struct Input {
    entries: Vec<Entry>,
    wanted: Option<Path>,
    // Bytes to cut off the end.
    cut: u16,
}

#[derive(Arbitrary, Debug)]
struct Entry {
    path: Path,
    kind: Kind,
    // A PAX record before the entry.
    pax: Option<(Key, Vec<u8>)>,
    body: Vec<u8>,
}

#[derive(Arbitrary, Debug, Clone, Copy)]
enum Kind {
    File,
    OldFile,
    Directory,
    Symlink,
    Link,
    Sparse,
    Raw(u8),
}

#[derive(Arbitrary, Debug)]
enum Key {
    Path,
    Size,
    Sparse,
}

// Paths from a few parts, so that two entries often name one file.
#[derive(Arbitrary, Debug, Clone)]
struct Path(Vec<Part>);

#[derive(Arbitrary, Debug, Clone)]
enum Part {
    Bin,
    Tool,
    Dot,
    Up,
    Slash,
    Other(u8),
}

impl Path {
    fn bytes(&self) -> Vec<u8> {
        let mut path = Vec::new();
        for part in self.0.iter().take(20) {
            match part {
                Part::Bin => path.extend(b"bin"),
                Part::Tool => path.extend(b"tool"),
                Part::Dot => path.push(b'.'),
                Part::Up => path.extend(b"../"),
                Part::Slash => path.push(b'/'),
                Part::Other(byte) => path.push(*byte),
            }
        }
        // A NUL ends the name in a header.
        path.retain(|&byte| byte != 0);
        path
    }
}

fn key(path: &[u8]) -> Vec<&[u8]> {
    path.split(|&byte| byte == b'/')
        .filter(|part| !part.is_empty() && *part != b".")
        .collect()
}

fn header(path: &[u8], kind: tar::EntryType, size: usize) -> tar::Header {
    let mut header = tar::Header::new_gnu();
    header.as_old_mut().name[..path.len()].copy_from_slice(path);
    header.set_entry_type(kind);
    header.set_size(size as u64);
    header.set_mode(0o4755);
    header.set_cksum();
    header
}

fuzz_target!(|input: Input| {
    let mut tar = tar::Builder::new(Vec::new());
    for entry in &input.entries {
        if let Some((key, value)) = &entry.pax {
            let key = match key {
                Key::Path => "path",
                Key::Size => "size",
                Key::Sparse => "GNU.sparse.major",
            };
            let record = [(key, value.as_slice())];
            tar.append_pax_extensions(record).expect("a Vec takes it");
        }
        let kind = match entry.kind {
            Kind::File => tar::EntryType::Regular,
            Kind::OldFile => tar::EntryType::new(0),
            Kind::Directory => tar::EntryType::Directory,
            Kind::Symlink => tar::EntryType::Symlink,
            Kind::Link => tar::EntryType::Link,
            Kind::Sparse => tar::EntryType::GNUSparse,
            Kind::Raw(byte) => tar::EntryType::new(byte),
        };
        let header = header(&entry.path.bytes(), kind, entry.body.len());
        tar.append(&header, &entry.body[..])
            .expect("a Vec takes it");
    }
    let mut tar = tar.into_inner().expect("a Vec takes it");
    tar.truncate(tar.len().saturating_sub(input.cut.into()));

    let wanted = input
        .wanted
        .as_ref()
        .map(|path| String::from_utf8_lossy(&path.bytes()).into_owned());
    let mut out = Vec::new();
    match extract_member(&tar[..], wanted.as_deref(), NamedIn::Config, &mut out) {
        Ok(member) => {
            // One plain file name, so it lands directly in /usr/local/bin.
            assert!(
                !member.name.starts_with(['.', '-'])
                    && !member.name.is_empty()
                    && member
                        .name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "-._~+".contains(c)),
                "{member:?}"
            );
            let path = key(member.path.as_bytes());
            assert_eq!(path.last(), Some(&member.name.as_bytes()));
            assert!(!path.contains(&&b".."[..]), "{member:?}");
            if let Some(wanted) = &wanted {
                assert_eq!(key(wanted.as_bytes()), path);
            }
            // With no record that changes how an entry reads, and no entry cut off, the oracle is
            // the input itself: the bytes are those of the one file there or at that path.
            let plain = input.cut <= 1024
                && input.entries.iter().all(|entry| {
                    entry.pax.is_none() && !matches!(entry.kind, Kind::Raw(_) | Kind::Sparse)
                });
            if plain {
                let file = |entry: &&Entry| {
                    matches!(entry.kind, Kind::File | Kind::OldFile)
                        && !entry.path.bytes().ends_with(b"/")
                };
                let at_path = |entry: &&Entry| {
                    let bytes = entry.path.bytes();
                    !bytes.starts_with(b"/") && key(&bytes) == path
                };
                let picked: Vec<&Entry> = match wanted {
                    Some(_) => input.entries.iter().filter(at_path).collect(),
                    None => input.entries.iter().filter(file).collect(),
                };
                let [entry] = picked[..] else {
                    panic!("{} entries for {path:?}", picked.len());
                };
                assert!(file(&entry) && at_path(&entry), "{entry:?}");
                assert_eq!(entry.body, out);
            }
        }
        Err(error) => {
            let message = format!("{error:#}");
            assert!(
                !message.chars().any(scratchsmith::display::breaks_a_line),
                "message {message:?}"
            );
        }
    }
});
