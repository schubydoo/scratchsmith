use super::*;
use crate::unpack::fixtures::{ended, raw_entry, tar_of, DEFAULT_MAX};

// A PAX record of `key` whose whole record, length prefix included, is `len` bytes long.
fn pax_record(key: &str, len: usize) -> Vec<u8> {
    let digits = len.to_string().len();
    let value = "a".repeat(len - digits - key.len() - 3);
    let record = format!("{len} {key}={value}\n").into_bytes();
    assert_eq!(record.len(), len);
    record
}

// The names tar reads from `bytes` through a `TarGuard`, each body read through.
fn guarded_names(bytes: &mut &[u8], left: u64, source: Source) -> std::io::Result<Vec<String>> {
    let mut ar = tar::Archive::new(TarGuard::new(
        bytes,
        &Budget {
            left,
            source,
            max: DEFAULT_MAX,
        },
        "the archive",
    ));
    let mut names = Vec::new();
    for entry in ar.entries()? {
        let mut entry = entry?;
        names.push(entry.path()?.display().to_string());
        std::io::copy(&mut entry, &mut std::io::sink())?;
    }
    Ok(names)
}

// TASK-363 (F67): tar reads a GNU long name, long link or PAX header whole into memory
// before the archive budget sees it. The guard refuses one over META_MAX at its header,
// before tar reads a byte of its body.
#[test]
fn a_tar_meta_entry_over_the_limit_fails_before_tar_reads_it() {
    let big = usize::try_from(META_MAX).unwrap() + 1;
    let file = raw_entry(tar::EntryType::Regular, "f", 1, b"x");
    for (kind, what, body) in [
        (
            tar::EntryType::GNULongName,
            "GNU long name",
            vec![b'a'; big],
        ),
        (
            tar::EntryType::GNULongLink,
            "GNU long link",
            vec![b'a'; big],
        ),
        (
            tar::EntryType::XHeader,
            "PAX header",
            pax_record("comment", big),
        ),
    ] {
        let mut bytes = raw_entry(kind, "././@LongLink", big as u64, &body);
        bytes.extend_from_slice(&file);
        let bytes = ended(bytes);
        // tar alone reads the whole entry into memory.
        let mut ar = tar::Archive::new(&bytes[..]);
        assert_eq!(ar.entries().unwrap().count(), 1, "{what}");

        let mut left = &bytes[..];
        let err = guarded_names(&mut left, u64::MAX, Source::File).unwrap_err();
        assert!(
            err.to_string().contains(&format!(
                "refusing a {what} of {big} bytes in the archive, over the limit of \
                 {META_MAX}"
            )),
            "{err}"
        );
        assert_eq!(
            bytes.len() - left.len(),
            512,
            "{what}: only its header was read"
        );
    }

    // A long name of an honest size still reads.
    let name = "d/".repeat(150) + "f";
    let bytes = tar_of(&[(name.as_str(), b"x")]);
    assert_eq!(
        guarded_names(&mut &bytes[..], u64::MAX, Source::File).unwrap(),
        [name]
    );
}

// TASK-363 (F67): the guard reads the archive as tar does, so a PAX `size` that sets the
// next entry's length moves where the next header is. Data shaped as a huge long-name
// header inside that entry is data, not a header.
#[test]
fn the_tar_guard_follows_a_pax_size_and_a_sparse_extension_chain() {
    let fake = raw_entry(tar::EntryType::GNULongName, "././@LongLink", 1 << 40, &[]);
    let data = [&fake[..], &[7; 512]].concat();
    let record = b"13 size=1024\n";
    let mut bytes = raw_entry(tar::EntryType::XHeader, "pax", 13, record);
    let mut header = tar::Header::new_gnu();
    header.set_size(0);
    header.set_mode(0o644);
    header.set_path("data").unwrap();
    header.set_cksum();
    bytes.extend_from_slice(header.as_bytes());
    bytes.extend_from_slice(&data);
    bytes.extend_from_slice(&raw_entry(tar::EntryType::Regular, "after", 1, b"x"));
    let bytes = ended(bytes);
    assert_eq!(
        guarded_names(&mut &bytes[..], u64::MAX, Source::File).unwrap(),
        ["data", "after"]
    );

    // A GNU sparse header whose extension blocks chain on: two pass, and a chain past
    // META_MAX is refused, where tar reads one block after another.
    let sparse = |blocks: usize| {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::GNUSparse);
        h.set_path("sparse").unwrap();
        h.set_size(0);
        h.set_mode(0o644);
        let gnu = h.as_gnu_mut().unwrap();
        gnu.set_real_size(0);
        gnu.set_is_extended(true);
        h.set_cksum();
        let mut out = h.as_bytes().to_vec();
        for n in 0..blocks {
            let mut ext = tar::GnuExtSparseHeader::new();
            ext.set_is_extended(n + 1 < blocks);
            out.extend_from_slice(ext.as_bytes());
        }
        out.extend_from_slice(&raw_entry(tar::EntryType::Regular, "after", 1, b"x"));
        ended(out)
    };
    let bytes = sparse(2);
    assert_eq!(
        guarded_names(&mut &bytes[..], u64::MAX, Source::File).unwrap(),
        ["sparse", "after"]
    );
    let blocks = usize::try_from(META_MAX / 512).unwrap() + 2;
    let bytes = sparse(blocks);
    assert_eq!(tar::Archive::new(&bytes[..]).entries().unwrap().count(), 2);
    let err = guarded_names(&mut &bytes[..], u64::MAX, Source::File).unwrap_err();
    assert!(
        err.to_string().contains("extension blocks run past"),
        "{err}"
    );
}

// TASK-363 (F67): every byte tar reads counts, headers and skipped entries too.
#[test]
fn the_tar_guard_charges_headers_and_skipped_entries() {
    let bytes = tar_of(&[("a", &[1; 600]), ("b", &[2; 600])]);
    let len = bytes.len() as u64;
    assert_eq!(
        guarded_names(&mut &bytes[..], len, Source::Pipe).unwrap(),
        ["a", "b"]
    );
    let err = guarded_names(&mut &bytes[..], 2048, Source::Pipe).unwrap_err();
    assert!(
        err.to_string().contains("the piped OCI archive runs past"),
        "{err}"
    );
    let err = guarded_names(&mut &bytes[..], 2048, Source::File).unwrap_err();
    assert!(
        err.to_string().contains("grew while unpack read it"),
        "{err}"
    );
}

// TASK-422: a reader that hands out its bytes in reads of the sizes in `chunks`, in turn.
struct Chunked<'a> {
    bytes: &'a [u8],
    chunks: &'a [usize],
    turn: usize,
}

impl Read for Chunked<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let want = self.chunks[self.turn % self.chunks.len()];
        self.turn += 1;
        let n = want.min(buf.len()).min(self.bytes.len());
        buf[..n].copy_from_slice(&self.bytes[..n]);
        self.bytes = &self.bytes[n..];
        Ok(n)
    }
}

// Read sizes for the guard tests: whole buffers, single bytes, sizes that cut a header, and
// one that ends a read inside the data after a header.
const READS: &[&[usize]] = &[&[usize::MAX], &[1], &[7], &[100], &[513, 1], &[1536]];

// Every byte of `bytes` through a `TarGuard`, in reads of the sizes in `chunks`, so the guard
// sees what tar would skip too.
fn guard_reads(bytes: &[u8], chunks: &[usize]) -> std::io::Result<()> {
    let reader = Chunked {
        bytes,
        chunks,
        turn: 0,
    };
    std::io::copy(
        &mut TarGuard::new(
            reader,
            &Budget {
                left: u64::MAX,
                source: Source::File,
                max: DEFAULT_MAX,
            },
            "the archive",
        ),
        &mut std::io::sink(),
    )
    .map(drop)
}

// The guard reads `bytes` in every read size in `READS` without an error.
fn guard_passes(bytes: &[u8], what: &str) {
    for chunks in READS {
        if let Err(err) = guard_reads(bytes, chunks) {
            panic!("{what}, reads of {chunks:?}: {err}");
        }
    }
}

// A GNU long name header that claims 1 TiB, with no body: the guard refuses it wherever it
// reads it as a header, so a test that places one as data sees the guard lose its place.
fn fake_long_name() -> Vec<u8> {
    raw_entry(tar::EntryType::GNULongName, "././@LongLink", 1 << 40, &[])
}

// A PAX header that claims 1 TiB, with no body, refused as the fake long name is.
fn fake_pax_header() -> Vec<u8> {
    raw_entry(tar::EntryType::XHeader, "pax", 1 << 40, &[])
}

// A file entry whose 1024 bytes of data are two fake long-name headers.
fn entry_of_fakes(name: &str) -> Vec<u8> {
    let data = [fake_long_name(), fake_long_name()].concat();
    raw_entry(tar::EntryType::Regular, name, 1024, &data)
}

// TASK-422 (criterion 1): the guard keeps its place across an entry whose size is not a
// multiple of 512, in every read size, and refuses the long name that follows.
#[test]
fn the_tar_guard_keeps_its_place_in_every_read_size() {
    let big = META_MAX + 1;
    let bytes = [
        raw_entry(tar::EntryType::Regular, "a", 1, b"x"),
        raw_entry(tar::EntryType::Regular, "b", 700, &[1; 700]),
        raw_entry(tar::EntryType::GNULongName, "././@LongLink", big, &[]),
    ]
    .concat();
    for chunks in READS {
        let err = guard_reads(&bytes, chunks).unwrap_err();
        assert!(
            err.to_string()
                .contains(&format!("refusing a GNU long name of {big} bytes")),
            "reads of {chunks:?}: {err}"
        );
    }
}

// TASK-422 (criterion 1): a long name of exactly META_MAX bytes still reads.
#[test]
fn the_tar_guard_takes_a_long_name_of_exactly_the_limit() {
    let name = vec![b'a'; usize::try_from(META_MAX).unwrap()];
    let mut bytes = raw_entry(
        tar::EntryType::GNULongName,
        "././@LongLink",
        META_MAX,
        &name,
    );
    bytes.extend_from_slice(&raw_entry(tar::EntryType::Regular, "f", 1, b"x"));
    let bytes = ended(bytes);
    let names = guarded_names(&mut &bytes[..], u64::MAX, Source::File).unwrap();
    assert_eq!(names.len(), 1);
    assert_eq!(names[0].len(), name.len());
}

// TASK-422 (criterion 1): tar hands a PAX global header to the caller as an entry and reads
// its body as data, so the guard does not refuse one over META_MAX.
#[test]
fn the_tar_guard_lets_a_large_pax_global_header_through() {
    let big = META_MAX * 2;
    let body = pax_record("comment", usize::try_from(big).unwrap());
    let mut bytes = raw_entry(tar::EntryType::XGlobalHeader, "global", big, &body);
    bytes.extend_from_slice(&raw_entry(tar::EntryType::Regular, "after", 1, b"x"));
    let bytes = ended(bytes);
    assert_eq!(
        guarded_names(&mut &bytes[..], u64::MAX, Source::File).unwrap(),
        ["global", "after"]
    );
}

// TASK-422 (criterion 1): a PAX `size` sets the length of the next file entry, past a GNU
// long name or long link between them, which keeps its own size. The PAX size ends with that
// file entry. The fake headers are of another kind than the entry before them, so each is
// refused even where the guard would give that entry's kind the PAX size.
#[test]
fn the_tar_guard_carries_a_pax_size_past_a_long_name_or_link() {
    for (kind, fake, names) in [
        (
            tar::EntryType::GNULongName,
            fake_pax_header(),
            ["data", "after"],
        ),
        (
            tar::EntryType::GNULongLink,
            fake_long_name(),
            ["f", "after"],
        ),
    ] {
        let bytes = ended(
            [
                raw_entry(tar::EntryType::XHeader, "pax", 13, b"13 size=1024\n"),
                raw_entry(kind, "././@LongLink", 5, b"data\0"),
                raw_entry(tar::EntryType::Regular, "f", 0, &[]),
                fake.clone(),
                fake.clone(),
                raw_entry(tar::EntryType::Regular, "after", 1, b"x"),
            ]
            .concat(),
        );
        guard_passes(&bytes, &format!("{kind:?}"));
        assert_eq!(
            guarded_names(&mut &bytes[..], u64::MAX, Source::File).unwrap(),
            names,
            "{kind:?}"
        );
    }
}

// TASK-753: tar refuses a PAX global header between an extension header and its member, and
// reads nothing after it, so the guard needs no rule for the size of the entries that follow.
#[test]
fn tar_stops_at_a_global_header_after_an_extension_header() {
    for (kind, body) in [
        (tar::EntryType::XHeader, &b"13 size=1024\n"[..]),
        (tar::EntryType::GNULongName, b"data\0"),
        (tar::EntryType::GNULongLink, b"data\0"),
    ] {
        let global = raw_entry(
            tar::EntryType::XGlobalHeader,
            "global",
            12,
            b"12 path=abc\n",
        );
        let rest = [&global[512..], &entry_of_fakes("data")].concat();
        let bytes = [
            raw_entry(kind, "extension", body.len() as u64, body),
            global[..512].to_vec(),
            rest.clone(),
        ]
        .concat();
        let mut left = &bytes[..];
        let err = guarded_names(&mut left, u64::MAX, Source::File).unwrap_err();
        assert!(
            err.to_string()
                .contains("pax global extensions entry found between"),
            "{kind:?}: {err}"
        );
        assert_eq!(left.len(), rest.len(), "{kind:?}");
    }
}

// TASK-753: tar takes a header checksum summed over signed bytes, as some old tars wrote it, so
// the guard follows such a header and still refuses the long name after it.
#[test]
fn the_tar_guard_follows_a_header_with_a_signed_checksum() {
    let mut first = raw_entry(tar::EntryType::Regular, "\u{e9}", 1, b"x");
    first[148..156].fill(b' ');
    let sum: i64 = first[..512]
        .iter()
        .map(|b| i64::from(b.cast_signed()))
        .sum();
    first[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let after = raw_entry(tar::EntryType::Regular, "after", 1, b"x");
    let bytes = ended([first.clone(), after].concat());
    assert_eq!(
        guarded_names(&mut &bytes[..], u64::MAX, Source::File).unwrap(),
        ["\u{e9}", "after"]
    );

    let big = META_MAX + 1;
    let long = raw_entry(tar::EntryType::GNULongName, "././@LongLink", big, &[]);
    let bytes = [first, long].concat();
    for chunks in READS {
        let err = guard_reads(&bytes, chunks).unwrap_err();
        assert!(
            err.to_string()
                .contains(&format!("refusing a GNU long name of {big} bytes")),
            "reads of {chunks:?}: {err}"
        );
    }
}

// TASK-422 (criterion 1): the guard reads a PAX header's records from its body only, as tar
// does, not from the padding to the next block, nor from a plain file's data.
#[test]
fn the_tar_guard_reads_a_pax_size_only_from_a_pax_body() {
    let body = [&b"12 path=abc\n"[..], b"13 size=1024\n"].concat();
    let in_padding = ended(
        [
            raw_entry(tar::EntryType::XHeader, "pax", 12, &body),
            raw_entry(tar::EntryType::Regular, "data", 0, &[]),
            entry_of_fakes("after"),
        ]
        .concat(),
    );
    guard_passes(&in_padding, "a size record in the padding");
    assert_eq!(
        guarded_names(&mut &in_padding[..], u64::MAX, Source::File).unwrap(),
        ["abc", "after"]
    );

    let in_a_file = ended(
        [
            raw_entry(tar::EntryType::Regular, "a", 13, b"13 size=1024\n"),
            raw_entry(tar::EntryType::Regular, "b", 0, &[]),
            entry_of_fakes("c"),
        ]
        .concat(),
    );
    guard_passes(&in_a_file, "a size record in a file");
    assert_eq!(
        guarded_names(&mut &in_a_file[..], u64::MAX, Source::File).unwrap(),
        ["a", "b", "c"]
    );
}

// An old-style (v7) regular file header of one byte with no NUL byte in it: each number ends
// in a space, and the name, link name and the rest are `a`.
fn old_header_without_a_nul() -> Vec<u8> {
    let mut block = vec![b'a'; 512];
    for (at, field) in [
        (100, &b"0000644 "[..]),
        (108, b"0000000 "),
        (116, b"0000000 "),
        (124, b"00000000001 "),
        (136, b"00000000000 "),
        (148, b"        "),
    ] {
        block[at..at + field.len()].copy_from_slice(field);
    }
    block[156] = b'0';
    let sum: u32 = block.iter().map(|&b| u32::from(b)).sum();
    block[148..156].copy_from_slice(format!("{sum:07o} ").as_bytes());
    assert!(!block.contains(&0));
    block
}

// TASK-422 (criterion 1): the guard follows a ustar and an old-style header as tar does, a
// header with no zero byte included, and stops where tar stops: at a zero block or a bad
// checksum.
#[test]
fn the_tar_guard_follows_ustar_and_old_headers_and_stops_where_tar_stops() {
    let big = META_MAX + 1;
    let long = raw_entry(tar::EntryType::GNULongName, "././@LongLink", big, &[]);
    let mut ustar = tar::Header::new_ustar();
    ustar.set_path("u").unwrap();
    ustar.set_size(1);
    ustar.set_mode(0o644);
    ustar.set_cksum();
    let ustar = [ustar.as_bytes(), &b"x"[..], &[0; 511]].concat();
    let old = [old_header_without_a_nul(), vec![b'x'; 512]].concat();
    for (what, first) in [("ustar", &ustar), ("old-style", &old)] {
        let bytes = [&first[..], &long].concat();
        for chunks in READS {
            let err = guard_reads(&bytes, chunks).unwrap_err();
            assert!(
                err.to_string()
                    .contains(&format!("refusing a GNU long name of {big} bytes")),
                "{what}, reads of {chunks:?}: {err}"
            );
        }
    }
    let names = tar::Archive::new(&ended(old.clone())[..])
        .entries()
        .unwrap()
        .map(|e| e.unwrap().path().unwrap().display().to_string())
        .collect::<Vec<_>>();
    assert_eq!(names, ["a".repeat(100)]);

    // Past a zero block, or a header whose checksum is wrong, tar reads no more headers.
    let mut bad = raw_entry(tar::EntryType::Regular, "f", 1, b"x");
    bad[148] ^= 1;
    for (what, stop) in [("a zero block", vec![0; 512]), ("a bad checksum", bad)] {
        guard_passes(&[stop, long.clone()].concat(), what);
    }
}

// TASK-422 (criterion 1): a GNU sparse entry without extension blocks has its data right
// after its header, so the guard reads no extension block there.
#[test]
fn the_tar_guard_reads_no_extension_block_after_an_unextended_sparse_header() {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::GNUSparse);
    header.set_path("sparse").unwrap();
    header.set_size(512);
    header.set_mode(0o644);
    let gnu = header.as_gnu_mut().unwrap();
    gnu.set_real_size(512);
    gnu.set_is_extended(false);
    header.set_cksum();
    let bytes = ended([header.as_bytes(), &[3; 512][..], &entry_of_fakes("after")].concat());
    guard_passes(&bytes, "an unextended sparse header");
}

// TASK-422 (criterion 2): the budget holds at exactly its last byte, and the error past it
// names the limit a pipe hit or says that the file grew.
#[test]
fn the_tar_guard_budget_ends_at_its_last_byte() {
    let bytes = tar_of(&[("a", b"x")]);
    let len = bytes.len() as u64;
    for source in [Source::Pipe, Source::File] {
        let mut guard = TarGuard::new(
            &bytes[..],
            &Budget {
                left: len,
                source,
                max: DEFAULT_MAX,
            },
            "the archive",
        );
        std::io::copy(&mut guard, &mut std::io::sink()).unwrap();
    }
    for (source, said) in [
        (Source::Pipe, "the piped OCI archive runs past"),
        (Source::File, "the OCI archive grew while unpack read it"),
    ] {
        let mut guard = TarGuard::new(
            &bytes[..],
            &Budget {
                left: len - 1,
                source,
                max: DEFAULT_MAX,
            },
            "the archive",
        );
        let err = std::io::copy(&mut guard, &mut std::io::sink()).unwrap_err();
        assert!(err.to_string().contains(said), "{err}");
    }
}

// TASK-515, TASK-1203: the message names the limit of the whole pipe, not what is left, and the flag.
#[test]
fn the_tar_guard_pipe_message_names_the_limit() {
    let bytes = tar_of(&[("a", b"x")]);
    let budget = Budget {
        left: 1,
        source: Source::Pipe,
        max: DEFAULT_MAX,
    };
    let mut guard = TarGuard::new(&bytes[..], &budget, "the archive");
    let err = std::io::copy(&mut guard, &mut std::io::sink()).unwrap_err();
    assert_eq!(
        err.to_string(),
        "the piped OCI archive runs past 17179869184 bytes (16 GiB); refusing. \
         If you trust the archive, set a higher --max-size"
    );
}
