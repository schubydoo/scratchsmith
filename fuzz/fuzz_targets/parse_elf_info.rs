#![no_main]
use libfuzzer_sys::fuzz_target;
use scratchsmith::ldcache::{TooManySonames, NAME_KEPT_MAX};

// Fuzz the untrusted-ELF parsing path: arbitrary bytes -> dynamic-linking facts. Scratchsmith
// is a "point it at any binary" tool, so a malformed ELF must return an error, never panic.
fuzz_target!(|data: &[u8]| {
    // The reader accepts what goblin's whole parse accepts, and reads the same facts. Only
    // the loader path can end earlier.
    scratchsmith::elf::assert_reads_as_goblin(data);
    // The byte-level DT_SONAME check that runs on every staged ELF before the host's ldconfig.
    let whole = scratchsmith::ldcache::climbing_soname(data);
    // TASK-579: it refuses a name exactly when the plain read of every name finds one with a
    // `..` part, and the name it refuses is one of those (the unit tests pin which one). The
    // plain read copies every name, so it costs the square of the input: past 64 KiB, it is
    // left out.
    if data.len() <= 1 << 16 {
        let names = scratchsmith::ldcache::raw_sonames(data);
        let climbs = |n: &Vec<u8>| n.split(|&b| b == b'/').any(|part| part == b"..");
        assert_eq!(whole.is_some(), names.iter().any(climbs));
        if let Some(name) = &whole {
            assert!(climbs(name) && names.contains(name), "{name:?}");
        }
    }
    // TASK-554: the staged tree is read in blocks, and must find exactly the name a whole read
    // finds, at any block size. TASK-605: it keeps the name's first NAME_KEPT_MAX bytes and its
    // length. It alone refuses a file with more than 65536 DT_SONAME entries to check, and the
    // read here never fails, so that is its only error.
    for block in [3, 64, 4096] {
        let blocks =
            scratchsmith::ldcache::climbing_soname_read(data.len() as u64, block, |buf, at| {
                let at = usize::try_from(at).expect("an offset inside the input");
                buf.copy_from_slice(&data[at..][..buf.len()]);
                Ok(())
            });
        match blocks {
            Ok(found) => {
                let found = found.map(|n| (n.kept, n.len));
                let want = whole
                    .as_ref()
                    .map(|n| (n[..n.len().min(NAME_KEPT_MAX)].to_vec(), n.len() as u64));
                assert_eq!(found, want, "block {block}");
            }
            Err(err) => {
                assert!(
                    matches!(err.get_ref(), Some(e) if e.is::<TooManySonames>()),
                    "{err}"
                );
                // The file is read four ways at most (two widths, two byte orders), which find
                // at most six starts per 16 bytes of dynamic entries, so 65537 starts take over
                // 170 KiB. A refusal of an input of 128 KiB or less is a bug.
                assert!(data.len() > 1 << 17, "refused {} bytes", data.len());
            }
        }
    }
    // TASK-401: the Go build info search, which reads the same untrusted ELF.
    let _ = scratchsmith::resolver::has_go_build_info(data);
    // TASK-582: pack reads a library's facts and its symbol versions from one parse, so both
    // run on the same input here.
    let _ = scratchsmith::resolver::symbol_versions(data);
    // Each warning about another entry that loads a library is one line of bounded length.
    if let Ok(loads) = scratchsmith::resolver::other_loads(data) {
        assert!(loads.entries.len() <= scratchsmith::resolver::OTHER_LOADS_MAX);
        for (kind, name) in &loads.entries {
            let text = loads.warning(std::path::Path::new("/fuzz/app"), kind, name);
            assert!(
                !text.chars().any(scratchsmith::display::breaks_a_line),
                "{text:?}"
            );
            // A name keeps 4096 bytes of the file, each as 6 characters of 3 bytes or fewer.
            assert!(text.len() <= 18 * 4096 + 512, "{} bytes", text.len());
        }
    }
    let info = scratchsmith::resolver::parse_elf_info(data);
    // A refusal quotes at most 4096 bytes of the file, each as 6 characters or fewer, on one line.
    if let Err(err) = &info {
        let text = format!("{err:#}");
        let broken = text.chars().any(scratchsmith::display::breaks_a_line);
        assert!(!broken, "the refusal breaks a line: {text:?}");
        assert!(text.len() <= 6 * 4096 + 512, "{} bytes", text.len());
    }
    if let Ok(info) = info {
        one_reading(data);
        // TASK-1094: a loader path that is not read never goes without a warning or a refusal.
        let elf = scratchsmith::elf::Elf::parse(data).expect("an ELF");
        let mut paths = elf.program_headers.iter().filter(|ph| ph.p_type == 3);
        let has_path = paths.any(|ph| {
            data.get(ph.file_range())
                .is_some_and(|path| !path.is_empty())
        });
        assert!(!has_path || info.interpreter.is_some() || info.loader_fault.is_some());
        scratchsmith::elf::assert_loaders_read_the_same(data);
        // TASK-367: what parse_elf_info copies out is bounded, however many entries share one
        // string: no name, or entry of a search-path list, over 4096 bytes, at most 65536
        // names, and 1 MiB in all.
        let lists = info.rpaths.iter().chain(&info.runpaths);
        assert!(lists.flat_map(|l| l.split(':')).all(|e| e.len() <= 4096));
        let names = info.needed.iter().chain(&info.rpaths).chain(&info.runpaths);
        let names: Vec<&String> = names.chain(&info.interpreter).chain(&info.soname).collect();
        let mut single = info
            .needed
            .iter()
            .chain(&info.interpreter)
            .chain(&info.soname);
        assert!(single.all(|n| n.len() <= 4096), "a name over 4096 bytes");
        assert!(names.iter().map(|n| n.len()).sum::<usize>() <= 1 << 20);
        assert!(names.len() <= 1 << 16, "{} names copied", names.len());
        // Also drive the accessors that classify the parsed (untrusted) facts.
        let _ = info.linking();
        let _ = info.uses_libc();
        // The musl refusals quote PT_INTERP, and main prints them to the user's terminal. They
        // may not carry a character that breaks or reorders a line: a Cc control, a line or
        // paragraph separator, a bidi embedding, override or isolate. The set the escape uses.
        if info.is_musl() {
            let path = std::path::Path::new("/fuzz/app");
            if let Err(err) = scratchsmith::resolver::ensure_packable_musl(path, &info) {
                use scratchsmith::display::breaks_a_line;
                let text = format!("{err:#}");
                assert!(
                    !text.chars().any(breaks_a_line),
                    "the musl refusal carries a character that breaks a line: {text:?}"
                );
            }
        }
    }
});

// A file that `parse_elf_info` accepts names one interpreter and one dynamic table, whichever of
// several entries the kernel or a loader takes, and `lint` accepts it too.
fn one_reading(data: &[u8]) {
    const DT_STRTAB: u64 = 5;
    const PT_LOAD: u32 = 1;
    const PT_DYNAMIC: u32 = 2;
    const PT_INTERP: u32 = 3;
    assert!(scratchsmith::lint::hardening_from_bytes(data).is_some());
    let elf = scratchsmith::elf::Elf::parse(data).expect("an ELF");
    let step = [32, 56][usize::from(elf.is_64)];
    assert!(elf.program_headers.is_empty() || elf.header.e_phentsize == step);
    let of = |kind| {
        elf.program_headers
            .iter()
            .filter(move |ph| ph.p_type == kind)
    };
    let paths: Vec<_> = of(PT_INTERP).map(|ph| data.get(ph.file_range())).collect();
    assert!(paths.windows(2).all(|w| w[0] == w[1]), "{paths:?}");
    let tables: Vec<_> = of(PT_DYNAMIC)
        .map(|ph| (ph.p_offset, ph.p_vaddr, ph.p_filesz))
        .collect();
    assert!(tables.windows(2).all(|w| w[0] == w[1]), "{tables:?}");
    let path = of(PT_INTERP)
        .next()
        .and_then(|ph| data.get(ph.file_range()));
    let path = path.and_then(|path| path.strip_suffix(b"\0")?.split(|b| *b == 0).next());
    assert!(
        path.is_none_or(|path| !path.starts_with(b"/") || std::str::from_utf8(path).is_ok()),
        "{path:?}"
    );
    // Of each segment: the place in the file, and in memory the start, the end of the bytes from the
    // file and the end.
    let loads: Vec<_> = of(PT_LOAD)
        .map(|ph| {
            let end = |size: u64| ph.p_vaddr.saturating_add(size);
            (ph.p_offset, ph.p_vaddr, end(ph.p_filesz), end(ph.p_memsz))
        })
        .collect();
    let Some(&(offset, address, size)) = tables.first().filter(|_| !loads.is_empty()) else {
        return;
    };
    let last = loads
        .iter()
        .rfind(|(_, from, _, to)| (*from..*to).contains(&address));
    if size == 0 {
        assert!(last.is_some_and(|(_, from, filled, _)| from == filled));
        return;
    }
    // Segments map both ends of the dynamic table and of the string table from their own offsets.
    let held = |at: u64, offset: u64, size: u64| {
        [0, size - 1].iter().all(|i| {
            loads.iter().any(|(start, from, filled, _)| {
                from.wrapping_sub(*start) == at.wrapping_sub(offset)
                    && (*from..*filled).contains(&at.wrapping_add(*i))
            })
        })
    };
    assert!(held(address, offset, size), "{tables:?}");
    let dynamic = elf.dynamic.as_ref().expect("a table");
    let info = &dynamic.info;
    let entry = dynamic.entries().filter(|e| e.d_tag == DT_STRTAB).last();
    let strtab = entry.map_or(0, |e| e.d_val);
    let names = info.strsz as u64;
    assert!(names == 0 || held(strtab, info.strtab as u64, names));
}
