//! A small valid ELF, for the targets that craft a tree of libraries.

/// What the header says of the machine, and whether the file needs `dlopen`.
#[derive(Clone, Copy, Default)]
pub struct Abi {
    pub wide: bool,
    pub machine: u16,
    pub big_endian: bool,
    /// `e_flags`.
    pub flags: u32,
    /// Whether the file needs the symbol `dlopen`.
    pub dlopen: bool,
}

// One bucket and two symbols. The last number is for the alignment.
const HASH: [u64; 6] = [1, 2, 1, 0, 0, 0];

/// An `ET_DYN` file: one `PT_LOAD` over all of it, `PT_INTERP` if `interp` is set, and a
/// dynamic table with a string for each of `strings`, a tag and its text, and with the plain numbers
/// of `values`. No text holds a NUL. With `abi.dlopen`, a hash table and a symbol
/// table follow. The text of `interp` and its NUL are the end of the file.
pub fn dynamic(
    abi: Abi,
    interp: Option<&str>,
    strings: &[(u64, &[u8])],
    values: &[(u64, usize)],
) -> Vec<u8> {
    let wide = abi.wide;
    let (header, segment, word) = if wide { (64, 56, 8) } else { (52, 32, 4) };
    let segments = 2 + usize::from(interp.is_some());
    let table = header + segments * segment;
    let tables = if abi.dlopen { 2 } else { 0 };
    let table_len = (strings.len() + values.len() + 3 + tables) * 2 * word;
    let hash = table + table_len;
    let symbols = hash + HASH.len() * 4;
    let symbol = if wide { 24 } else { 16 };
    let text = if abi.dlopen {
        symbols + 2 * symbol
    } else {
        hash
    };

    let mut strtab = vec![0];
    let mut entries = Vec::new();
    if abi.dlopen {
        strtab.extend_from_slice(b"dlopen\0");
        entries.extend([(4, hash), (6, symbols)]); // DT_HASH, DT_SYMTAB
    }
    for (tag, string) in strings {
        entries.push((*tag, strtab.len()));
        strtab.extend_from_slice(string);
        strtab.push(0);
    }
    let names = strtab.len();
    if let Some(interp) = interp {
        strtab.extend_from_slice(interp.as_bytes());
        strtab.push(0);
    }
    let all = [(5, text), (10, names)].into_iter(); // DT_STRTAB, DT_STRSZ
    let all = all.chain(entries).chain(values.iter().copied());
    let total = text + strtab.len();

    let mut out = b"\x7fELF".to_vec();
    out.extend([if wide { 2 } else { 1 }, 1 + u8::from(abi.big_endian), 1]);
    out.resize(16, 0);
    // A number of `size` bytes.
    let put = |out: &mut Vec<u8>, size: usize, value: u64| {
        let bytes = value.to_le_bytes();
        if abi.big_endian {
            out.extend(bytes[..size].iter().rev());
        } else {
            out.extend(&bytes[..size]);
        }
    };
    put(&mut out, 2, 3); // ET_DYN
    put(&mut out, 2, abi.machine.into());
    put(&mut out, 4, 1);
    for at in [0, header, 0] {
        put(&mut out, word, at as u64); // e_entry, e_phoff, e_shoff
    }
    put(&mut out, 4, abi.flags.into());
    for size in [header, segment, segments, if wide { 64 } else { 40 }, 0, 0] {
        put(&mut out, 2, size as u64);
    }
    let interp = interp.map(|interp| (3, text + names, interp.len() + 1, 4));
    let rest = [(1, 0, total, 5), (2, table, table_len, 6)]; // PT_LOAD, PT_DYNAMIC
    for (kind, at, len, flags) in interp.into_iter().chain(rest) {
        put(&mut out, 4, kind);
        if wide {
            put(&mut out, 4, flags);
        }
        for value in [at, at, at, len, len] {
            put(&mut out, word, value as u64);
        }
        if !wide {
            put(&mut out, 4, flags);
        }
        put(&mut out, word, if kind == 1 { 0x1000 } else { 1 });
    }
    for (tag, value) in all.chain([(0, 0)]) {
        put(&mut out, word, tag);
        put(&mut out, word, value as u64);
    }
    if abi.dlopen {
        for number in HASH {
            put(&mut out, 4, number);
        }
        // After the empty one, a global function that is not defined here. The type is at byte 4, or in a
        // 32-bit file at byte 12.
        out.resize(symbols + symbol, 0);
        put(&mut out, 4, 1); // st_name
        out.resize(symbols + symbol + if wide { 4 } else { 12 }, 0);
        out.push(0x12);
        out.resize(text, 0);
    }
    out.extend(strtab);
    out
}
