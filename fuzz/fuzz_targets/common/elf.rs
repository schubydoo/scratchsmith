//! A small valid ELF, for the targets that craft a tree of libraries.

/// A little-endian `ET_DYN` file: one `PT_LOAD` over all of it, `PT_INTERP` if `interp` is set, and a
/// dynamic table with a string for each of `strings`, a tag and its text, and with the plain numbers
/// of `values`. No text holds a NUL.
pub fn dynamic(
    wide: bool,
    machine: u16,
    interp: Option<&str>,
    strings: &[(u64, &[u8])],
    values: &[(u64, usize)],
) -> Vec<u8> {
    let (header, segment, word) = if wide { (64, 56, 8) } else { (52, 32, 4) };
    let segments = 2 + usize::from(interp.is_some());
    let table = header + segments * segment;
    let table_len = (strings.len() + values.len() + 3) * 2 * word;
    let text = table + table_len;

    let mut strtab = vec![0];
    let mut entries = Vec::new();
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
    out.extend([if wide { 2 } else { 1 }, 1, 1]);
    out.resize(16, 0);
    half(&mut out, 3); // ET_DYN
    out.extend(machine.to_le_bytes());
    out.extend(1u32.to_le_bytes());
    for at in [0, header, 0] {
        put(&mut out, wide, at); // e_entry, e_phoff, e_shoff
    }
    out.extend(0u32.to_le_bytes());
    for size in [header, segment, segments, if wide { 64 } else { 40 }, 0, 0] {
        half(&mut out, size);
    }
    let interp = interp.map(|interp| (3, text + names, interp.len() + 1, 4));
    let rest = [(1, 0, total, 5), (2, table, table_len, 6)]; // PT_LOAD, PT_DYNAMIC
    for (kind, at, len, flags) in interp.into_iter().chain(rest) {
        let flags: u32 = flags;
        let align = if kind == 1 { 0x1000 } else { 1 };
        out.extend(u32::to_le_bytes(kind));
        if wide {
            out.extend(flags.to_le_bytes());
        }
        for value in [at, at, at, len, len] {
            put(&mut out, wide, value);
        }
        if !wide {
            out.extend(flags.to_le_bytes());
        }
        put(&mut out, wide, align);
    }
    for (tag, value) in all.chain([(0, 0)]) {
        out.extend(&tag.to_le_bytes()[..word]);
        put(&mut out, wide, value);
    }
    out.extend(strtab);
    out
}

fn put(out: &mut Vec<u8>, wide: bool, value: usize) {
    out.extend(&value.to_le_bytes()[..if wide { 8 } else { 4 }]);
}

fn half(out: &mut Vec<u8>, value: usize) {
    out.extend(&value.to_le_bytes()[..2]);
}
