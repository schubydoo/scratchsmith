//! The ELF reader of the resolver, `lint` and the loader cache. It accepts the files that
//! goblin's `Elf::parse` accepts and reads the same facts from them, mostly by goblin's own
//! parsers. The string tables, the dynamic entries and the hash tables are read here.
//! `Elf::parse` also keeps a list of every string of the string tables, 24 bytes for one that can
//! take 1 byte in the file, and a copy of each section header and dynamic entry. This reader finds
//! them in the file when asked, so it holds little besides the file's bytes.

use goblin::container::{Container, Ctx, Endian};
use goblin::elf::dynamic::{self, Dyn, DynamicInfo};
use goblin::elf::reloc::RelocSection;
use goblin::elf::section_header::{
    SHN_XINDEX, SHT_GNU_VERDEF, SHT_GNU_VERNEED, SHT_GNU_VERSYM, SHT_REL, SHT_RELA, SHT_SYMTAB,
};
use goblin::elf::symver::{VerdefSection, VerneedSection, VersymSection};
use goblin::elf::{header, program_header, Header, ProgramHeader, SectionHeader, Symtab};
use goblin::error::{Error, Result};
use std::ffi::CStr;

/// An ELF file. The parts have the names of goblin's `Elf`, except `sections`.
pub struct Elf<'a> {
    pub header: Header,
    pub program_headers: Vec<ProgramHeader>,
    pub sections: Sections<'a>,
    /// The names of the sections.
    pub shdr_strtab: Strtab<'a>,
    pub dynamic: Option<Dynamic<'a>>,
    pub dynsyms: Symtab<'a>,
    pub dynstrtab: Strtab<'a>,
    pub soname: Option<&'a str>,
    pub interpreter: Option<&'a str>,
    pub verdef: Option<VerdefSection<'a>>,
    pub verneed: Option<VerneedSection<'a>>,
    pub is_64: bool,
    pub little_endian: bool,
}

impl<'a> Elf<'a> {
    /// Read the ELF file `bytes`, which are untrusted.
    ///
    /// # Errors
    ///
    /// Fails for each file that goblin's `Elf::parse` refuses, also where the damage is in a part
    /// that nothing here reads, such as a relocation section outside the file.
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        // This refuses any other class or byte order.
        let header = goblin::elf::Elf::parse_header(bytes)?;
        let is_64 = header.e_ident[header::EI_CLASS] == header::ELFCLASS64;
        let little_endian = header.e_ident[header::EI_DATA] == header::ELFDATA2LSB;
        let container = if is_64 {
            Container::Big
        } else {
            Container::Little
        };
        let ctx = Ctx::new(container, Endian::from(little_endian));

        let phnum = usize::from(header.e_phnum);
        let program_headers = ProgramHeader::parse(bytes, at(header.e_phoff), phnum, ctx)?;
        let interpreter = program_headers
            .iter()
            .rfind(|ph| ph.p_type == program_header::PT_INTERP && ph.p_filesz != 0)
            .and_then(|ph| part(bytes, ph.p_offset, ph.p_filesz - 1))
            .and_then(|name| std::str::from_utf8(name).ok());

        let sections = Sections::parse(bytes, &header, ctx)?;
        let strtab = |index: u32| {
            let index = match index {
                SHN_XINDEX => sections.get(0).map_or(0, |null| null.sh_link),
                index => index,
            };
            let Some(table) = sections.get(index as usize) else {
                return Ok(Strtab::default());
            };
            table.check_size(bytes.len())?;
            Strtab::parse(bytes, table.sh_offset, table.sh_size)
        };
        let shdr_strtab = strtab(header.e_shstrndx.into())?;
        if let Some(symtab) = sections.iter().filter(|s| s.sh_type == SHT_SYMTAB).last() {
            let count = symtab.sh_size.checked_div(symtab.sh_entsize).unwrap_or(0);
            Symtab::parse(bytes, at(symtab.sh_offset), at(count), ctx)?;
            strtab(symtab.sh_link)?;
        }

        let dynamic = Dynamic::parse(bytes, &program_headers, ctx)?;
        let (dynstrtab, dynsyms) = match &dynamic {
            Some(dynamic) => (
                Strtab::parse(bytes, dynamic.info.strtab as u64, dynamic.info.strsz as u64)?,
                dynamic_symbols(bytes, &header, &dynamic.info, ctx)?,
            ),
            None => (Strtab::default(), Symtab::default()),
        };
        let soname = dynamic
            .as_ref()
            .filter(|dynamic| dynamic.info.soname != 0)
            .and_then(|dynamic| dynstrtab.get_at(dynamic.info.soname));

        for section in sections.iter() {
            if matches!(section.sh_type, SHT_REL | SHT_RELA) {
                section.check_size(bytes.len())?;
                let (start, size) = (at(section.sh_offset), at(section.sh_size));
                RelocSection::parse(bytes, start, size, section.sh_type == SHT_RELA, ctx)?;
            }
        }
        // Each parser takes the first section of its type in the list.
        let first = |kind: u32| -> Vec<SectionHeader> {
            let section = sections.iter().find(|s| s.sh_type == kind);
            section.into_iter().collect()
        };
        VersymSection::parse(bytes, &first(SHT_GNU_VERSYM), ctx)?;
        let verdef = VerdefSection::parse(bytes, &first(SHT_GNU_VERDEF), ctx)?;
        let verneed = VerneedSection::parse(bytes, &first(SHT_GNU_VERNEED), ctx)?;

        Ok(Elf {
            header,
            program_headers,
            sections,
            shdr_strtab,
            dynamic,
            dynsyms,
            dynstrtab,
            soname,
            interpreter,
            verdef,
            verneed,
            is_64,
            little_endian,
        })
    }

    /// The first of `PT_INTERP` and `PT_DYNAMIC` that the file has twice with another meaning. The
    /// kernel takes the first `PT_INTERP`. The loaders of glibc and musl take the last
    /// `PT_DYNAMIC`, glibc for a library the last that is not empty. A copy that says the same
    /// changes nothing.
    pub(crate) fn ambiguous_entry(&self, bytes: &[u8]) -> Option<&'static str> {
        let differ = |kind: u32, same: &dyn Fn(&ProgramHeader, &ProgramHeader) -> bool| {
            let mut entries = self.program_headers.iter().filter(|ph| ph.p_type == kind);
            let first = entries.next();
            first.is_some_and(|first| !entries.all(|other| same(first, other)))
        };
        let path = |ph: &ProgramHeader| part(bytes, ph.p_offset, ph.p_filesz);
        // The loader finds the table by its address, and this reader by its offset.
        let table = |ph: &ProgramHeader| (ph.p_offset, ph.p_vaddr, ph.p_filesz);
        if differ(program_header::PT_INTERP, &|a, b| path(a) == path(b)) {
            Some("PT_INTERP")
        } else if differ(program_header::PT_DYNAMIC, &|a, b| table(a) == table(b)) {
            Some("PT_DYNAMIC")
        } else {
            None
        }
    }

    /// An absolute `PT_INTERP` path that the kernel takes and that is not UTF-8, so `interpreter`
    /// leaves it out. Only one with a NUL at its end and a `/` at its start counts: in a separate
    /// debug file, the entry can lead to any bytes.
    pub(crate) fn unreadable_interpreter(&self, bytes: &'a [u8]) -> Option<&'a [u8]> {
        self.program_headers
            .iter()
            .filter(|ph| ph.p_type == program_header::PT_INTERP)
            .filter_map(|ph| part(bytes, ph.p_offset, ph.p_filesz)?.strip_suffix(b"\0"))
            .find(|path| path.starts_with(b"/") && std::str::from_utf8(path).is_err())
    }

    /// Whether the address of `PT_DYNAMIC`, where a loader reads the table, can hold other bytes
    /// than its offset. The kernel and the loaders of glibc and musl map the segments in order, by
    /// whole pages, so only one after the segment that holds the table can change it. It zeroes
    /// its last page past its bytes, if it is larger in memory. But musl maps a library's file once
    /// for the first entry with the lowest address, and no segment that starts on that page again.
    /// If the table's segment does, that entry gives the bytes, and each other segment can change
    /// them. musl also loads a segment whose offset does not fit its page, from other bytes. A file
    /// with no `PT_LOAD` does not load.
    pub(crate) fn dynamic_is_elsewhere(&self) -> bool {
        use header::{EM_386, EM_ARM, EM_RISCV, EM_S390, EM_X86_64};
        let of = |kind| {
            self.program_headers
                .iter()
                .filter(move |ph| ph.p_type == kind)
        };
        let Some(table) = of(program_header::PT_DYNAMIC).find(|ph| ph.p_filesz != 0) else {
            return false;
        };
        let shift = |ph: &ProgramHeader| ph.p_vaddr.wrapping_sub(ph.p_offset);
        let end = |ph: &ProgramHeader, size: u64| ph.p_vaddr.saturating_add(size);
        let (from, to) = (table.p_vaddr, end(table, table.p_filesz));
        let same = |ph: &ProgramHeader| shift(ph) == shift(table);
        let holds = |ph: &ProgramHeader| ph.p_vaddr <= from && to <= end(ph, ph.p_filesz);
        let loads: Vec<_> = of(program_header::PT_LOAD).collect();
        let holder = loads.iter().rposition(|ph| same(ph) && holds(ph));
        let Some(holder) = holder.filter(|_| shift(table) % 0x1000 == 0) else {
            return !loads.is_empty();
        };
        let lowest = loads.iter().min_by_key(|ph| ph.p_vaddr);
        // The page sizes of the machine's kernels. A file loads only where its segments fit them,
        // but musl does not check that. What only musl does counts for 4 KiB pages: `pack` takes musl
        // on x86_64 only, and a genuine arm64 file can look like that on a larger page.
        let pages: &[u64] = match self.header.e_machine {
            EM_386 | EM_ARM | EM_RISCV | EM_S390 | EM_X86_64 => &[0x1000],
            _ => &[0x1000, 0x4000, 0x1_0000],
        };
        pages.iter().any(|page| {
            let shares_a_page = |ph: &ProgramHeader| {
                let last = end(ph, ph.p_memsz.max(ph.p_filesz)).saturating_add(page - 1);
                ph.p_vaddr / page * page < to && from < last / page * page
            };
            // The kernel zeroes the whole first page of a segment with no bytes in the file.
            let keeps = |ph: &ProgramHeader| {
                let zeroes = ph.p_memsz > ph.p_filesz;
                same(ph) && (!zeroes || ph.p_filesz != 0 && to <= end(ph, ph.p_filesz))
            };
            let first_page = |ph: &ProgramHeader| ph.p_vaddr / page;
            let reused =
                lowest.filter(|ph| *page == 0x1000 && first_page(ph) == first_page(loads[holder]));
            let first = if reused.is_some() { 0 } else { holder + 1 };
            (*page == 0x1000 || loads.iter().all(|ph| shift(ph) % page == 0))
                && (reused.is_some_and(|ph| !same(ph))
                    || loads[first..]
                        .iter()
                        .any(|ph| shares_a_page(ph) && !keeps(ph)))
        })
    }

    /// The strings that the dynamic entries of type `tag` name, such as `DT_NEEDED`, in order. An
    /// entry that names no string of the table is left out.
    pub fn dynamic_strings(&self, tag: u64) -> impl Iterator<Item = &'a str> + '_ {
        let entries = self.dynamic.iter().flat_map(Dynamic::entries);
        entries
            .filter(move |entry| entry.d_tag == tag)
            .filter_map(|entry| self.dynstrtab.get_at(at(entry.d_val)))
    }
}

// goblin reads offsets and sizes as `usize`. One past it lies outside any file.
fn at(n: u64) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}

fn part(bytes: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let start = at(offset);
    bytes.get(start..start.checked_add(at(size))?)
}

// The unsigned number that all of `raw` is.
fn number(raw: &[u8], le: Endian) -> u64 {
    let push = |n: u64, byte: &u8| n << 8 | u64::from(*byte);
    if le.is_little() {
        raw.iter().rev().fold(0, push)
    } else {
        raw.iter().fold(0, push)
    }
}

/// The section headers, each read from the file when asked for.
pub struct Sections<'a> {
    bytes: &'a [u8],
    start: usize,
    count: usize,
    ctx: Ctx,
}

impl<'a> Sections<'a> {
    fn parse(bytes: &'a [u8], header: &Header, ctx: Ctx) -> Result<Self> {
        let mut sections = Sections {
            bytes,
            start: at(header.e_shoff),
            count: 0,
            ctx,
        };
        // Offset 0 means no section headers.
        if sections.start == 0 {
            return Ok(sections);
        }
        let null = sections.read(0)?;
        let count = match header.e_shnum {
            // The null section holds a count that does not fit in the ELF header.
            0 => at(null.sh_size).max(1),
            count => usize::from(count),
        };
        if part(bytes, header.e_shoff, table_size(count, ctx)).is_none() {
            return Err(Error::BufferTooShort(count, "section headers"));
        }
        sections.count = count;
        Ok(sections)
    }

    fn read(&self, index: usize) -> Result<SectionHeader> {
        let offset = self.start + index * SectionHeader::size(self.ctx);
        let mut one = SectionHeader::parse_from(self.bytes, offset, 1, self.ctx)?;
        Ok(one.remove(0))
    }

    /// The section header at `index`.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<SectionHeader> {
        (index < self.count)
            .then(|| self.read(index).ok())
            .flatten()
    }

    /// Every section header, in order.
    pub fn iter(&self) -> impl Iterator<Item = SectionHeader> + '_ {
        (0..self.count).filter_map(|index| self.get(index))
    }
}

fn table_size(count: usize, ctx: Ctx) -> u64 {
    (count as u64).saturating_mul(SectionHeader::size(ctx) as u64)
}

/// The dynamic entries of the first `PT_DYNAMIC`.
pub struct Dynamic<'a> {
    /// What the entries say, the last one of a type winning.
    pub info: DynamicInfo,
    table: &'a [u8],
    ctx: Ctx,
}

impl<'a> Dynamic<'a> {
    fn parse(bytes: &'a [u8], headers: &[ProgramHeader], ctx: Ctx) -> Result<Option<Self>> {
        let is_dynamic = |ph: &&ProgramHeader| ph.p_type == program_header::PT_DYNAMIC;
        let Some(ph) = headers.iter().find(is_dynamic) else {
            return Ok(None);
        };
        let table = match ph.p_filesz {
            0 => &[],
            size => part(bytes, ph.p_offset, size).ok_or_else(|| {
                Error::Malformed(format!(
                    "Invalid PT_DYNAMIC size (offset {:#x}, filesz {size:#x})",
                    ph.p_offset
                ))
            })?,
        };
        let info = DynamicInfo::default();
        let mut dynamic = Dynamic { info, table, ctx };
        let mut info = DynamicInfo::default();
        for entry in dynamic.entries() {
            info.update(headers, &entry);
        }
        dynamic.info = info;
        Ok(Some(dynamic))
    }

    /// The entries before the first `DT_NULL`.
    pub fn entries(&self) -> impl Iterator<Item = Dyn> + 'a {
        let le = self.ctx.le;
        let size = Dyn::size(self.ctx.container);
        self.table
            .chunks_exact(size)
            .map(move |entry| {
                let (tag, val) = entry.split_at(size / 2);
                Dyn {
                    d_tag: number(tag, le),
                    d_val: number(val, le),
                }
            })
            .take_while(|entry| entry.d_tag != dynamic::DT_NULL)
    }
}

// The dynamic symbol table has no size of its own: the hash table and the relocations tell it.
fn dynamic_symbols<'a>(
    bytes: &'a [u8],
    header: &Header,
    info: &DynamicInfo,
    ctx: Ctx,
) -> Result<Symtab<'a>> {
    let hashed = if let Some(table) = info.gnu_hash {
        gnu_hash_len(bytes, table, ctx)?
    } else if let Some(table) = info.hash {
        // `nchain`, after a word of the same size. goblin reads it at 4 for these two as well.
        let wide = matches!(header.e_machine, header::EM_FAKE_ALPHA | header::EM_S390);
        let size = if wide && ctx.is_big() { 8 } else { 4 };
        at(hash_number(bytes, table.saturating_add(4), size, ctx)?)
    } else {
        0
    };
    // On little-endian MIPS64, the symbol is in the half of `r_info` that holds the type elsewhere.
    let mips64el = header.e_machine == header::EM_MIPS && ctx.is_big() && ctx.is_little_endian();
    let mut last = 0;
    for (start, size, is_rela) in [
        (info.rela, info.relasz, true),
        (info.rel, info.relsz, false),
        (info.jmprel, info.pltrelsz, info.pltrel == dynamic::DT_RELA),
    ] {
        for reloc in &RelocSection::parse(bytes, start, size, is_rela, ctx)? {
            last = last.max(if mips64el {
                reloc.r_type as usize
            } else {
                reloc.r_sym
            });
        }
    }
    let count = if last == 0 {
        hashed
    } else {
        hashed.max(last + 1)
    };
    Symtab::parse(bytes, info.symtab, count, ctx)
}

fn hash_number(bytes: &[u8], offset: u64, size: u64, ctx: Ctx) -> Result<u64> {
    let raw = part(bytes, offset, size).ok_or_else(|| {
        Error::Malformed("the hash table of the dynamic symbols ends outside the file".into())
    })?;
    Ok(number(raw, ctx.le))
}

// The number of symbols that a DT_GNU_HASH table covers: one past the end of its last chain.
fn gnu_hash_len(bytes: &[u8], table: u64, ctx: Ctx) -> Result<usize> {
    let word = |offset: u64| hash_number(bytes, offset, 4, ctx);
    let buckets = word(table)?;
    let first = word(table + 4)?;
    let bloom = word(table + 8)?;
    if buckets == 0 || first == 0 || bloom == 0 {
        return Err(Error::Malformed(format!(
            "Invalid DT_GNU_HASH: buckets_num={buckets} min_chain={first} bloom_size={bloom}"
        )));
    }
    let start = table + 16 + bloom * if ctx.is_big() { 8 } else { 4 };
    let mut last = 0;
    for bucket in 0..buckets {
        last = last.max(word(start + bucket * 4)?);
    }
    if last < first {
        return Ok(0);
    }
    let chains = start + buckets * 4;
    // The lowest bit marks the end of a chain.
    while word(chains + (last - first) * 4)? & 1 == 0 {
        last += 1;
    }
    Ok(at(last + 1))
}

// A NUL is looked for in one block, and then in the index. So a file whose entries all name one
// long string costs a small, fixed time for each, and the index 1/32 of the table.
const BLOCK: usize = 256;

/// A string table that is valid UTF-8.
#[derive(Default)]
pub struct Strtab<'a> {
    text: &'a str,
    // For each block, where the first NUL at or after its start is, or the end of the table.
    nuls: Vec<usize>,
}

impl<'a> Strtab<'a> {
    fn parse(bytes: &'a [u8], offset: u64, size: u64) -> Result<Self> {
        let table = part(bytes, offset, size).ok_or_else(|| {
            Error::Malformed(format!(
                "String table (offset {offset}, size {size}) is out of bounds for {} bytes",
                bytes.len()
            ))
        })?;
        let text = std::str::from_utf8(table)
            .map_err(|_| Error::Malformed("String table is not valid UTF-8".into()))?;
        let mut next = table.len();
        let mut nuls: Vec<usize> = (0..table.len().div_ceil(BLOCK))
            .rev()
            .map(|block| {
                next = nul_in_block(table, block * BLOCK).unwrap_or(next);
                next
            })
            .collect();
        nuls.reverse();
        Ok(Strtab { text, nuls })
    }

    /// The string from `offset` to its NUL, or to the end of the table. `None` past the end, and
    /// inside a character.
    #[must_use]
    pub fn get_at(&self, offset: usize) -> Option<&'a str> {
        let table = self.text.as_bytes();
        // As goblin: the end of the table is the empty end of a last string that has no NUL.
        let past = offset > table.len();
        if past || offset == table.len() && table.last().is_none_or(|&last| last == 0) {
            return None;
        }
        let end = nul_in_block(table, offset)
            .or_else(|| self.nuls.get(offset / BLOCK + 1).copied())
            .unwrap_or(table.len());
        self.text.get(offset..end)
    }
}

// The first NUL from `offset` to the end of its block.
fn nul_in_block(table: &[u8], offset: usize) -> Option<usize> {
    let end = (offset / BLOCK + 1) * BLOCK;
    let rest = table.get(offset..end.min(table.len()))?;
    // A std search by words, faster than one by bytes.
    Some(offset + CStr::from_bytes_until_nul(rest).ok()?.count_bytes())
}

/// For the tests and the fuzz targets, not a stable API: panics unless this reader and goblin's
/// `Elf::parse` accept `bytes` alike and read the same facts from them.
///
/// # Panics
///
/// See above.
#[doc(hidden)]
pub fn assert_reads_as_goblin(bytes: &[u8]) {
    let (ours, theirs) = match (Elf::parse(bytes), goblin::elf::Elf::parse(bytes)) {
        (Ok(ours), Ok(theirs)) => (ours, theirs),
        (Err(_), Err(_)) => return,
        (ours, theirs) => panic!(
            "ours: {:?}, goblin: {:?}",
            ours.err().map(|e| e.to_string()),
            theirs.err().map(|e| e.to_string())
        ),
    };
    assert_eq!(ours.header, theirs.header);
    assert_eq!(ours.is_64, theirs.is_64);
    assert_eq!(ours.little_endian, theirs.little_endian);
    assert_eq!(ours.program_headers, theirs.program_headers);
    assert!(ours.sections.iter().eq(theirs.section_headers));
    assert_eq!(ours.interpreter, theirs.interpreter);
    assert_eq!(ours.soname, theirs.soname);
    // Both are parts of `bytes`, so equal addresses and lengths are equal strings, in fixed time.
    let same = |a: Option<&str>, b: Option<&str>| {
        a.map(str::as_bytes).map(<[u8]>::as_ptr_range)
            == b.map(str::as_bytes).map(<[u8]>::as_ptr_range)
    };
    for (ours, theirs) in [
        (&ours.shdr_strtab, &theirs.shdr_strtab),
        (&ours.dynstrtab, &theirs.dynstrtab),
    ] {
        assert_eq!(ours.text.len(), theirs.len());
        for offset in 0..theirs.len() + 2 {
            let (ours, theirs) = (ours.get_at(offset), theirs.get_at(offset));
            assert!(same(ours, theirs), "at {offset}: {ours:?}, {theirs:?}");
        }
    }
    assert_eq!(
        ours.dynamic.as_ref().map(|dynamic| &dynamic.info),
        theirs.dynamic.as_ref().map(|dynamic| &dynamic.info)
    );
    for (tag, names) in [
        (dynamic::DT_NEEDED, &theirs.libraries),
        (dynamic::DT_RPATH, &theirs.rpaths),
        (dynamic::DT_RUNPATH, &theirs.runpaths),
    ] {
        let mut ours = ours.dynamic_strings(tag);
        assert!(names.iter().all(|&name| same(ours.next(), Some(name))));
        assert!(ours.next().is_none());
    }
    assert!(ours.dynsyms.iter().eq(theirs.dynsyms.iter()));
    // The bytes and the count of each section, read by goblin's own iterator on both sides.
    assert_eq!(
        ours.verdef.map(|s| format!("{s:?}")),
        theirs.verdef.map(|s| format!("{s:?}"))
    );
    assert_eq!(
        ours.verneed.map(|s| format!("{s:?}")),
        theirs.verneed.map(|s| format!("{s:?}"))
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    const STRINGS: &[u8] =
        "\0.shstrtab\0libc.so.6\0/opt/é:/lib\0liba.so\0GLIBC_2.5\0dlopen\0tail".as_bytes();

    fn string(name: &str) -> u64 {
        let text = std::str::from_utf8(STRINGS).unwrap();
        text.find(name).unwrap() as u64
    }

    fn put(out: &mut Vec<u8>, little: bool, size: usize, values: &[u64]) {
        for value in values {
            if little {
                out.extend(&value.to_le_bytes()[..size]);
            } else {
                out.extend(&value.to_be_bytes()[8 - size..]);
            }
        }
    }

    // The ELF header and the program headers, for the section headers at `sections`.
    fn headers(
        is_64: bool,
        little: bool,
        machine: u16,
        sections: u64,
        segments: [(u64, (u64, u64)); 3],
    ) -> Vec<u8> {
        let word = if is_64 { 8 } else { 4 };
        let [ehsize, phsize, shsize] = if is_64 { [64, 56, 64] } else { [52, 32, 40] };
        let mut head = b"\x7fELF".to_vec();
        head.extend([1 + u8::from(is_64), 2 - u8::from(little), 1]);
        head.resize(16, 0);
        put(&mut head, little, 2, &[3, machine.into()]);
        put(&mut head, little, 4, &[1]);
        put(&mut head, little, word, &[0, ehsize, sections]);
        put(&mut head, little, 4, &[0]);
        let counts = [ehsize, phsize, 3, shsize, 7, 1];
        put(&mut head, little, 2, &counts);
        for (kind, (offset, size)) in segments {
            let place = [offset, offset, offset, size, size];
            put(&mut head, little, 4, &[kind]);
            if is_64 {
                put(&mut head, little, 4, &[5]);
            }
            put(&mut head, little, word, &place);
            if !is_64 {
                put(&mut head, little, 4, &[5]);
            }
            put(&mut head, little, word, &[8]);
        }
        head
    }

    // A shared object with each part that the reader looks at, in either class and byte order.
    fn sample(is_64: bool, little: bool, machine: u16, gnu_hash: bool) -> Vec<u8> {
        let word = if is_64 { 8 } else { 4 };
        let (ehsize, phsize, shsize) = if is_64 { (64, 56, 64) } else { (52, 32, 40) };
        let mut file = vec![0; ehsize + 3 * phsize];
        let mut add = |fields: &[(usize, &[u64])], raw: &[u8]| -> (u64, u64) {
            file.resize(file.len().next_multiple_of(8), 0);
            let start = file.len();
            for (size, values) in fields {
                put(&mut file, little, *size, values);
            }
            file.extend(raw);
            (start as u64, (file.len() - start) as u64)
        };

        let interp = add(&[], b"/lib/ld.so\0");
        let strings = add(&[], STRINGS);
        let symbol = |name: u64| -> Vec<(usize, Vec<u64>)> {
            if is_64 {
                vec![
                    (4, vec![name]),
                    (1, vec![0x12, 0]),
                    (2, vec![1]),
                    (8, vec![0, 0]),
                ]
            } else {
                vec![(4, vec![name, 0, 0]), (1, vec![0x12, 0]), (2, vec![1])]
            }
        };
        let symbols: Vec<_> = [0, string("dlopen"), string("tail")]
            .into_iter()
            .flat_map(symbol)
            .collect();
        let symbols: Vec<_> = symbols.iter().map(|(n, v)| (*n, v.as_slice())).collect();
        let symbols = add(&symbols, b"");
        // Either table covers the three symbols.
        let hash = if gnu_hash {
            add(&[(4, &[1, 1, 1, 0]), (word, &[0]), (4, &[1, 2, 3])], b"")
        } else if machine == header::EM_S390 {
            add(&[(4, &[1, 0, 3])], b"")
        } else {
            add(&[(4, &[1, 3, 0])], b"")
        };
        let info = if machine == header::EM_MIPS {
            2
        } else if is_64 {
            2 << 32
        } else {
            2 << 8
        };
        let rela = add(&[(word, &[0, info, 0])], b"");
        let version = string("GLIBC_2.5");
        let verdef = add(&[(2, &[1, 0, 1, 1]), (4, &[0, 20, 0, version, 0])], b"");
        let need = [(2, &[1, 1][..]), (4, &[string("libc.so.6"), 16, 0, 0])];
        let aux = [(2, &[0, 2][..]), (4, &[version, 0])];
        let verneed = add(&[need, aux].concat(), b"");
        let versym = add(&[(2, &[0, 1, 1])], b"");
        let hash_tag = if gnu_hash { 0x6fff_fef5 } else { 4 };
        let entries = [
            [5, strings.0],
            [10, strings.1],
            [6, symbols.0],
            [hash_tag, hash.0],
            [7, rela.0],
            [8, rela.1],
            [14, string("liba.so")],
            [1, string("libc.so.6")],
            [1, 9999],
            [15, string("/opt")],
            [29, string("/lib")],
            [30, 8],
            [0, 0],
            [1, string("tail")],
        ];
        let dynamic = add(&[(word, &entries.concat())], b"");

        let mut sections = Vec::new();
        for (kind, (offset, size), info, entry) in [
            (0, (0, 0), 0, 0),
            (3, strings, 0, 0),
            (SHT_SYMTAB, symbols, 0, if is_64 { 24 } else { 16 }),
            (SHT_RELA, rela, 0, 0),
            (SHT_GNU_VERDEF, verdef, 1, 0),
            (SHT_GNU_VERNEED, verneed, 1, 0),
            (SHT_GNU_VERSYM, versym, 0, 2),
        ] {
            sections.extend([
                (4, vec![string(".shstrtab"), kind.into()]),
                (word, vec![0, 0, offset, size]),
                (4, vec![1, info]),
                (word, vec![1, entry]),
            ]);
        }
        let sections: Vec<_> = sections.iter().map(|(n, v)| (*n, v.as_slice())).collect();
        let table = add(&sections, b"");
        assert_eq!(table.1, 7 * shsize);

        let whole = (0, file.len() as u64);
        let segments = [(1, whole), (3, interp), (2, dynamic)];
        let head = headers(is_64, little, machine, table.0, segments);
        file[..head.len()].copy_from_slice(&head);
        file
    }

    fn samples() -> Vec<Vec<u8>> {
        let mut all = Vec::new();
        for is_64 in [true, false] {
            for little in [true, false] {
                all.push(sample(is_64, little, header::EM_X86_64, true));
                all.push(sample(is_64, little, header::EM_X86_64, false));
            }
        }
        all.push(sample(true, true, header::EM_MIPS, false));
        all.push(sample(true, false, header::EM_S390, false));
        all
    }

    #[test]
    fn each_part_of_a_file_is_read_in_every_class_and_byte_order() {
        for file in samples() {
            assert_reads_as_goblin(&file);
            let elf = Elf::parse(&file).unwrap();
            assert_eq!(elf.interpreter, Some("/lib/ld.so"));
            assert_eq!(elf.soname, Some("liba.so"));
            let names = |tag| elf.dynamic_strings(tag).collect::<Vec<_>>();
            assert_eq!(names(dynamic::DT_NEEDED), ["libc.so.6"]);
            assert_eq!(names(dynamic::DT_RPATH), ["/opt/é:/lib"]);
            assert_eq!(names(dynamic::DT_RUNPATH), ["/lib"]);
            let symbols = elf.dynsyms.iter();
            let symbols: Vec<_> = symbols.map(|s| elf.dynstrtab.get_at(s.st_name)).collect();
            assert_eq!(symbols, [Some(""), Some("dlopen"), Some("tail")]);
            assert_eq!(elf.sections.iter().count(), 7);
            assert!(elf.verdef.is_some() && elf.verneed.is_some());
        }
    }

    // Damage in any field is accepted or refused as goblin does, and reads the same.
    #[test]
    fn a_damaged_file_reads_as_goblin_reads_it() {
        for file in samples() {
            for len in 0..file.len() {
                assert_reads_as_goblin(&file[..len]);
            }
            let mut damaged = file.clone();
            for (at, &byte) in file.iter().enumerate() {
                for value in [0, 1, byte.wrapping_add(1), byte ^ 0x80] {
                    damaged[at] = value;
                    assert_reads_as_goblin(&damaged);
                }
                // A whole field of the largest value.
                for size in [1, 2, 4, 8] {
                    let field = at..file.len().min(at + size);
                    damaged[field.clone()].fill(0xff);
                    assert_reads_as_goblin(&damaged);
                    damaged[field.clone()].copy_from_slice(&file[field]);
                }
            }
        }
        // Of two symbol tables the last counts, so the damage in the first is not seen.
        let mut two = sample(true, true, header::EM_X86_64, true);
        let first = two.len() - 6 * 64;
        two[first + 4] = 2; // SHT_SYMTAB
        two[first + 56] = 1; // more symbols than the file can hold
        assert_reads_as_goblin(&two);
        assert!(Elf::parse(&two).is_ok());
    }

    #[test]
    fn the_programs_and_libraries_of_this_host_read_as_goblin_reads_them() {
        let mut read = 0;
        for dir in [
            "/usr/bin",
            "/usr/lib",
            "/lib64",
            "/usr/lib/x86_64-linux-gnu",
        ] {
            for entry in std::fs::read_dir(dir).into_iter().flatten().take(400) {
                let path = entry.unwrap().path();
                let small =
                    std::fs::metadata(&path).is_ok_and(|m| m.is_file() && m.len() < 1 << 18);
                if let Some(bytes) = small.then(|| std::fs::read(&path).ok()).flatten() {
                    assert_reads_as_goblin(&bytes);
                    read += usize::from(bytes.starts_with(header::ELFMAG));
                }
            }
        }
        assert!(read > 0, "no ELF file found on this host");
    }

    #[test]
    fn a_string_runs_over_blocks_to_its_nul_or_the_end_of_the_table() {
        let long = "x".repeat(3 * BLOCK);
        for table in [
            format!("{long}\0b\0{long}"),
            format!("\0{long}\0{long}\0"),
            "y".repeat(BLOCK - 1) + "\0",
            "z".repeat(BLOCK),
            String::new(),
        ] {
            let ours = Strtab::parse(table.as_bytes(), 0, table.len() as u64).unwrap();
            let theirs =
                goblin::strtab::Strtab::parse(table.as_bytes(), 0, table.len(), 0).unwrap();
            for offset in (0..table.len() + 2).chain([usize::MAX]) {
                assert_eq!(ours.get_at(offset), theirs.get_at(offset), "{offset}");
            }
        }
    }

    // One string for each byte of the table: goblin's list takes 24 MiB here.
    #[test]
    fn a_table_of_nul_bytes_takes_no_entry_for_each_string() {
        let table = vec![0; 1 << 20];
        let strtab = Strtab::parse(&table, 0, 1 << 20).unwrap();
        assert_eq!(strtab.nuls.len(), (1 << 20) / BLOCK);
        assert_eq!(strtab.get_at(1 << 19), Some(""));
    }
}
