//! The ELF reader of the resolver, `lint` and the loader cache. It accepts the files that
//! goblin's `Elf::parse` accepts and reads the same facts from them, mostly by goblin's own
//! parsers. One fact differs: the loader path can end earlier (`plain_path`). The string tables, the
//! dynamic entries and the hash tables are read here. `Elf::parse` also keeps a list of every string
//! of the string tables, 24 bytes for one that can take 1 byte in the file, and a copy of each section
//! header and dynamic entry. This reader finds them in the file when asked, so it holds little besides
//! the file's bytes.

use goblin::container::{Container, Ctx, Endian};
use goblin::elf::dynamic::{self, Dyn, DynamicInfo};
use goblin::elf::reloc::RelocSection;
use goblin::elf::section_header::{
    SHN_XINDEX, SHT_GNU_VERDEF, SHT_GNU_VERNEED, SHT_GNU_VERSYM, SHT_REL, SHT_RELA, SHT_SYMTAB,
};
use goblin::elf::symver::{VerdefSection, VerneedSection, VersymSection};
use goblin::elf::{header, program_header, Header, ProgramHeader, SectionHeader, Sym, Symtab};
use goblin::error::{Error, Result};
use std::cell::OnceCell;
use std::ffi::CStr;

/// Why the kernel starts no program through a `PT_INTERP` entry, or this reader reads none in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoaderFault {
    /// Its last byte is not NUL, so the kernel refuses the file.
    NoNul,
    /// It is relative and not UTF-8, so `interpreter` leaves it out.
    NotUtf8,
}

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
    /// Whether `plain_path` gave `interpreter`.
    pub(crate) plain_loader: bool,
    pub(crate) loader_fault: Option<LoaderFault>,
    pub verdef: Option<VerdefSection<'a>>,
    pub verneed: Option<VerneedSection<'a>>,
    pub is_64: bool,
    pub little_endian: bool,
    bytes: &'a [u8],
    // Of `bytes`, as `Strtab::nuls`, and what `runs` finds. Few files need the first.
    nuls: OnceCell<Vec<usize>>,
    runs: OnceCell<Vec<Run>>,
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
        let entry = program_headers
            .iter()
            .rfind(|ph| ph.p_type == program_header::PT_INTERP && ph.p_filesz != 0);
        let raw = entry.and_then(|ph| part(bytes, ph.p_offset, ph.p_filesz));
        let plain = raw.and_then(plain_path);
        let interpreter = plain
            .or_else(|| entry.and_then(|ph| part(bytes, ph.p_offset, ph.p_filesz - 1)))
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
            plain_loader: plain.is_some(),
            loader_fault: raw.and_then(loader_fault),
            verdef,
            verneed,
            is_64,
            little_endian,
            bytes,
            nuls: OnceCell::new(),
            runs: OnceCell::new(),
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
        // The loader finds the table by its address, and this reader by its offset.
        let table = |ph: &ProgramHeader| (ph.p_offset, ph.p_vaddr, ph.p_filesz);
        if !same_paths(bytes, &self.program_headers) {
            Some("PT_INTERP")
        } else if differ(program_header::PT_DYNAMIC, &|a, b| table(a) == table(b)) {
            Some("PT_DYNAMIC")
        } else {
            None
        }
    }

    /// An absolute `PT_INTERP` path that the kernel takes and that is not UTF-8, so `interpreter`
    /// leaves it out. Only one with a NUL at its end and a `/` at its start counts: in a separate
    /// debug file, the entry can lead to any bytes. It reads the first entry, because
    /// `ambiguous_entry` refuses another one that differs.
    pub(crate) fn unreadable_interpreter(&self, bytes: &'a [u8]) -> Option<&'a [u8]> {
        let is_interp = |ph: &&ProgramHeader| ph.p_type == program_header::PT_INTERP;
        let entry = self.program_headers.iter().find(is_interp)?;
        let entry = part(bytes, entry.p_offset, entry.p_filesz)?;
        let path = plain_path(entry).or_else(|| entry.strip_suffix(b"\0"))?;
        (path.starts_with(b"/") && std::str::from_utf8(path).is_err()).then_some(path)
    }

    /// Why a loader could read other dynamic entries than this reader, or other names or symbols, if
    /// one could. A loader finds each table by its address, and takes the entries up to the first
    /// `DT_NULL` and a name up to its NUL. Neither `p_filesz` nor `DT_STRSZ` ends them.
    pub(crate) fn tables_differ(&self, bytes: &[u8]) -> Option<String> {
        self.tables_differ_for(bytes, self.header.e_machine == header::EM_X86_64)
    }

    /// As `tables_differ`, for what only musl does on arm64. A glibc pack or `lint` took such a
    /// file before musl packed there, so only the musl walk refuses it.
    pub(crate) fn musl_differs(&self, bytes: &[u8]) -> Option<String> {
        let is_arm64 = self.header.e_machine == header::EM_AARCH64;
        is_arm64
            .then(|| self.tables_differ_for(bytes, true))
            .flatten()
    }

    // With `musl`, also by the rules of its loader that glibc and the kernel do not share.
    fn tables_differ_for(&self, bytes: &[u8], musl: bool) -> Option<String> {
        // musl steps through the program headers of a library by this size. The kernel and glibc
        // refuse any other than the standard one. An object file has no program header, and 0 here.
        let step = usize::from(self.header.e_phentsize);
        if step != ProgramHeader::size(self.sections.ctx) && !self.program_headers.is_empty() {
            return Some(format!(
                "its header gives a program header the size of {step} bytes, which is not the \
                 standard size, so a loader can read others"
            ));
        }
        if self.moves_headers() {
            return Some(
                "the loader can read its program headers, or what they name, from another place"
                    .into(),
            );
        }
        let dynamic = self.dynamic.as_ref()?;
        let is_dynamic = |ph: &&ProgramHeader| ph.p_type == program_header::PT_DYNAMIC;
        let table = self.program_headers.iter().find(is_dynamic)?;
        let (address, size) = (table.p_vaddr, table.p_filesz);
        if size == 0 && !self.is_zeroed(address, musl)
            || size != 0 && self.reads_on(bytes, table, musl)
        {
            return Some(
                "a loader can read more dynamic entries than the size of its PT_DYNAMIC program \
                 header covers"
                    .into(),
            );
        }
        if size != 0 && self.is_elsewhere(address, table.p_offset, size) {
            return Some(
                "the address and the file offset of its PT_DYNAMIC program header can lead to \
                 different bytes"
                    .into(),
            );
        }
        let names = self.dynstrtab.text.len();
        let symbols = self.dynsyms.len() * Sym::size(dynamic.ctx.container);
        let info = &dynamic.info;
        for (tag, name, offset, size) in [
            (dynamic::DT_STRTAB, "DT_STRTAB", info.strtab, names),
            (dynamic::DT_SYMTAB, "DT_SYMTAB", info.symtab, symbols),
        ] {
            let entry = dynamic.entries().filter(|entry| entry.d_tag == tag).last();
            let address = entry.map_or(0, |entry| entry.d_val);
            if size != 0 && self.is_elsewhere(address, offset as u64, size as u64) {
                return Some(format!(
                    "the address in its {name} entry can lead to other bytes than its place in \
                     the file"
                ));
            }
        }
        let mut names = dynamic.entries().filter(is_name);
        let cut = names.any(|entry| !self.dynstrtab.ends_at_nul(at(entry.d_val)));
        (cut && self.has_places(bytes, || dynamic.entries(), musl))
            .then(|| "a name of its dynamic entries does not end in its string table".into())
    }

    /// Whether the loader of a program can read other program headers than this reader. It reads them
    /// at the address that the kernel gives it, and takes the load address from the difference to
    /// `PT_PHDR`, so another value there moves every table. A kernel before 5.18 counts from the
    /// first segment, a newer one from the last that holds the headers.
    fn moves_headers(&self) -> bool {
        let of = |kind| {
            self.program_headers
                .iter()
                .filter(move |ph| ph.p_type == kind)
        };
        let loads = self.loads();
        // The kernel starts no program whose `PT_INTERP` is empty, as in some separate debug files.
        if !of(program_header::PT_INTERP).any(|ph| ph.p_filesz != 0) || loads.is_empty() {
            return false;
        }
        let start = self.header.e_phoff;
        let size = u64::from(self.header.e_phentsize) * u64::from(self.header.e_phnum);
        let holds =
            |ph: &&&ProgramHeader| ph.p_offset <= start && start - ph.p_offset < ph.p_filesz;
        [loads.first(), loads.iter().rfind(holds)].iter().any(|ph| {
            let address = ph.map_or(0, |ph| start.wrapping_add(moved_by(ph)));
            self.is_elsewhere(address, start, size)
                || of(program_header::PT_PHDR).any(|ph| ph.p_vaddr != address)
        })
    }

    fn loads(&self) -> Vec<&ProgramHeader> {
        let is_load = |ph: &&ProgramHeader| ph.p_type == program_header::PT_LOAD;
        self.program_headers.iter().filter(is_load).collect()
    }

    /// The page sizes of the machine's kernels.
    fn page_sizes(&self) -> &'static [u64] {
        use header::{EM_386, EM_ARM, EM_RISCV, EM_S390, EM_X86_64};
        match self.header.e_machine {
            EM_386 | EM_ARM | EM_RISCV | EM_S390 | EM_X86_64 => &[0x1000],
            _ => &[0x1000, 0x4000, 0x1_0000],
        }
    }

    /// Whether a loader finds a zero, so no entry, at the address of a `PT_DYNAMIC` with no size: a
    /// segment with no bytes in the file holds it, as in a separate debug file, and no later one is
    /// on its page. musl zeroes only a segment that is writable.
    fn is_zeroed(&self, address: u64, musl: bool) -> bool {
        let loads = self.loads();
        let zeroes = |ph: &ProgramHeader| {
            ph.p_filesz == 0
                && ph.p_vaddr <= address
                && address.saturating_add(8) <= end(ph, ph.p_memsz)
                && (ph.is_write() || !musl)
        };
        let Some(holder) = loads.iter().rposition(|ph| zeroes(ph)) else {
            return loads.is_empty();
        };
        !loads[holder + 1..].iter().any(|ph| {
            let on_its_page = |page: &u64| {
                let last = mapped_to(ph).saturating_sub(1);
                (ph.p_vaddr / page..=last / page).contains(&(address / page))
            };
            self.page_sizes().iter().any(on_its_page)
        })
    }

    /// Whether a loader reads on past a dynamic table that holds no `DT_NULL`, to entries that it
    /// can use. This reader follows it only to the end of the segment's bytes in the file. An entry
    /// that they cut, or a run that they do not end, is refused, unless only zeros can follow.
    fn reads_on(&self, bytes: &[u8], table: &ProgramHeader, musl: bool) -> bool {
        let Some(dynamic) = &self.dynamic else {
            return false;
        };
        let size = Dyn::size(dynamic.ctx.container);
        let read = dynamic.entries().count();
        if (read + 1) * size <= dynamic.table.len() {
            return false;
        }
        let loads = self.loads();
        let last = end(table, table.p_filesz - 1);
        let holds = |ph: &&&ProgramHeader| ph.p_vaddr <= last && last < held_to(ph);
        // `is_elsewhere` refuses a table that no segment holds.
        let Some(holder) = loads.iter().rfind(holds) else {
            return false;
        };
        let filled = held_to(holder);
        let rest = bytes.get(at(table.p_offset)..).unwrap_or_default();
        let rest = &rest[..rest.len().min(at(filled - table.p_vaddr))];
        let run = || {
            let entry = |raw: &[u8]| {
                let mut whole = [0; 16];
                whole[..raw.len()].copy_from_slice(raw);
                dynamic_entry(&whole[..size], dynamic.ctx)
            };
            let entries = rest.chunks(size).map(entry);
            entries.take_while(|entry| entry.d_tag != dynamic::DT_NULL)
        };
        let count = run().count();
        let to = (count + 1) * size;
        // The holder's own zeros can end the run, up to its last page, if no other segment is there.
        let stop = end(table, to as u64);
        let zeroes = holder.p_memsz > holder.p_filesz && holder.is_write();
        let is_zero = |page: &u64| {
            let pages = |ph: &ProgramHeader| ph.p_vaddr / page..mapped_to(ph).div_ceil(*page);
            // The file can end before the bytes of the holder do.
            let first = end(table, rest.len() as u64) / page;
            let past = stop.div_ceil(*page);
            let is_there = |ph: &&ProgramHeader| pages(ph).start < past && first < pages(ph).end;
            zeroes
                && past <= pages(holder).end
                && loads.iter().filter(|ph| is_there(ph)).count() == 1
        };
        to > rest.len() && !self.page_sizes().iter().all(is_zero)
            || count > read
                && run().any(|entry| counts(&entry))
                && self.has_places(bytes, run, musl)
            || self.is_elsewhere(table.p_vaddr, table.p_offset, to.min(rest.len()) as u64)
    }

    /// Whether the names of these entries lie in the pages of the segments, so that a loader can go
    /// on with them. In a separate debug file, the table can be any bytes, which seldom do. With no
    /// `DT_STRTAB`, glibc stops, and musl reads the names from address 0. Then they also have to be
    /// text.
    fn has_places<I>(&self, bytes: &[u8], entries: impl Fn() -> I, musl: bool) -> bool
    where
        I: Iterator<Item = Dyn>,
    {
        let loads = self.loads();
        // A loader maps whole pages, of 64 KiB at most.
        let page = |address: u64| address / 0x1_0000;
        let lowest = loads.iter().map(|ph| page(ph.p_vaddr)).min();
        let highest = loads.iter().map(|ph| page(mapped_to(ph))).max();
        let pages = lowest.unwrap_or(1)..=highest.unwrap_or(0);
        let is = |tag| move |entry: &Dyn| entry.d_tag == tag;
        let table = entries().filter(is(dynamic::DT_STRTAB)).last();
        let word = self.word();
        let start = table.as_ref().map_or(0, |entry| entry.d_val);
        let mut names = entries()
            .filter(is(dynamic::DT_NEEDED))
            .map(|entry| start.wrapping_add(entry.d_val) & word);
        if table.is_some() {
            // Its own address need not lie there, and a stray DT_SONAME is no sign of a real table.
            let used = |entry: Dyn| counts(&entry) && entry.d_tag != dynamic::DT_SONAME;
            return names.all(|name| pages.contains(&page(name)))
                && (pages.contains(&page(start)) || entries().any(used));
        }
        let is_text = |name: u64| {
            let holds = |ph: &&&ProgramHeader| ph.p_vaddr <= name && name < end(ph, ph.p_filesz);
            let offset = loads
                .iter()
                .find(holds)
                .map(|ph| name.wrapping_sub(moved_by(ph)));
            let text = offset.and_then(|offset| bytes.get(at(offset)..));
            let text = text.and_then(|rest| CStr::from_bytes_until_nul(rest).ok()?.to_str().ok());
            text.is_some_and(|text| !text.is_empty() && !text.contains(char::is_control))
        };
        let mut names = names.take(16).peekable();
        musl && names.peek().is_some() && names.all(is_text)
    }

    /// Whether `address` can hold other bytes than the `size` bytes at `offset`. More than one
    /// segment can hold them, as after `patchelf`.
    fn is_elsewhere(&self, address: u64, offset: u64, size: u64) -> bool {
        const PARTS: usize = 8; // more than a genuine file needs, so that the time stays linear
        let loads = self.loads();
        let shift = address.wrapping_sub(offset);
        let (mut from, to) = (address, address.saturating_add(size));
        for _ in 0..PARTS {
            let holds = |ph: &&ProgramHeader| {
                moved_by(ph) == shift && ph.p_vaddr <= from && from < held_to(ph)
            };
            let holder = loads.iter().rposition(holds);
            let Some(holder) = holder.filter(|_| shift.is_multiple_of(0x1000)) else {
                return !loads.is_empty();
            };
            let part = to.min(held_to(loads[holder]));
            if self.can_change(&loads, holder, from, part) {
                return true;
            }
            if part == to {
                return false;
            }
            from = part;
        }
        true
    }

    /// Whether the bytes of the segment `holder` between two addresses can change. The kernel and
    /// the loaders of glibc and musl map the segments in order, by whole pages, so only one after
    /// the holder can change them. It zeroes its last page past its bytes, if it is larger in
    /// memory. But musl maps a library's file once for the first entry with the lowest address, and
    /// no segment that starts on that page again. If the holder does, that entry gives the bytes,
    /// and each other segment can change them. musl also loads a segment whose offset does not fit
    /// its page, from other bytes. A file with no `PT_LOAD` does not load.
    fn can_change(&self, loads: &[&ProgramHeader], holder: usize, from: u64, to: u64) -> bool {
        let same = |ph: &ProgramHeader| moved_by(ph) == moved_by(loads[holder]);
        let lowest = loads.iter().min_by_key(|ph| ph.p_vaddr);
        // A file loads only where its segments fit the pages, but musl does not check that. What
        // only musl does counts for 4 KiB pages: a genuine arm64 file can look like that on a
        // larger page, where musl would misread it.
        self.page_sizes().iter().any(|page| {
            let shares_a_page = |ph: &ProgramHeader| {
                let last = mapped_to(ph).saturating_add(page - 1);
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
            (*page == 0x1000 || loads.iter().all(|ph| moved_by(ph).is_multiple_of(*page)))
                && (reused.is_some_and(|ph| !same(ph))
                    || loads[first..]
                        .iter()
                        .any(|ph| shares_a_page(ph) && !keeps(ph)))
        })
    }

    /// Each dynamic symbol with its name as a loader reads it: from its address to the next NUL, also
    /// past `DT_STRSZ`. A name whose place in memory is not certain ends with the string table, or is
    /// left out if it starts past it.
    pub fn symbols(&self) -> impl Iterator<Item = (Sym, &'a [u8])> + '_ {
        let strings = self.strings_address();
        self.dynsyms.iter().filter_map(move |symbol| {
            let name = self.loaded_name(strings, symbol.st_name)?;
            Some((symbol, name))
        })
    }

    /// The name of the dynamic entry `entry` as a loader reads it, by the rules of `symbols`.
    pub(crate) fn entry_name(&self, entry: &Dyn) -> Option<&'a [u8]> {
        self.loaded_name(self.strings_address(), at(entry.d_val))
    }

    fn strings_address(&self) -> Option<u64> {
        let is_strtab = |entry: &Dyn| entry.d_tag == dynamic::DT_STRTAB;
        let entries = self.dynamic.iter().flat_map(Dynamic::entries);
        entries.filter(is_strtab).last().map(|entry| entry.d_val)
    }

    fn loaded_name(&self, strings: Option<u64>, offset: usize) -> Option<&'a [u8]> {
        let address = strings.filter(|_| !self.dynstrtab.ends_at_nul(offset));
        address
            .and_then(|start| self.string_at(start.wrapping_add(offset as u64) & self.word()))
            .or_else(|| self.dynstrtab.get_at(offset).map(str::as_bytes))
    }

    /// The name that the loader of a program takes for itself, if it is not `interpreter`. The kernel
    /// reads the path at the file offset of `PT_INTERP`, and the loader at its address.
    pub(crate) fn loader_name(&self) -> Option<&'a [u8]> {
        let is_interp = |ph: &&ProgramHeader| ph.p_type == program_header::PT_INTERP;
        let entry = self.program_headers.iter().rfind(is_interp)?;
        let run = self.run_at(entry.p_vaddr)?;
        if run.offset_of(entry.p_vaddr) == at(entry.p_offset) {
            return None;
        }
        let name = self.string_at(entry.p_vaddr);
        name.filter(|name| self.interpreter.map(str::as_bytes) != Some(name))
    }

    // The largest address of the file's class.
    fn word(&self) -> u64 {
        if self.is_64 {
            u64::MAX
        } else {
            u32::MAX.into()
        }
    }

    // The string at `address`, if a run holds all of it.
    fn string_at(&self, address: u64) -> Option<&'a [u8]> {
        let run = self.run_at(address)?;
        let (start, stop) = (run.offset_of(address), run.offset_of(run.end));
        if start >= self.bytes.len() {
            return None;
        }
        let nuls = self.nuls.get_or_init(|| nul_index(self.bytes));
        let nul = next_nul(self.bytes, nuls, start);
        // Zeros follow the end of the file, up to the end of its last page.
        let ends = nul < stop || run.zero_after;
        ends.then(|| self.bytes.get(start..nul.min(stop))).flatten()
    }

    fn run_at(&self, address: u64) -> Option<&Run> {
        let runs = self.runs.get_or_init(|| self.runs());
        let run = runs.get(runs.partition_point(|run| run.end <= address))?;
        (run.start <= address).then_some(run)
    }

    // The parts of memory that hold the same bytes of the file for the kernel and each loader, in
    // order. `can_change` gives one answer between two edges of the segments and their pages.
    fn runs(&self) -> Vec<Run> {
        // A kernel starts no program with more than 64 KiB of program headers.
        const LOADS_MAX: usize = 0x1_0000 / 56;
        let loads = self.loads();
        if loads.len() > LOADS_MAX {
            return Vec::new();
        }
        let pages = self.page_sizes();
        let mut edges = Vec::new();
        for ph in &loads {
            for edge in [ph.p_vaddr, end(ph, ph.p_filesz), end(ph, ph.p_memsz)] {
                let down = pages.iter().map(|page| edge / page * page);
                let up = pages
                    .iter()
                    .map(|page| edge.div_ceil(*page).saturating_mul(*page));
                edges.extend(down.chain(up).chain([edge]));
            }
        }
        edges.sort_unstable();
        edges.dedup();

        let mut runs: Vec<Run> = Vec::new();
        for (start, stop) in edges.iter().zip(edges.iter().skip(1)) {
            let holds = |ph: &&ProgramHeader| pages_from_file(ph).contains(start);
            let Some(holder) = loads.iter().rposition(holds) else {
                continue;
            };
            let shift = moved_by(loads[holder]);
            if !shift.is_multiple_of(0x1000) || self.can_change(&loads, holder, *start, *stop) {
                continue;
            }
            // The holder alone brings the page after its bytes, and zeroes it.
            let zeroes = |ph: &ProgramHeader| {
                *stop == end(ph, ph.p_filesz) && ph.p_memsz > ph.p_filesz && ph.is_write()
            };
            let page = pages.iter().max().map_or(0x1000, |page| *page);
            let is_there = |ph: &&&ProgramHeader| {
                ph.p_vaddr / page <= stop / page && stop / page * page < mapped_to(ph)
            };
            let zero_after = zeroes(loads[holder]) && loads.iter().filter(is_there).count() == 1;
            match runs.last_mut() {
                Some(last) if last.end == *start && last.shift == shift => {
                    (last.end, last.zero_after) = (*stop, zero_after);
                }
                _ => runs.push(Run {
                    start: *start,
                    end: *stop,
                    shift,
                    zero_after,
                }),
            }
        }
        runs
    }

    /// The vendor name, with its NUL, and the type of each note in the `PT_NOTE` segments, which are
    /// still there after `strip`.
    pub(crate) fn notes(&self) -> impl Iterator<Item = (&'a [u8], u64)> + '_ {
        // Thousands of segments can hold the same bytes, so a cap keeps the time linear.
        const NOTES_MAX: usize = 0x1_0000;
        let le = Endian::from(self.little_endian);
        self.program_headers
            .iter()
            .filter(|ph| ph.p_type == program_header::PT_NOTE)
            .filter_map(|ph| part(self.bytes, ph.p_offset, ph.p_filesz))
            // A linker can put notes padded to 4 and to 8 bytes in one segment, so its own alignment
            // does not settle how to step through it.
            .flat_map(|notes| [(notes, 4), (notes, 8)])
            .flat_map(move |(mut rest, align)| {
                std::iter::from_fn(move || {
                    // Each is a 32-bit word in both classes, so the sums fit a `u64`.
                    let word = |offset| part(rest, offset, 4).map(|raw| number(raw, le));
                    let (name, text, kind) = (word(0)?, word(4)?, word(8)?);
                    let start = (12 + name).next_multiple_of(align);
                    part(rest, start, text)?;
                    let name = part(rest, 12, name)?;
                    let next = (start + text).next_multiple_of(align);
                    rest = rest.get(at(next)..).unwrap_or_default();
                    Some((name, kind))
                })
            })
            .take(NOTES_MAX)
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

// The path that the kernel opens for the bytes of a `PT_INTERP` entry: up to the first NUL. The kernel
// takes at most 4096 bytes that end with a NUL. `None` if it does not take them, and also for a relative
// path or one that ends like a folder, which the walk of a root would read as a file. Of those,
// `interpreter` keeps all but the last byte, as goblin does of each.
fn plain_path(entry: &[u8]) -> Option<&[u8]> {
    let entry = entry.strip_suffix(b"\0").filter(|path| path.len() < 4096)?;
    let path = entry.split(|byte| *byte == 0).next()?;
    let is_file = path.starts_with(b"/") && !path.ends_with(b"/") && !path.ends_with(b"/.");
    is_file.then_some(path)
}

fn loader_fault(entry: &[u8]) -> Option<LoaderFault> {
    let Some(path) = entry.strip_suffix(b"\0") else {
        return Some(LoaderFault::NoNul);
    };
    // `unreadable_interpreter` has the absolute ones.
    let unread = !path.starts_with(b"/") && std::str::from_utf8(path).is_err();
    unread.then_some(LoaderFault::NotUtf8)
}

// Whether each `PT_INTERP` entry names the same bytes. A file can hold thousands of long paths that
// overlap, so this reads each byte of the file only a few times.
fn same_paths(bytes: &[u8], headers: &[ProgramHeader]) -> bool {
    let entries = headers
        .iter()
        .filter(|ph| ph.p_type == program_header::PT_INTERP);
    let mut paths = entries.map(|ph| (at(ph.p_offset), part(bytes, ph.p_offset, ph.p_filesz)));
    let Some((first, path)) = paths.next() else {
        return true;
    };
    let len = path.map(<[u8]>::len);
    let mut offsets = vec![first];
    for (offset, other) in paths {
        if other.map(<[u8]>::len) != len {
            return false;
        }
        offsets.push(offset);
    }
    // Entries that all lie outside the file name nothing.
    let Some(len) = len else {
        return true;
    };
    offsets.sort_unstable();
    offsets.dedup();
    // Two equal paths that start `shift` bytes apart repeat every `shift` bytes. A path that repeats
    // every `a` and every `b` bytes, both less than half of it, repeats every gcd(a, b) bytes too. So
    // few steps compare a whole path, and the others only the bytes that the last path did not hold.
    let mut period = 0;
    offsets.windows(2).all(|pair| {
        let shift = pair[1] - pair[0];
        let repeats = period != 0 && shift < len && shift.is_multiple_of(period);
        let known = if repeats { len - shift } else { 0 };
        let [one, other] = [pair[0], pair[1]].map(|offset| &bytes[offset + known..offset + len]);
        if shift < len / 2 {
            period = gcd(period, shift);
        }
        one == other
    })
}

fn gcd(mut a: usize, mut b: usize) -> usize {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

// A part of memory that holds bytes of the file.
#[derive(Debug)]
struct Run {
    start: u64,
    end: u64,
    // As `moved_by`.
    shift: u64,
    // Whether a zero follows it.
    zero_after: bool,
}

impl Run {
    fn offset_of(&self, address: u64) -> usize {
        at(address.wrapping_sub(self.shift))
    }
}

// The addresses to which a segment brings bytes of the file, by whole pages of the smallest size. If
// it is larger in memory, zeros follow its own bytes.
fn pages_from_file(ph: &ProgramHeader) -> std::ops::Range<u64> {
    const PAGE: u64 = 0x1000;
    if ph.p_filesz == 0 || ph.p_memsz == 0 {
        return 0..0;
    }
    let stop = if ph.p_memsz > ph.p_filesz {
        held_to(ph)
    } else {
        held_to(ph).div_ceil(PAGE).saturating_mul(PAGE)
    };
    ph.p_vaddr / PAGE * PAGE..stop
}

// How far a segment is in memory from its place in the file.
fn moved_by(ph: &ProgramHeader) -> u64 {
    ph.p_vaddr.wrapping_sub(ph.p_offset)
}

fn end(ph: &ProgramHeader, size: u64) -> u64 {
    ph.p_vaddr.saturating_add(size)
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
        let ctx = self.ctx;
        self.table
            .chunks_exact(Dyn::size(ctx.container))
            .map(move |raw| dynamic_entry(raw, ctx))
            .take_while(|entry| entry.d_tag != dynamic::DT_NULL)
    }
}

// Where the bytes of a segment end that each loader maps. musl maps no more than its size in memory.
fn held_to(ph: &ProgramHeader) -> u64 {
    end(ph, ph.p_memsz.min(ph.p_filesz))
}

// Where the memory of a segment ends. glibc maps all its bytes, even if it is smaller in memory.
fn mapped_to(ph: &ProgramHeader) -> u64 {
    end(ph, ph.p_memsz.max(ph.p_filesz))
}

// Whether the entry's value is the place of a name that this reader takes.
fn is_name(entry: &Dyn) -> bool {
    use dynamic::{DT_NEEDED, DT_RPATH, DT_RUNPATH, DT_SONAME};
    matches!(entry.d_tag, DT_NEEDED | DT_RPATH | DT_RUNPATH | DT_SONAME)
}

// Whether the entry changes what this reader says of the file.
fn counts(entry: &Dyn) -> bool {
    use dynamic::{DT_BIND_NOW, DT_FLAGS, DT_FLAGS_1};
    is_name(entry) || matches!(entry.d_tag, DT_BIND_NOW | DT_FLAGS | DT_FLAGS_1)
}

fn dynamic_entry(raw: &[u8], ctx: Ctx) -> Dyn {
    let (tag, val) = raw.split_at(raw.len() / 2);
    Dyn {
        d_tag: number(tag, ctx.le),
        d_val: number(val, ctx.le),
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
    // As `nul_index` gives them.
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
        let nuls = nul_index(table);
        Ok(Strtab { text, nuls })
    }

    // Whether the string at `offset` ends at a NUL in the table. A loader reads on to the next one.
    fn ends_at_nul(&self, offset: usize) -> bool {
        let name = self.get_at(offset);
        name.is_some_and(|name| offset + name.len() < self.text.len())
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
        self.text.get(offset..next_nul(table, &self.nuls, offset))
    }
}

// For each block, where the first NUL at or after its start is, or the end of the table.
fn nul_index(table: &[u8]) -> Vec<usize> {
    let mut next = table.len();
    let mut nuls: Vec<usize> = (0..table.len().div_ceil(BLOCK))
        .rev()
        .map(|block| {
            next = nul_in_block(table, block * BLOCK).unwrap_or(next);
            next
        })
        .collect();
    nuls.reverse();
    nuls
}

// The first NUL from `offset`, or the end of the table. `nuls` is its `nul_index`.
fn next_nul(table: &[u8], nuls: &[usize], offset: usize) -> usize {
    nul_in_block(table, offset)
        .or_else(|| nuls.get(offset / BLOCK + 1).copied())
        .unwrap_or(table.len())
}

// The first NUL from `offset` to the end of its block.
fn nul_in_block(table: &[u8], offset: usize) -> Option<usize> {
    let end = (offset / BLOCK + 1) * BLOCK;
    let rest = table.get(offset..end.min(table.len()))?;
    // A std search by words, faster than one by bytes.
    Some(offset + CStr::from_bytes_until_nul(rest).ok()?.count_bytes())
}

/// For the tests and the fuzz targets, not a stable API: panics unless this reader and goblin's
/// `Elf::parse` accept `bytes` alike and read the same facts from them. The one exception is an
/// absolute loader path that the kernel takes: goblin keeps what follows its first NUL.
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
    let is_path = |ph: &&ProgramHeader| ph.p_type == program_header::PT_INTERP && ph.p_filesz != 0;
    let entry = theirs.program_headers.iter().rfind(is_path);
    let path = match entry.and_then(|ph| part(bytes, ph.p_offset, ph.p_filesz)) {
        Some(raw @ [b'/', .., 0]) if raw.len() <= 4096 => {
            let path = CStr::from_bytes_until_nul(raw).unwrap().to_bytes();
            if path.ends_with(b"/") || path.ends_with(b"/.") {
                theirs.interpreter
            } else {
                std::str::from_utf8(path).ok()
            }
        }
        _ => theirs.interpreter,
    };
    assert_eq!(ours.interpreter, path);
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

/// For the tests and the fuzz targets, not a stable API: panics if this reader accepts `bytes`,
/// and the kernel with a loader, glibc alone or musl alone reads other program headers, or other names
/// or flags in the dynamic table.
/// It does not check a table with no string table.
///
/// # Panics
///
/// See above.
#[doc(hidden)]
pub fn assert_loaders_read_the_same(bytes: &[u8]) {
    let Ok(elf) = Elf::parse(bytes) else { return };
    if elf.ambiguous_entry(bytes).is_none() && elf.tables_differ(bytes).is_none() {
        assert_eq!(loaders_differ(&elf, bytes), None);
        assert_eq!(runs_differ(&elf, bytes), None);
    }
}

// A byte that a loader has in memory and that `Elf::runs` says is another one. It looks at the ends of
// each run and at some places between them, and at the first and the last runs only, because the model of
// a loader goes through all segments for each byte.
fn runs_differ(elf: &Elf, bytes: &[u8]) -> Option<String> {
    let loads = elf.loads();
    let runs = elf.runs();
    let (first, rest) = runs.split_at(runs.len().min(32));
    let last = &rest[rest.len().saturating_sub(32)..];
    for run in first.iter().chain(last) {
        let step = ((run.end - run.start) / 8).max(1);
        let places = (0..8).map(|i| run.start.saturating_add(i * step));
        let ends = [run.end - 1, run.end];
        for address in places
            .chain(ends)
            .filter(|a| *a < run.end.saturating_add(run.zero_after.into()))
        {
            let ours = bytes
                .get(run.offset_of(address))
                .filter(|_| address < run.end);
            let ours = ours.map_or(0, |byte| *byte);
            for loader in Loader::ALL {
                for page in loader.page_sizes(elf) {
                    let theirs = loader.byte(&loads, bytes, *page, address);
                    if theirs.is_some_and(|theirs| theirs != ours) {
                        return Some(format!("{loader:?}, {page:#x}, {address:#x}: {run:x?}"));
                    }
                }
            }
        }
    }
    None
}

// What a loader reads in another way than this reader, by a model of its memory.
fn loaders_differ(elf: &Elf, bytes: &[u8]) -> Option<String> {
    let container = [Container::Little, Container::Big][usize::from(elf.is_64)];
    let ctx = Ctx::new(container, Endian::from(elf.little_endian));
    let size = Dyn::size(container);
    let strtab = |run: &[Dyn]| {
        let mut entries = run.iter().rev();
        entries
            .find(|entry| entry.d_tag == dynamic::DT_STRTAB)
            .map(|entry| entry.d_val)
    };
    let used = |run: &[Dyn]| -> Vec<(u64, u64)> {
        let used = run.iter().filter(|entry| counts(entry));
        used.map(|entry| (entry.d_tag, entry.d_val)).collect()
    };
    let ours: Vec<Dyn> = elf.dynamic.iter().flat_map(Dynamic::entries).collect();
    let loads = elf.loads();
    for loader in Loader::ALL {
        // The musl walk refuses it for an arm64 program.
        if loader == Loader::Musl && elf.musl_differs(bytes).is_some() {
            continue;
        }
        for page in loader.page_sizes(elf) {
            let byte = |address| loader.byte(&loads, bytes, *page, address);
            let Some((headers, moved)) = loader.headers(elf, ctx, byte) else {
                continue;
            };
            let is_dynamic = |ph: &&ProgramHeader| ph.p_type == program_header::PT_DYNAMIC;
            let Some(table) = headers.iter().rfind(is_dynamic) else {
                continue;
            };
            let entry = |i: usize| {
                let start = table.p_vaddr.wrapping_add(moved);
                let start = start.checked_add((i * size) as u64)?;
                let raw: Option<Vec<u8>> = (0..size as u64)
                    .map(|n| byte(start.checked_add(n)?))
                    .collect();
                Some(dynamic_entry(&raw?, ctx))
            };
            let run: Option<Vec<Dyn>> = (0..)
                .map(entry)
                .take_while(|entry| {
                    entry
                        .as_ref()
                        .is_none_or(|entry| entry.d_tag != dynamic::DT_NULL)
                })
                .collect();
            // A loader stops at memory that is not there, and glibc without a string table. What musl
            // then reads is not checked here.
            let Some(run) = run else { continue };
            let Some(start) = strtab(&run) else { continue };
            let mut names = run.iter().filter(|entry| is_name(entry));
            if names
                .all(|entry| byte(moved.wrapping_add(start).wrapping_add(entry.d_val)).is_some())
            {
                let same = used(&run) == used(&ours)
                    && (used(&run).is_empty() || moved == 0 && strtab(&ours) == Some(start))
                    && headers == elf.program_headers;
                if !same {
                    return Some(format!(
                        "{loader:?}, {page:#x}: {headers:?}, {run:?}, {ours:?}"
                    ));
                }
            }
        }
    }
    None
}

// What maps a file into memory: the kernel a program, glibc or musl a library. A kernel before 5.18
// tells the loader of the program another address of the program headers.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Loader {
    OldKernel,
    Kernel,
    Glibc,
    Musl,
}

impl Loader {
    const ALL: [Loader; 4] = [
        Loader::OldKernel,
        Loader::Kernel,
        Loader::Glibc,
        Loader::Musl,
    ];

    // `pack` takes musl on these two machines only, and `can_change` says why with 4 KiB pages.
    fn page_sizes(self, elf: &Elf) -> &'static [u64] {
        match (self, elf.header.e_machine) {
            (Loader::Musl, header::EM_X86_64 | header::EM_AARCH64) => &[0x1000],
            (Loader::Musl, _) => &[],
            _ => elf.page_sizes(),
        }
    }

    // The program headers that the loader reads, and how far it takes the program to be from where the
    // kernel mapped it. For a library, it reads them from the file.
    fn headers(
        self,
        elf: &Elf,
        ctx: Ctx,
        byte: impl Fn(u64) -> Option<u8>,
    ) -> Option<(Vec<ProgramHeader>, u64)> {
        let is = |kind| move |ph: &&ProgramHeader| ph.p_type == kind;
        let headers = &elf.program_headers;
        // musl steps by the size that the file gives, and the others refuse one that is not theirs.
        if self == Loader::Musl {
            let step = usize::from(elf.header.e_phentsize);
            let one =
                |i| ProgramHeader::parse(elf.bytes, at(elf.header.e_phoff) + i * step, 1, ctx);
            let read = (0..headers.len()).map(|i| one(i).ok()?.pop());
            return Some((read.collect::<Option<_>>()?, 0));
        }
        let interpreter = headers.iter().find(is(program_header::PT_INTERP));
        if !self.is_kernel() || interpreter.is_none_or(|ph| ph.p_filesz == 0) {
            return Some((headers.clone(), 0));
        }
        let (start, loads) = (elf.header.e_phoff, elf.loads());
        let bytes = |ph: &&&ProgramHeader| {
            (ph.p_offset..ph.p_offset.saturating_add(ph.p_filesz)).contains(&start)
        };
        let holder = match self {
            Loader::OldKernel => loads.first(),
            _ => loads.iter().rfind(bytes),
        };
        let address = holder.map_or(0, |ph| {
            start.wrapping_sub(ph.p_offset).wrapping_add(ph.p_vaddr)
        });
        let size = headers.len() * ProgramHeader::size(ctx);
        let raw = (0..size as u64).map(|n| byte(address.checked_add(n)?));
        let raw: Vec<u8> = raw.collect::<Option<_>>()?;
        let headers = ProgramHeader::parse(&raw, 0, headers.len(), ctx).ok()?;
        let moved = match headers.iter().rfind(is(program_header::PT_PHDR)) {
            Some(ph) => address.wrapping_sub(ph.p_vaddr),
            None if elf.header.e_type == header::ET_EXEC => 0,
            // The loader takes the program to be at address 0, where nothing is.
            None => return None,
        };
        Some((headers, moved))
    }

    fn is_kernel(self) -> bool {
        matches!(self, Loader::OldKernel | Loader::Kernel)
    }

    // The byte at `address`, if there is one. The last segment that maps its page brings it.
    fn byte(self, loads: &[&ProgramHeader], bytes: &[u8], page: u64, address: u64) -> Option<u8> {
        let musl = self == Loader::Musl;
        let first = |ph: &ProgramHeader| ph.p_vaddr / page;
        let past = |address: u64| address.div_ceil(page);
        let fits = |ph: &&ProgramHeader| moved_by(ph).is_multiple_of(page);
        // Only musl loads a segment that does not fit its page.
        if !musl && !loads.iter().all(fits) {
            return None;
        }
        let from_file = |ph: &ProgramHeader| {
            let place = (ph.p_offset / page * page).checked_add(address - first(ph) * page)?;
            // The file's last page ends with zeros, and there is none after it.
            (place / page < past(bytes.len() as u64))
                .then(|| bytes.get(at(place)).map_or(0, |byte| *byte))
        };
        // musl maps the file once from the lowest page to the highest, and no segment there again.
        let lowest = loads.iter().min_by_key(|ph| ph.p_vaddr)?;
        for ph in loads.iter().rev() {
            let size = if musl {
                ph.p_memsz
            } else {
                ph.p_memsz.max(ph.p_filesz)
            };
            if !(first(ph)..past(end(ph, size))).contains(&(address / page)) {
                continue;
            }
            let zeroes = ph.p_memsz > ph.p_filesz && (!musl || ph.is_write());
            // With no bytes and no memory, a new kernel maps nothing, and an old one the file.
            let anonymous = self.is_kernel() && ph.p_filesz == 0 && ph.p_memsz != 0;
            if zeroes && address >= end(ph, ph.p_filesz) || anonymous {
                return Some(0);
            }
            if !musl || first(ph) != first(lowest) {
                return from_file(ph);
            }
        }
        let highest = loads.iter().map(|ph| past(end(ph, ph.p_memsz))).max()?;
        let mapped = musl && (first(lowest)..highest).contains(&(address / page));
        mapped.then(|| from_file(lowest)).flatten()
    }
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

    // A program header: type, flags, and offset, address, size in the file and size in memory.
    type Segment = (u32, u64, [u64; 4]);
    const HEAD: Segment = (1, 4, [0, 0, 0x400, 0x400]);
    const NAMES: Segment = (1, 4, [0x1000, 0x1000, 0x2000, 0x2000]);
    const DATA: Segment = (1, 6, [0x4000, 0x4000, 0x800, 0x900]);
    const TABLE: Segment = (2, 6, [0x4100, 0x4100, 96, 96]);
    const ENTRIES: [[u64; 2]; 6] = [
        [5, 0x1ffc],
        [10, 9],
        [6, 0x2800],
        [4, 0x2400],
        [1, 1],
        [0, 0],
    ];

    // What `tables_differ` says of a file with these entries, two symbols, and a name table that
    // crosses the end of a page.
    fn verdict(segments: &[Segment], entries: &[[u64; 2]]) -> Option<String> {
        let file = file(segments, &[(0x4100, entries)]);
        assert_reads_as_goblin(&file);
        assert_loaders_read_the_same(&file);
        Elf::parse(&file).unwrap().tables_differ(&file)
    }

    // The file of `verdict`, with a list of entries at each of these places.
    fn file(segments: &[Segment], tables: &[(usize, &[[u64; 2]])]) -> Vec<u8> {
        let mut file = vec![0; 0x8000];
        let mut write = |at: usize, size: usize, values: &[u64]| {
            let mut raw = Vec::new();
            put(&mut raw, true, size, values);
            file[at..at + raw.len()].copy_from_slice(&raw);
        };
        write(16, 2, &[3, header::EM_X86_64.into()]);
        write(32, 8, &[64]);
        write(52, 2, &[64, 56, segments.len() as u64]);
        for (i, (kind, flags, [offset, address, size, memory])) in segments.iter().enumerate() {
            write(64 + i * 56, 4, &[u64::from(*kind), *flags]);
            write(72 + i * 56, 8, &[*offset, *address, 0, *size, *memory, 8]);
        }
        write(0x2400, 4, &[1, 2, 0, 0, 0]);
        for (at, entries) in tables {
            write(*at, 8, &entries.concat());
        }
        file[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        file[0x1ffc..0x2005].copy_from_slice(b"\0liba.so\0");
        file[0x300..0x305].copy_from_slice(b"liba\0");
        file
    }

    // The kernel takes at most 4096 bytes that end with a NUL, and opens the path before the first one.
    #[test]
    fn a_loader_path_ends_at_its_first_nul_if_the_kernel_takes_it() {
        let padded = |size: usize| [b"/ld.so".to_vec(), vec![0; size - 6]].concat();
        let kept = "/ld.so".to_owned() + &"\0".repeat(4090);
        for (raw, want) in [
            (&b"/ld.so\0"[..], Some("/ld.so")),
            (b"/ld.so\0\0\0", Some("/ld.so")),
            (b"/ld.so\0ld-musl-\0", Some("/ld.so")),
            // What follows the path need not be UTF-8.
            (b"/ld.so\0\xff\0", Some("/ld.so")),
            (b"/\xff.so\0\0\0", None),
            (&padded(4096), Some("/ld.so")),
            // The kernel starts none of these.
            (&padded(4097), Some(&*kept)),
            (b"/ld.so\0\0x", Some("/ld.so\0\0")),
            (b"/ld.sox", Some("/ld.so")),
            (b"/ld.so", Some("/ld.s")),
            (b"/ld.so/\0\0", Some("/ld.so/\0")),
            (b"/ld.so/.\0\0", Some("/ld.so/.\0")),
            (b"/ld.so/\0\xff\0", None),
            // An empty or a relative path reads as before.
            (b"\0\0\0", Some("\0\0")),
            (b"ld.so\0\0", Some("ld.so\0")),
            (b"ld.so\0\xff\0", None),
            (b"ld\xff.so\0", None),
        ] {
            let size = raw.len() as u64;
            let interp = (3, 4, [0x5000, 0x5000, size, size]);
            let mut bytes = file(&[HEAD, NAMES, DATA, TABLE, interp], &[(0x4100, &ENTRIES)]);
            bytes[0x5000..][..raw.len()].copy_from_slice(raw);
            assert_reads_as_goblin(&bytes);
            let elf = Elf::parse(&bytes).unwrap();
            let shown = String::from_utf8_lossy(&raw[..raw.len().min(20)]);
            assert_eq!(elf.interpreter, want, "{shown:?} {size}");
            // `lint`, `graph` and `pack` refuse an absolute path that is not read.
            let refused = elf.unreadable_interpreter(&bytes).is_some();
            let absolute = raw.starts_with(b"/");
            assert_eq!(refused, absolute && want.is_none(), "{shown:?} {size}");
            let fault = match (raw.last(), want) {
                (Some(0), None) if !absolute => Some(LoaderFault::NotUtf8),
                (Some(0), _) => None,
                _ => Some(LoaderFault::NoNul),
            };
            assert_eq!(elf.loader_fault, fault, "{shown:?} {size}");
        }
        // The last byte is past the end of the file.
        let interp = (3, 4, [0x7ffa, 0x5000, 7, 7]);
        let mut bytes = file(&[HEAD, interp], &[]);
        bytes[0x7ffa..].copy_from_slice(b"/ld\0\0\0");
        assert_reads_as_goblin(&bytes);
        let path = Elf::parse(&bytes).unwrap().interpreter;
        assert_eq!(path, Some("/ld\0\0\0"));
    }

    // Where the path is not a `plain_loader`, a folder in it can still tell the libc.
    #[test]
    fn a_loader_path_that_the_kernel_does_not_take_tells_musl_as_before() {
        let long = |size: usize| {
            let dots = "./".repeat((size - 21) / 2);
            format!("/ld-musl-tools/{dots}ld.so\0").into_bytes()
        };
        assert_eq!([long(4095).len(), long(4097).len()], [4095, 4097]);
        for (raw, musl) in [
            (&b"/ld-musl-tools/ld.so\0"[..], false),
            (b"/ld-musl-tools/ld.so\0\xff\0", false),
            (&long(4095), false),
            (&long(4097), true),
            (b"/ld-musl-tools/ld.sox", true),
            (b"/ld-musl-tools/ld.so/\0", true),
            (b"/ld-musl-tools/ld.so/.\0", true),
            (b"ld-musl-tools/ld.so\0", true),
            (b"/tools/ld-musl-x86_64.so.1/\0", true),
        ] {
            let size = raw.len() as u64;
            let interp = (3, 4, [0x5000, 0x5000, size, size]);
            let mut bytes = file(&[HEAD, NAMES, DATA, TABLE, interp], &[(0x4100, &ENTRIES)]);
            bytes[0x5000..][..raw.len()].copy_from_slice(raw);
            let info = crate::resolver::parse_elf_info(&bytes).unwrap();
            let shown = String::from_utf8_lossy(&raw[..raw.len().min(30)]);
            assert_eq!(info.is_musl(), musl, "{shown:?} {size}");
        }
    }

    // The last PT_INTERP can name another string at its address than at its offset.
    #[test]
    fn the_loader_takes_its_own_name_from_memory() {
        for (address, want) in [
            (0x300, None),
            (0x1ffd, Some(&b"liba.so"[..])),
            (0x9000, None), // in no segment
        ] {
            let interp = (3, 4, [0x300, address, 5, 5]);
            let bytes = file(&[HEAD, NAMES, DATA, TABLE, interp], &[(0x4100, &ENTRIES)]);
            let elf = Elf::parse(&bytes).unwrap();
            assert_eq!(elf.interpreter, Some("liba"));
            assert_eq!(elf.loader_name(), want, "{address:#x}");
        }
    }

    // 60,000 entries over 8 MiB, at one place or each a byte further. A read of each would take
    // minutes. Two entries that say the same in another place are no conflict.
    #[test]
    fn many_loader_paths_take_time_by_the_size_of_the_file() {
        const COUNT: usize = 60_000;
        const PATH: usize = 8 << 20;
        let table = 64 + COUNT * 56;
        let mut bytes = file(&[HEAD], &[]);
        bytes.resize(table + PATH + COUNT, b'/');
        bytes[56..58].copy_from_slice(&u16::try_from(COUNT).unwrap().to_le_bytes());
        for (step, last, want) in [
            (0, b'/', None),
            (0, 0xff, None),
            // No path ends at the NUL.
            (1, b'/', None),
            // A byte that only the paths before it, and then the ones after it, hold elsewhere.
            (1, b'a', Some("PT_INTERP")),
        ] {
            for i in 0..COUNT {
                let mut raw = Vec::new();
                let offset = (table + i * step) as u64;
                put(&mut raw, true, 4, &[3, 4]);
                let size = PATH as u64;
                put(&mut raw, true, 8, &[offset, offset, 0, size, size, 1]);
                bytes[64 + i * 56..][..56].copy_from_slice(&raw);
            }
            bytes[table + PATH - 2] = last;
            bytes[table + PATH - 1] = if step == 0 { 0 } else { b'/' };
            let elf = Elf::parse(&bytes).unwrap();
            let start = std::time::Instant::now();
            assert_eq!(elf.ambiguous_entry(&bytes), want);
            let unreadable = elf.unreadable_interpreter(&bytes);
            assert_eq!(unreadable.is_some(), last == 0xff);
            let took = start.elapsed();
            assert!(took.as_secs() < 10, "{took:?}");
        }
        // One path is compared whole.
        let interp = |offset, size| (3, 4, [offset, 0x300, size, size]);
        for (second, want) in [
            (interp(0x1800, 5), None),
            (interp(0x1900, 5), Some("PT_INTERP")),
            (interp(0x1800, 6), Some("PT_INTERP")),
        ] {
            let mut bytes = file(&[interp(0x300, 5), second], &[]);
            bytes[0x1800..0x1805].copy_from_slice(b"liba\0");
            bytes[0x1900..0x1905].copy_from_slice(b"libb\0");
            let elf = Elf::parse(&bytes).unwrap();
            assert_eq!(elf.ambiguous_entry(&bytes), want);
        }
    }

    // Every set of three places of a path in a text that repeats, or nearly.
    #[test]
    fn paths_that_differ_in_any_byte_are_told() {
        let mut texts = vec![b"abaababaabaababa".to_vec(), b"aabaabaabaabaaba".to_vec()];
        for at in 0..=15 {
            let mut text = b"aaaaaaaaaaaaaaaa".to_vec();
            text[at] = if at == 15 { b'a' } else { b'b' };
            texts.push(text);
        }
        let mut same = 0;
        for text in texts {
            for len in 0..=text.len() {
                for places in 0..17_usize.pow(3) {
                    let places = [places % 17, places / 17 % 17, places / 289];
                    let entries = places.map(|at| ProgramHeader {
                        p_type: program_header::PT_INTERP,
                        p_offset: at as u64,
                        p_filesz: len as u64,
                        ..ProgramHeader::default()
                    });
                    let paths = places.map(|at| text.get(at..at + len));
                    let want = paths.iter().all(|path| *path == paths[0]);
                    assert_eq!(same_paths(&text, &entries), want, "{places:?} {len}");
                    same += usize::from(want && len > 2 && places[0] != places[1]);
                }
            }
        }
        assert!(same > 1000);
    }

    // Segments whose offsets are at the top of the address range.
    #[test]
    fn a_name_past_the_end_of_the_file_is_left_out() {
        for offset in [0x8000, u64::MAX - 0xfff, u64::MAX - 0x1fff] {
            let far = (1, 4, [offset, 0x2_0000, 0x1000, 0x1000]);
            let elf_bytes = file(&[HEAD, NAMES, DATA, TABLE, far], &[(0x4100, &ENTRIES)]);
            let elf = Elf::parse(&elf_bytes).unwrap();
            for address in [0x2_0000, 0x2_0f80, 0x2_0fff] {
                assert_eq!(elf.string_at(address), None, "{offset:#x} {address:#x}");
            }
        }
    }

    #[test]
    fn a_table_that_a_loader_reads_from_other_bytes_is_told() {
        let good = [HEAD, NAMES, DATA, TABLE];
        assert_eq!(verdict(&good, &ENTRIES), None);
        // Two segments can hold the names, as `patchelf` leaves them.
        let (low, high) = ([0x1000; 2], [0x2000; 2]);
        let part = |[at, address]: [u64; 2]| (1, 4, [at, address, 0x1000, 0x1000]);
        let split = [HEAD, part(low), part(high), DATA, TABLE];
        assert_eq!(verdict(&split, &ENTRIES), None);
        // A later segment brings other bytes to the page of the names, or of the symbols only.
        let names = [HEAD, NAMES, DATA, TABLE, part([0x5000, 0x1000])];
        assert!(verdict(&names, &ENTRIES).unwrap().contains("DT_STRTAB"));
        let mut entries = ENTRIES;
        entries[0][1] = 0x1000;
        let symbols = [HEAD, NAMES, DATA, TABLE, part([0x5000, 0x2000])];
        assert!(verdict(&symbols, &entries).unwrap().contains("DT_SYMTAB"));
        // The second of the two is not at its place.
        let split = [HEAD, part(low), part([0x5000, 0x2000]), DATA, TABLE];
        assert!(verdict(&split, &ENTRIES).unwrap().contains("DT_STRTAB"));
    }

    // The loader of a program reads the program headers from memory, at the place that the kernel
    // tells. The page at 0x7000 of the file has others there, and they lead to more entries.
    #[test]
    fn program_headers_that_a_loader_reads_from_other_bytes_are_told() {
        const ALL: Segment = (1, 6, [0x1000, 0x1000, 0x5000, 0x5000]);
        let page = |offset, address| (1, 6, [offset, address, 0x1000, 0x1000]);
        let interp = |size| (3, 4, [0x300, 0x300, size, size]);
        let phdr = |address| (6, 4, [64, address, 392, 392]);
        let (other, away) = (page(0x7000, 0x7000), page(0x6000, 0x8000));
        let more = [&[[1, 1]][..], &ENTRIES].concat();
        let sees = |segments: [Segment; 7]| {
            let tables = [(0x4100, &ENTRIES[..]), (0x5100, &more)];
            let mut bytes = file(&segments, &tables);
            let mut others = segments;
            others[0].2[1] = if segments[4] == page(0x7000, 0) {
                64
            } else {
                0x7040
            };
            others[6].2[..2].fill(0x5100);
            let others = file(&others, &tables);
            bytes[0x7040..][..392].copy_from_slice(&others[64..][..392]);
            assert_loaders_read_the_same(&bytes);
            let elf = Elf::parse(&bytes).unwrap();
            let why = elf.tables_differ(&bytes);
            let told = why.is_some_and(|why| why.contains("program headers"));
            (told, loaders_differ(&elf, &bytes).is_some())
        };
        for (address, first, third, fourth, said) in [
            (64, HEAD, other, away, false),
            // Another segment on the page of the headers.
            (64, HEAD, away, page(0x7000, 0), true),
            // PT_PHDR moves the program by a page.
            (64_u64.wrapping_sub(0x1000), HEAD, other, away, true),
            // Another first segment, for an old kernel, and another last one with the headers.
            (64, page(0x6000, 0xd000), HEAD, other, true),
            (64, HEAD, page(0, 0x7000), other, true),
        ] {
            let segments = |size| {
                [
                    phdr(address),
                    interp(size),
                    first,
                    third,
                    fourth,
                    ALL,
                    TABLE,
                ]
            };
            assert_eq!(sees(segments(5)), (said, said), "{:?}", segments(5));
            // This is no program.
            assert_eq!(sees(segments(0)), (false, false), "{:?}", segments(0));
        }
    }

    // musl steps through the program headers by the size that the header of the file gives.
    #[test]
    fn program_headers_of_another_size_are_told() {
        let segments = [HEAD, NAMES, DATA, TABLE];
        let good = file(&segments, &[(0x4100, &ENTRIES)]);
        let why = |bytes: &[u8]| Elf::parse(bytes).unwrap().tables_differ(bytes);
        for step in [0, 32, 55, 57, 112] {
            let mut bytes = good.clone();
            bytes[54] = step;
            assert_reads_as_goblin(&bytes);
            assert!(why(&bytes).unwrap().contains(&format!("{step} bytes")));
            // An object file has none.
            bytes[56] = 0;
            assert_eq!(why(&bytes), None, "{step}");
        }
        // musl finds other ones.
        let mut bytes = good;
        bytes[54] = 112;
        let elf = Elf::parse(&bytes).unwrap();
        let theirs = Loader::Musl.headers(&elf, elf.sections.ctx, |_| None);
        assert_ne!(theirs.unwrap().0, elf.program_headers);
    }

    // The string table is at 0x1ffc and has a size of 9.
    #[test]
    fn a_symbol_name_is_read_from_memory_past_the_string_table() {
        let part = |[at, address]: [u64; 2], size| (1, 4, [at, address, size, size]);
        let moved = (1, 6, [0x5000, 0x9000, 0x800, 0x900]);
        let other = part([0x7000, 0x9000], 0x10);
        let base = [
            HEAD,
            NAMES,
            DATA,
            TABLE,
            moved,
            part([0x6000, 0xb000], 0x100),
        ];
        let before = [HEAD, NAMES, DATA, TABLE, other, moved];
        let after = [HEAD, NAMES, DATA, TABLE, moved, other];
        for (what, segments, address, place, text, tail, want) in [
            ("same segment", &base[..], 0x2100, 0x2100, "dlopen", 0, true),
            ("another shift", &base, 0x9100, 0x5100, "dlopen", 0, true),
            ("not text", &base, 0x9100, 0x5100, "é_chk", 0, true),
            ("zeroed after", &base, 0x97fa, 0x57fa, "dlopen", b'x', true),
            ("cut by zeros", &base, 0x97fb, 0x57fb, "dlopen", 0, false),
            ("rest of the page", &base, 0xb200, 0x6200, "dlopen", 0, true),
            (
                "an earlier one there",
                &before,
                0x9100,
                0x5100,
                "dlopen",
                0,
                true,
            ),
            (
                "a later one there",
                &after,
                0x9100,
                0x5100,
                "dlopen",
                0,
                false,
            ),
            (
                "nothing there",
                &base,
                0x20_0000,
                0x2100,
                "dlopen",
                0,
                false,
            ),
        ] {
            let mut bytes = file(segments, &[(0x4100, &ENTRIES)]);
            let offset: u32 = address - 0x1ffc;
            bytes[0x2818..0x281c].copy_from_slice(&offset.to_le_bytes());
            bytes[place..place + text.len()].copy_from_slice(text.as_bytes());
            bytes[place + text.len()] = tail;
            assert_reads_as_goblin(&bytes);
            assert_loaders_read_the_same(&bytes);
            let elf = Elf::parse(&bytes).unwrap();
            assert_eq!(elf.tables_differ(&bytes), None, "{what}");
            assert_eq!(elf.dynstrtab.get_at(offset as usize), None, "{what}");
            let names: Vec<_> = elf.symbols().map(|(_, name)| name).collect();
            let found = names.contains(&text.as_bytes());
            assert_eq!(found, want, "{what}: {names:?}");
        }
    }

    // musl maps a library's segment only up to its size in memory, and the file's own bytes follow.
    #[test]
    fn a_table_past_the_size_in_memory_of_its_segment_is_told() {
        let names = (1, 4, [0, 0, 0x3000, 0x3000]);
        let table = (2, 6, [0x4100, 0x5100, 96, 96]);
        let last = (1, 6, [0x7000, 0x7000, 0x100, 0x100]);
        let more = [&[[1, 1]][..], &ENTRIES].concat();
        for (memory, said) in [(0x2000, false), (0x800, true)] {
            let data = (1, 6, [0x3000, 0x4000, 0x2000, memory]);
            let tables = [(0x4100, &ENTRIES[..]), (0x5100, &more)];
            let bytes = file(&[names, data, last, table], &tables);
            assert_loaders_read_the_same(&bytes);
            let elf = Elf::parse(&bytes).unwrap();
            assert_eq!(elf.tables_differ(&bytes).is_some(), said, "{memory:#x}");
            assert_eq!(loaders_differ(&elf, &bytes).is_some(), said, "{memory:#x}");
        }
    }

    #[test]
    fn a_name_that_ends_past_the_string_table_is_told() {
        for (size, said) in [(9, false), (8, true), (1, true)] {
            let mut entries = ENTRIES;
            entries[1][1] = size;
            let why = verdict(&[HEAD, NAMES, DATA, TABLE], &entries);
            assert_eq!(why.is_some(), said, "{size}: {why:?}");
        }
        // Bytes that are no table, as a separate debug file can have, name no place.
        let mut entries = ENTRIES;
        entries[4][1] = u64::MAX / 2;
        assert_eq!(verdict(&[HEAD, NAMES, DATA, TABLE], &entries), None);
        let entries = [[1, 0x4444_0000], [0, 0]];
        assert_eq!(verdict(&[HEAD, NAMES, DATA, TABLE], &entries), None);
    }

    // What only musl reads in another way. A glibc pack of such an arm64 file goes on as before.
    #[test]
    fn what_only_musl_reads_is_told_for_both_of_its_machines() {
        let whole = file(&[HEAD, NAMES, DATA, TABLE], &[(0x4100, &ENTRIES)]);
        // A name without DT_STRTAB, which musl reads from the start of the file.
        let junk = [[0x7123_4567, 3], [1, 0x300], [0, 0]];
        let short = (2, 6, [0x4100, 0x4100, 16, 16]);
        let nameless = file(&[HEAD, NAMES, DATA, short], &[(0x4100, &junk)]);
        // An empty table in a segment that is not writable, which musl does not zero.
        let bare = (1, 4, [0x4000, 0x4000, 0, 0x900]);
        let empty = (2, 4, [0x4100, 0x4100, 0, 0]);
        let unzeroed = file(&[HEAD, NAMES, bare, empty], &[(0x4100, &ENTRIES)]);
        for (what, bytes, odd) in [
            ("whole", whole, false),
            ("nameless", nameless, true),
            ("unzeroed", unzeroed, true),
        ] {
            for (machine, by_all, by_musl) in [
                (header::EM_X86_64, odd, false),
                (header::EM_AARCH64, false, odd),
                (header::EM_RISCV, false, false),
            ] {
                let mut bytes = bytes.clone();
                bytes[18..20].copy_from_slice(&machine.to_le_bytes());
                assert_loaders_read_the_same(&bytes);
                let elf = Elf::parse(&bytes).unwrap();
                let told = elf.tables_differ(&bytes).is_some();
                assert_eq!(told, by_all, "{what} {machine}");
                let told = elf.musl_differs(&bytes).is_some();
                assert_eq!(told, by_musl, "{what} {machine}");
                if told {
                    let info = crate::resolver::parse_elf_info(&bytes).unwrap();
                    assert!(info.musl_fault.is_some(), "{what}");
                }
            }
        }
    }

    #[test]
    fn entries_past_the_size_of_the_dynamic_table_are_told() {
        let sized = |size| (2, 6, [0x4100, 0x4100, size, size]);
        let told = |segments: &[Segment], entries: &[[u64; 2]]| {
            let why = verdict(segments, entries);
            let why = why.inspect(|why| assert!(why.contains("more dynamic entries"), "{why}"));
            why.is_some()
        };
        // Without the DT_NULL, without the name before it, and with only a part of the first entry.
        for (size, said) in [(80, false), (64, true), (8, true)] {
            assert_eq!(
                told(&[HEAD, NAMES, DATA, sized(size)], &ENTRIES),
                said,
                "{size}"
            );
        }
        // Hidden entries of any bytes, as in a separate debug file.
        let junk = [[0x7123_4567, 3], [1, 0x4444_0000], [5, 0x5555_0000], [0, 0]];
        assert!(!told(&[HEAD, NAMES, DATA, sized(16)], &junk));
        // A second DT_STRTAB alone, a string table whose address is outside the segments, and flags.
        let out = 0x1_0000;
        let mut second = ENTRIES.to_vec();
        second.insert(5, [5, 0x1000]);
        assert!(told(&[HEAD, NAMES, DATA, sized(80)], &second));
        let base = [5, 0x1ffc_u64.wrapping_sub(out)];
        for (entry, said) in [([1, out + 1], true), ([30, 8], true), ([14, 1], false)] {
            let entries = [[0x7123_4567, 3], base, entry, [0, 0]];
            assert_eq!(
                told(&[HEAD, NAMES, DATA, sized(16)], &entries),
                said,
                "{entry:?}"
            );
        }
        // A name past the size of the last segment, but on its page.
        let past = [[0x7123_4567, 3], [5, 0x1ffc], [1, 0x4a00 - 0x1ffc], [0, 0]];
        assert!(told(&[HEAD, NAMES, DATA, sized(16)], &past));
        // The same in a segment that is smaller in memory than in the file.
        let small = (1, 6, [0x5000, 0xf000, 0x1800, 0]);
        let past = [
            [0x7123_4567, 3],
            [5, 0x1ffc],
            [1, out + 0x100 - 0x1ffc],
            [0, 0],
        ];
        assert!(told(&[HEAD, NAMES, DATA, small, sized(16)], &past));
        // Without an entry that counts, it can be a separate debug file.
        let entries = [[0x7123_4567, 3], [5, 0x1ffc], [12, 0x1000], [0, 0]];
        assert!(!told(&[HEAD, NAMES, DATA, sized(16)], &entries));
        // musl reads a name without DT_STRTAB from the start of the file.
        for (place, said) in [(0x300, true), (0, false)] {
            let entries = [[0x7123_4567, 3], [1, place], [0, 0]];
            assert_eq!(told(&[HEAD, NAMES, DATA, sized(16)], &entries), said);
        }
        // The bytes of the segment end before a DT_NULL. Zeros follow, or another segment does.
        let junk = [[0x7123_4567, 3]; 0xf0];
        for (memory, next, said) in [
            (0x1200, 0x7000, false),
            (0x1200, 0x5000, true),
            (0x1000, 0x5000, true),
            (0x1000, 0x2000, true),
        ] {
            let data = (1, 6, [0x4000, 0x4000, 0x1000, memory]);
            let next = (1, 6, [0x6000, next, 0x100, 0x100]);
            assert_eq!(
                told(&[HEAD, next, data, sized(16)], &junk),
                said,
                "{next:?}"
            );
        }
    }

    // Each end of the segment's bytes around two entries and the end of a page, with and without
    // zeros and another segment after it, against the memory that a loader maps.
    #[test]
    fn a_run_of_entries_that_leaves_the_bytes_of_its_segment_is_told() {
        const JUNK: [u64; 2] = [0x7123_4567, 3];
        const NAMED: [[u64; 2]; 2] = [[5, 0x1ffc], [1, 1]];
        let more = [NAMED[0], NAMED[1], [0, 0]].repeat(80);
        let mut accepted = 0;
        for shift in [0, 8] {
            let start = 0x4fc0 + shift;
            for own in [
                &[JUNK; 7][..],
                &[JUNK, JUNK, [0, 0], NAMED[0], NAMED[1]],
                &[JUNK, JUNK, JUNK, NAMED[0], NAMED[1], NAMED[1]],
            ] {
                // The other segments bring entries at the same steps, to the same page or the next.
                let tables = [
                    (start, own),
                    (0x6000 + shift, &more),
                    (0x7000 + shift, &more),
                ];
                // glibc maps the bytes of a segment that is smaller in memory too.
                for (other, offset, len, memory) in [
                    (0, 0, 0, 0),
                    (0x4000, 0x6000, 0x800, 0x800),
                    (0x4fe0, 0x6fe0, 0x10, 0x10),
                    (0x4fe0, 0x4fe0, 0x10, 0x10),
                    (0x5000, 0x6000, 0x800, 0x800),
                    (0x5000, 0x6000, 0x800, 0),
                    (0x5000, 0x5000, 8, 8),
                    (0x6000, 0x6000, 0x800, 0x800),
                ] {
                    let other = (1, 6, [offset, other, len, memory]);
                    for (filled, more) in (start as u64 + 16..0x5014)
                        .flat_map(|n| [0, 1, 8, 16, 0x1000].map(|m| (n, m)))
                    {
                        for flags in [4, 6] {
                            let size = filled - 0x4000;
                            let data = (1, flags, [0x4000, 0x4000, size, size + more]);
                            let table = (2, 6, [start as u64, start as u64, 16, 16]);
                            for segments in [
                                [HEAD, NAMES, data, other, table],
                                [HEAD, NAMES, other, data, table],
                            ] {
                                let file = file(&segments, &tables);
                                assert_loaders_read_the_same(&file);
                                accepted += usize::from(
                                    Elf::parse(&file).unwrap().tables_differ(&file).is_none(),
                                );
                                // The file can end before the segment does.
                                for cut in [start + 40, 0x5000] {
                                    assert_loaders_read_the_same(&file[..cut]);
                                }
                            }
                        }
                    }
                }
            }
        }
        assert!(accepted > 1000, "{accepted}");
    }

    // The file ends before the segment does, and another segment brings what follows.
    #[test]
    fn a_run_of_entries_that_leaves_the_file_is_told() {
        let more = [[5, 0x1ffc], [1, 1], [0, 0]];
        let tables = [(0x3000, &more[..]), (0x4fc0, &[[0x7123_4567, 3]; 4])];
        let data = (1, 6, [0x4000, 0x4000, 0x3000, 0x3200]);
        let table = (2, 6, [0x4fc0, 0x4fc0, 16, 16]);
        let next = (1, 6, [0x3000, 0x5000, 0x800, 0x800]);
        let mut file = file(&[HEAD, NAMES, data, next, table], &tables);
        file.truncate(0x5000);
        assert_loaders_read_the_same(&file);
        assert!(Elf::parse(&file).unwrap().tables_differ(&file).is_some());
    }

    #[test]
    fn a_dynamic_table_with_no_size_is_told_unless_it_is_zero_in_memory() {
        let table = (2, 6, [0x4100, 0x4100, 0, 0]);
        let data = |flags| (1, flags, [0x4000, 0x4000, 0, 0x800]);
        let other = (1, 6, [0x4800, 0x4800, 0x100, 0x100]);
        for (segments, said) in [
            (&[table][..], false),
            (&[HEAD, data(6), table], false),
            (&[HEAD, other, data(6), table], false),
            (&[HEAD, data(6), other, table], true),
            (&[HEAD, data(4), table], true),
            (&[HEAD, DATA, table], true),
            (&[HEAD, table], true),
        ] {
            let why = verdict(segments, &ENTRIES);
            assert_eq!(why.is_some(), said, "{segments:?}");
        }
    }
}
