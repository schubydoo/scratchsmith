#![no_main]
use libfuzzer_sys::fuzz_target;
use scratchsmith::lint::{Hardening, Relro};

// Fuzz the ELF hardening analysis (`lint`): arbitrary bytes -> PIE/RELRO/NX/canary/fortify.
// Must never panic on a malformed binary, must read the facts that goblin's whole parse reads, except
// for where the loader path ends, and must report RELRO if, and only if, musl's loader would find a
// page to protect in the last PT_GNU_RELRO entry. In what 3.0 will report, a program with no loader has
// RELRO only if a note names start code that protects the range.
fuzz_target!(init: before_the_first_run(), |data: &[u8]| {
    scratchsmith::elf::assert_reads_as_goblin(data);
    let Some((hardening, next)) = scratchsmith::lint::postures_from_bytes(data) else {
        return;
    };
    let file = Raw::new(data);
    assert_eq!(hardening.relro != Relro::None, file.musl_protects());
    // An import is a symbol too.
    assert!(hardening.canary || !next.canary);
    assert!(hardening.fortify || !next.fortify);
    let Some(has_note) = file.has_note() else {
        return;
    };
    let is_program = file.int(16, 2) == ET_EXEC || hardening.pie;
    let has_loader = file.segments().any(|ph| ph.kind == PT_INTERP);
    let want = Hardening {
        relro: if is_program && !has_loader && !has_note {
            Relro::None
        } else {
            hardening.relro
        },
        canary: next.canary,
        fortify: next.fortify,
        ..hardening
    };
    assert_eq!(next, want);
});

const ET_EXEC: u64 = 2;
const PT_INTERP: u64 = 3;
const PT_NOTE: u64 = 4;
const PT_GNU_RELRO: u64 = 0x6474_e552;

// A second reading of a file that `lint` took.
struct Raw<'a> {
    data: &'a [u8],
    is_64: bool,
    little: bool,
}

struct Segment {
    kind: u64,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
}

impl<'a> Raw<'a> {
    fn new(data: &'a [u8]) -> Self {
        let (is_64, little) = (data[4] == 2, data[5] == 1);
        Raw {
            data,
            is_64,
            little,
        }
    }

    fn int(&self, at: usize, len: usize) -> u64 {
        self.number(&self.data[at..at + len])
    }

    fn number(&self, bytes: &[u8]) -> u64 {
        let push = |n: u64, b: &u8| n << 8 | u64::from(*b);
        if self.little {
            bytes.iter().rev().fold(0, push)
        } else {
            bytes.iter().fold(0, push)
        }
    }

    fn segments(&self) -> impl Iterator<Item = Segment> + '_ {
        // Where e_phoff, e_phnum and p_offset are, and the sizes of an entry and a word. p_vaddr, p_paddr,
        // p_filesz and p_memsz follow p_offset.
        let (phoff, phnum, first, size, word) = if self.is_64 {
            (32, 56, 8, 56, 8)
        } else {
            (28, 44, 4, 32, 4)
        };
        let table = usize::try_from(self.int(phoff, word));
        let table = table.expect("the reader found a table there");
        let count = usize::try_from(self.int(phnum, 2)).unwrap();
        (0..count).map(move |i| {
            let at = table + i * size;
            let field = |n: usize| self.int(at + first + n * word, word);
            Segment {
                kind: self.int(at, 4),
                offset: field(0),
                vaddr: field(1),
                filesz: field(3),
                memsz: field(4),
            }
        })
    }

    // The loop and the masks of `kernel_mapped_dso` in musl's ldso/dynlink.c, with the size_t of the
    // file's class. An end below the start makes its mprotect fail, so nothing runs.
    fn musl_protects(&self) -> bool {
        const PAGE_MASK: u64 = !0xfff;
        let size_t = |n: u64| if self.is_64 { n } else { n & 0xffff_ffff };
        let (mut start, mut end) = (0, 0);
        for ph in self.segments().filter(|ph| ph.kind == PT_GNU_RELRO) {
            start = ph.vaddr & PAGE_MASK;
            end = size_t(ph.vaddr.wrapping_add(ph.memsz)) & PAGE_MASK;
        }
        start < end
    }

    // Whether a segment holds the ABI tag of glibc or Android, in notes padded to 4 or to 8 bytes. `None`
    // if there are more notes than `lint` reads.
    fn has_note(&self) -> Option<bool> {
        const NOTES_MAX: usize = 0x1_0000;
        const NAMES: [&[u8]; 3] = [b"GNU\0", b"Android\0", b"LinuxBionic\0"];
        let mut count = 0;
        for ph in self.segments().filter(|ph| ph.kind == PT_NOTE) {
            let end = ph.offset.checked_add(ph.filesz);
            let range = usize::try_from(ph.offset).ok().zip(end);
            let range = range.and_then(|(from, to)| Some(from..usize::try_from(to).ok()?));
            let Some(notes) = range.and_then(|range| self.data.get(range)) else {
                continue;
            };
            for align in [4, 8] {
                let mut at = 0;
                while let Some(head) = notes.get(at..at + 12) {
                    let word = |i: usize| self.number(&head[4 * i..][..4]);
                    let [name, text] = [0, 1].map(|i| usize::try_from(word(i)).expect("64 bits"));
                    let name_end = at + 12 + name;
                    // From the start of the note, which is padded itself.
                    let text = name_end.next_multiple_of(align) + text;
                    if name_end > notes.len() || text > notes.len() {
                        break;
                    }
                    count += 1;
                    if count > NOTES_MAX {
                        return None;
                    }
                    if word(2) == 1 && NAMES.contains(&&notes[at + 12..name_end]) {
                        return Some(true);
                    }
                    at = text.next_multiple_of(align);
                }
            }
        }
        Some(false)
    }
}

// A static program with one page of RELRO and a note, or with a note before it that is padded to 8 bytes.
// Without this, a short run may find no program whose note counts.
fn before_the_first_run() {
    let note = |name: &[u8], kind: u8, align: usize| {
        let mut note = vec![0; 12];
        note[0] = u8::try_from(name.len()).expect("a short name");
        // With a text of 4 bytes.
        (note[4], note[8]) = (4, kind);
        note.extend(name);
        note.resize(note.len().next_multiple_of(align) + 4, 0);
        note.resize(note.len().next_multiple_of(align), 0);
        note
    };
    let program = |notes: &[u8]| {
        let mut file = vec![0; 64 + 2 * 56];
        file[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        let mut put =
            |at: usize, value: u32| file[at..at + 4].copy_from_slice(&value.to_le_bytes());
        put(16, 62 << 16 | 2); // e_type and e_machine
        put(20, 1);
        put(32, 64); // e_phoff
        put(52, 56 << 16 | 64); // e_ehsize and e_phentsize
        put(56, 2); // e_phnum
        put(64, 0x6474_e552);
        put(64 + 40, 0x1000); // p_memsz
        put(120, 4);
        put(120 + 8, 176); // p_offset
        put(120 + 32, u32::try_from(notes.len()).expect("a short note")); // p_filesz
        file.extend(notes);
        file
    };
    let relro = |notes: &[u8]| {
        let postures = scratchsmith::lint::postures_from_bytes(&program(notes));
        let (hardening, next) = postures.expect("the target's own program");
        assert_eq!(hardening.relro, Relro::Partial);
        next.relro
    };
    for name in [&b"GNU\0"[..], b"Android\0", b"LinuxBionic\0"] {
        assert_eq!(relro(&note(name, 1, 4)), Relro::Partial, "{name:?}");
        assert_eq!(relro(&note(name, 3, 4)), Relro::None, "{name:?}");
    }
    assert_eq!(relro(&note(b"FreeBSD\0", 1, 4)), Relro::None);
    assert_eq!(relro(b""), Relro::None);
    let padded = [note(b"GNU\0", 5, 8), note(b"GNU\0", 1, 8)].concat();
    assert_eq!(relro(&padded), Relro::Partial);
}
