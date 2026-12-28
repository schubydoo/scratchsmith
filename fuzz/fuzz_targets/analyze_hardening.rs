#![no_main]
use libfuzzer_sys::fuzz_target;
use scratchsmith::lint::Relro;

// Fuzz the ELF hardening analysis (`lint`): arbitrary bytes -> PIE/RELRO/NX/canary/fortify.
// Must never panic on a malformed binary, must read the facts that goblin's whole parse reads, except
// for where the loader path ends, and must report RELRO if, and only if, musl's loader would find a page to protect in the last
// PT_GNU_RELRO entry.
fuzz_target!(|data: &[u8]| {
    scratchsmith::elf::assert_reads_as_goblin(data);
    let Some(hardening) = scratchsmith::lint::hardening_from_bytes(data) else {
        return;
    };
    assert_eq!(hardening.relro != Relro::None, musl_protects(data));
});

// The loop and the masks of `kernel_mapped_dso` in musl's ldso/dynlink.c, with the size_t of the
// file's class. An end below the start makes its mprotect fail, so nothing runs.
fn musl_protects(data: &[u8]) -> bool {
    const PT_GNU_RELRO: u64 = 0x6474_e552;
    const PAGE_MASK: u64 = !0xfff;
    let (is_64, little) = (data[4] == 2, data[5] == 1);
    let int = |at: usize, len: usize| {
        let push = |n: u64, b: &u8| n << 8 | u64::from(*b);
        let bytes = &data[at..at + len];
        if little {
            bytes.iter().rev().fold(0, push)
        } else {
            bytes.iter().fold(0, push)
        }
    };
    // Where e_phoff, e_phnum, p_vaddr and p_memsz are, and the sizes of an entry and a word.
    let (phoff, phnum, vaddr, memsz, size, word) = if is_64 {
        (32, 56, 16, 40, 56, 8)
    } else {
        (28, 44, 8, 20, 32, 4)
    };
    let size_t = |n: u64| if is_64 { n } else { n & 0xffff_ffff };
    let table = usize::try_from(int(phoff, word)).expect("the reader found a table there");
    let (mut start, mut end) = (0, 0);
    for at in (0..usize::try_from(int(phnum, 2)).unwrap()).map(|i| table + i * size) {
        if int(at, 4) == PT_GNU_RELRO {
            let from = int(at + vaddr, word);
            start = from & PAGE_MASK;
            end = size_t(from.wrapping_add(int(at + memsz, word))) & PAGE_MASK;
        }
    }
    start < end
}
