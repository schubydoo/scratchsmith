#![no_main]
use libfuzzer_sys::fuzz_target;
use scratchsmith::lint::Relro;

// Fuzz the ELF hardening analysis (`lint`): arbitrary bytes -> PIE/RELRO/NX/canary/fortify.
// Must never panic on a malformed binary, and must report RELRO only where musl's loader would
// protect a page.
fuzz_target!(|data: &[u8]| {
    let Some(hardening) = scratchsmith::lint::hardening_from_bytes(data) else {
        return;
    };
    // One layout is enough for the rule: 64-bit, little-endian.
    if data[4..6] == [2, 1] {
        assert_eq!(hardening.relro != Relro::None, musl_protects(data));
    }
});

// The loop and the masks of `kernel_mapped_dso` in musl's ldso/dynlink.c. An end that wraps around
// makes its mprotect fail, so nothing runs.
fn musl_protects(data: &[u8]) -> bool {
    const PT_GNU_RELRO: u64 = 0x6474_e552;
    const PAGE_MASK: u64 = !0xfff;
    let int = |at: usize, len: usize| {
        let bytes = &data[at..at + len];
        bytes.iter().rev().fold(0, |n, b| n << 8 | u64::from(*b))
    };
    let phoff = usize::try_from(int(32, 8)).expect("goblin read a table there");
    let (mut start, mut end) = (0, 0);
    for at in (0..usize::try_from(int(56, 2)).unwrap()).map(|i| phoff + i * 56) {
        if int(at, 4) == PT_GNU_RELRO {
            let vaddr = int(at + 16, 8);
            start = vaddr & PAGE_MASK;
            end = vaddr.wrapping_add(int(at + 40, 8)) & PAGE_MASK;
        }
    }
    start < end
}
