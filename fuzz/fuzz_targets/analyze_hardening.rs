#![no_main]
use libfuzzer_sys::fuzz_target;

// Fuzz the ELF hardening analysis (`lint`): arbitrary bytes -> PIE/RELRO/NX/canary/fortify.
// Must never panic on a malformed binary, and must read the facts that goblin's whole parse reads.
fuzz_target!(|data: &[u8]| {
    scratchsmith::elf::assert_reads_as_goblin(data);
    let _ = scratchsmith::lint::hardening_from_bytes(data);
});
