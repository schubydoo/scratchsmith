#![no_main]
use libfuzzer_sys::fuzz_target;

// Fuzz the untrusted-ELF parsing path: arbitrary bytes -> dynamic-linking facts. Scratchsmith
// is a "point it at any binary" tool, so a malformed ELF must return an error, never panic.
fuzz_target!(|data: &[u8]| {
    // The byte-level DT_SONAME read that runs on every staged ELF before the host's ldconfig.
    let _ = scratchsmith::ldcache::raw_sonames(data);
    if let Ok(info) = scratchsmith::resolver::parse_elf_info(data) {
        // TASK-367: what parse_elf_info copies out is bounded, however many entries share one
        // string: no name over 4096 bytes, and 1 MiB in all.
        let names = info.needed.iter().chain(&info.rpaths).chain(&info.runpaths);
        let names: Vec<&String> = names.chain(&info.interpreter).chain(&info.soname).collect();
        assert!(names.iter().all(|n| n.len() <= 4096), "a name over 4096 bytes");
        assert!(names.iter().map(|n| n.len()).sum::<usize>() <= 1 << 20);
        // Also drive the accessors that classify the parsed (untrusted) facts.
        let _ = info.linking();
        let _ = info.uses_libc();
        // The musl refusals quote PT_INTERP, and main prints them to the user's terminal. They
        // may not carry a character that breaks or reorders a line: a Cc control, a line or
        // paragraph separator, a bidi embedding, override or isolate. The set the escape uses.
        if info.is_musl() {
            let path = std::path::Path::new("/fuzz/app");
            if let Err(err) = scratchsmith::resolver::ensure_packable_musl(path, &info) {
                use scratchsmith::resolver::breaks_a_line;
                let text = format!("{err:#}");
                assert!(
                    !text.chars().any(breaks_a_line),
                    "the musl refusal carries a character that breaks a line: {text:?}"
                );
            }
        }
    }
});
