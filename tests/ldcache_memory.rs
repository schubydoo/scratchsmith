//! The soname check that `pack` runs on every staged ELF reads the `DT_SONAME` entries as they
//! come, so the memory it holds does not grow with the dynamic section (TASK-605). A counting
//! allocator measures the peak of the bytes held during the check.
//!
//! The counters are global to this test binary, so this file must keep a single test: another
//! one running beside it would add its own allocations to the peak.

use scratchsmith::ldcache::{ClimbingName, TooManySonames, NAME_KEPT_MAX};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

struct Counting;

static HELD: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's layout goes on to the system allocator as it came.
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            let held = HELD.fetch_add(layout.size(), Relaxed) + layout.size();
            PEAK.fetch_max(held, Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        HELD.fetch_sub(layout.size(), Relaxed);
        // SAFETY: `ptr` came from `alloc` above with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

// An ELF64 shared object whose dynamic section holds DT_STRTAB, `others` DT_DEBUG entries,
// then `sonames` DT_SONAME entries that all name the start of `strtab`, then DT_NULL.
fn many_sonames(others: usize, sonames: usize, strtab: &[u8]) -> Vec<u8> {
    let dyn_off = 64 + 2 * 56;
    let dyn_len = (others + sonames + 2) * 16;
    let str_off = dyn_off + dyn_len;
    let total = (str_off + strtab.len()) as u64;
    let mut b = b"\x7fELF\x02\x01\x01".to_vec();
    b.resize(16, 0);
    b.extend(3u16.to_le_bytes()); // ET_DYN
    b.extend(62u16.to_le_bytes()); // EM_X86_64
    b.extend(1u32.to_le_bytes());
    b.extend(0u64.to_le_bytes()); // e_entry
    b.extend(64u64.to_le_bytes()); // e_phoff
    b.extend(0u64.to_le_bytes()); // e_shoff
    b.extend(0u32.to_le_bytes());
    for half in [64u16, 56, 2, 64, 0, 0] {
        b.extend(half.to_le_bytes());
    }
    b.extend(1u32.to_le_bytes()); // PT_LOAD
    b.extend(5u32.to_le_bytes());
    for word in [0, 0, 0, total, total, 0x1000] {
        b.extend(word.to_le_bytes());
    }
    let (d, len) = (dyn_off as u64, dyn_len as u64);
    b.extend(2u32.to_le_bytes()); // PT_DYNAMIC
    b.extend(6u32.to_le_bytes());
    for word in [d, d, d, len, len, 8] {
        b.extend(word.to_le_bytes());
    }
    let entries = std::iter::once((5, str_off as u64)) // DT_STRTAB
        .chain(std::iter::repeat_n((21, 0), others)) // DT_DEBUG
        .chain(std::iter::repeat_n((14, 0), sonames)) // DT_SONAME
        .chain([(0, 0)]); // DT_NULL
    for (tag, val) in entries {
        b.extend(u64::to_le_bytes(tag));
        b.extend(u64::to_le_bytes(val));
    }
    b.extend(strtab);
    b
}

// The peak of the bytes held while `pack`'s check reads `file` in 4 KiB blocks, and what it
// found.
fn peak_of_check(file: &[u8]) -> (usize, std::io::Result<Option<ClimbingName>>) {
    let before = HELD.load(Relaxed);
    PEAK.store(before, Relaxed);
    let found = scratchsmith::ldcache::climbing_soname_read(file.len() as u64, 4096, |buf, at| {
        buf.copy_from_slice(&file[usize::try_from(at).unwrap()..][..buf.len()]);
        Ok(())
    });
    (PEAK.load(Relaxed) - before, found)
}

// Dynamic sections of 3 MiB and 17 MiB, each with the 65536 DT_SONAME entries the check holds,
// and one with an entry more, which it refuses, each hold under 1 MiB. The bound: 8
// blocks of 4 KiB (32 KiB), and the list of starts, 8 bytes each, which grows by doubling to
// 512 KiB and so holds 256 KiB + 512 KiB at its last growth: 800 KiB in all. The check that
// listed every entry and start held 16 bytes per entry more. A climbing name with no NUL that
// runs 16 MiB to the end of the file holds no more: only its first `NAME_KEPT_MAX` bytes are
// copied. The one bound catches both regressions: a list of every entry held 3 MiB at least
// here, and a copy of the long name 16 MiB.
#[test]
fn the_soname_check_holds_a_fixed_amount_of_memory() {
    let held = 1 << 16;
    let lib = b"libx.so\0";
    let long = [&b"../"[..], &vec![b'a'; 16 << 20]].concat();
    let cases = [
        many_sonames(1 << 17, held, lib),
        many_sonames(1 << 20, held, lib),
        many_sonames(1 << 20, held + 1, lib),
        many_sonames(0, 1, &long),
    ];
    let (peaks, found): (Vec<usize>, Vec<_>) = cases.iter().map(|f| peak_of_check(f)).unzip();
    assert!(peaks.iter().all(|&p| p < 1 << 20), "peaks {peaks:?}");
    let [a, b, refused, climbing] = <[_; 4]>::try_from(found).unwrap();
    assert_eq!(a.unwrap(), None);
    assert_eq!(b.unwrap(), None);
    assert!(refused
        .unwrap_err()
        .get_ref()
        .unwrap()
        .is::<TooManySonames>());
    let climbing = climbing.unwrap().unwrap();
    assert_eq!(climbing.kept, long[..NAME_KEPT_MAX]);
    assert_eq!(climbing.len, long.len() as u64);
}
