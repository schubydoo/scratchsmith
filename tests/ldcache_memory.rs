//! The soname check that `pack` runs on every staged ELF reads the DT_SONAME entries as they
//! come, so the memory it holds does not grow with the dynamic section (TASK-605). A counting
//! allocator measures the peak of the bytes held during the check.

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

// An ELF64 shared object whose dynamic section holds DT_STRTAB, then `sonames` DT_SONAME
// entries that all name "libx.so", then DT_NULL.
fn many_sonames(sonames: usize) -> Vec<u8> {
    let dyn_off = 64 + 2 * 56;
    let dyn_len = (sonames + 2) * 16;
    let str_off = dyn_off + dyn_len;
    let strtab = b"libx.so\0";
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
        .chain(std::iter::repeat_n((14, 0), sonames)) // DT_SONAME
        .chain([(0, 0)]); // DT_NULL
    for (tag, val) in entries {
        b.extend(u64::to_le_bytes(tag));
        b.extend(u64::to_le_bytes(val));
    }
    b.extend(strtab);
    b
}

// The peak of the bytes held while `pack`'s check reads `file` in 4 KiB blocks.
fn peak_of_check(file: &[u8]) -> usize {
    let before = HELD.load(Relaxed);
    PEAK.store(before, Relaxed);
    let found = scratchsmith::ldcache::climbing_soname_read(file.len() as u64, 4096, |buf, at| {
        buf.copy_from_slice(&file[at as usize..][..buf.len()]);
        Ok(())
    });
    let peak = PEAK.load(Relaxed) - before;
    assert_eq!(found.unwrap(), None);
    peak
}

// Dynamic sections of 2 MiB and 16 MiB hold the same peak, under 1 MiB: 8 blocks of 4 KiB and
// up to 65536 starts of 8 bytes. The check that listed every entry and start held 6 MiB and
// 48 MiB.
#[test]
fn the_soname_check_holds_a_fixed_amount_of_memory() {
    let mut peaks = Vec::new();
    for sonames in [1 << 17, 1 << 20] {
        let file = many_sonames(sonames);
        assert!(file.len() > sonames * 16);
        peaks.push(peak_of_check(&file));
    }
    assert!(peaks.iter().all(|&p| p < 1 << 20), "peaks {peaks:?}");
    assert!(peaks[1] <= peaks[0] + (1 << 12), "peaks {peaks:?}");
}
