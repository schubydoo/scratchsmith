//! A library shares the RPATH list that it inherits with every other library below the same
//! object, so the memory of a walk does not grow with the RPATH entries times the libraries
//! (TASK-819). A counting allocator measures the peak of the bytes held during the walk.
//!
//! The counters are global to this test binary, so this file must keep a single test: another
//! one running beside it would add its own allocations to the peak.

// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping.
#![allow(clippy::disallowed_methods)]

use scratchsmith::resolver::{resolve_with, ElfInfo, LinkInfoSource, Sysroot};
use std::alloc::{GlobalAlloc, Layout, System};
use std::path::Path;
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

const LIBS: usize = 200;
const ENTRIES: usize = 2000;

// The program needs each `a<n>`, which needs `b<n>`. Every second `a<n>` has an RPATH of its own.
// The field is the program's loader.
struct Tree(&'static str);

impl LinkInfoSource for Tree {
    fn read(&self, path: &Path) -> anyhow::Result<Option<ElfInfo>> {
        let name = path.file_name().unwrap().to_str().unwrap();
        let (needed, rpath) = if name == "exe" {
            let dirs = (0..ENTRIES).map(|i| format!(":/no/such/directory/{i}"));
            let rpath = std::iter::once("/l".to_owned()).chain(dirs).collect();
            ((0..LIBS).map(|i| format!("a{i}")).collect(), Some(rpath))
        } else if let Some(n) = name.strip_prefix('a') {
            let own = n.parse::<usize>()? % 2 == 0;
            (vec![format!("b{n}")], own.then(|| format!("/own/{n}")))
        } else {
            (Vec::new(), None)
        };
        Ok(Some(ElfInfo {
            interpreter: (name == "exe").then(|| self.0.to_owned()),
            needed,
            rpaths: rpath.into_iter().collect(),
            runpaths: Vec::new(),
            soname: None,
            is_64: true,
            machine: goblin::elf::header::EM_X86_64,
            uses_dlopen: false,
            loader_name: None,
            e_type: goblin::elf::header::ET_DYN,
            pie: false,
            libc: None,
        }))
    }
}

// The one list is under 1 MiB, and the object being searched holds a few copies of it. A copy per
// library in the queue held over 20 MiB.
#[test]
fn libraries_share_the_rpath_list_they_inherit() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    std::fs::create_dir(root.join("l")).unwrap();
    std::fs::write(root.join("exe"), "").unwrap();
    std::fs::write(root.join("l/ld-linux-x86-64.so.2"), "").unwrap();
    std::fs::write(root.join("l/ld-musl-x86_64.so.1"), "").unwrap();
    for i in 0..LIBS {
        std::fs::write(root.join(format!("l/a{i}")), "").unwrap();
        std::fs::write(root.join(format!("l/b{i}")), "").unwrap();
    }
    let sysroot = Sysroot::new(&root);
    for loader in ["/l/ld-linux-x86-64.so.2", "/l/ld-musl-x86_64.so.1"] {
        let before = HELD.load(Relaxed);
        PEAK.store(before, Relaxed);
        let walked = resolve_with(&root.join("exe"), &sysroot, &[], &Tree(loader)).unwrap();
        let peak = PEAK.load(Relaxed) - before;
        assert_eq!((walked.libs.len(), walked.missing.len()), (2 * LIBS, 0));
        assert_eq!(walked.musl.is_some(), loader.contains("musl"));
        assert!(peak < 8 << 20, "{loader}: peak {peak}");
    }
}
