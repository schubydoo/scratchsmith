//! A library shares the RPATH list that it inherits with every other library below the same
//! object, so the memory of a walk does not grow with the RPATH entries times the libraries
//! (TASK-819). Nor does it grow with the length that `$ORIGIN` gives the entries of a search path
//! (TASK-953, TASK-976). A counting allocator measures the peak of the bytes held during the walk.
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
            big_endian: false,
            arm_float: 0,
            uses_dlopen: false,
            loader_name: None,
            e_type: goblin::elf::header::ET_DYN,
            pie: false,
            no_open: false,
            plain_loader: true,
            loader_fault: None,
            musl_fault: None,
            libc: None,
        }))
    }
}

// A program at `exe` in a deep directory, with a loader and a search path, that needs `l`.
struct Deep(&'static str, String);

impl LinkInfoSource for Deep {
    fn read(&self, path: &Path) -> anyhow::Result<Option<ElfInfo>> {
        let program = path.ends_with("exe");
        let tree = Tree("/l/ld-musl-x86_64.so.1").read(Path::new("/b"))?;
        Ok(tree.map(|info| ElfInfo {
            interpreter: program.then(|| self.0.to_owned()),
            needed: program.then(|| "l".to_owned()).into_iter().collect(),
            runpaths: program.then(|| self.1.clone()).into_iter().collect(),
            ..info
        }))
    }
}

// The glibc library `<n>` needs `<n + 1>`, up to CHAIN, and finds it through two `$ORIGIN`.
struct Chain;

// Enough to pass the limit of the test if each path doubles, and few enough that the test then fails
// in seconds.
const CHAIN: usize = 18;

impl LinkInfoSource for Chain {
    fn read(&self, path: &Path) -> anyhow::Result<Option<ElfInfo>> {
        let at: usize = path.file_name().unwrap().to_str().unwrap().parse()?;
        let tree = Tree("").read(Path::new("/b"))?;
        Ok(tree.map(|info| ElfInfo {
            needed: (at < CHAIN)
                .then(|| (at + 1).to_string())
                .into_iter()
                .collect(),
            runpaths: vec!["$ORIGIN/../$ORIGIN".to_owned()],
            ..info
        }))
    }
}

// Each library could double the path of the next one.
fn a_chain_of_origins_does_not_double_the_path(root: &Path) {
    std::fs::create_dir(root.join("c")).unwrap();
    std::os::unix::fs::symlink(".", root.join("c/c")).unwrap();
    for at in 0..=CHAIN {
        std::fs::write(root.join(format!("c/{at}")), "").unwrap();
    }
    let before = HELD.load(Relaxed);
    PEAK.store(before, Relaxed);
    let walked = resolve_with(&root.join("c/0"), &Sysroot::new(root), &[], &Chain).unwrap();
    let peak = PEAK.load(Relaxed) - before;
    assert_eq!((walked.libs.len(), walked.missing.len()), (CHAIN, 0));
    assert!(peak < 1 << 20, "peak {peak}");
}

// The CPU time of this process, which other work on the host does not add to.
fn cpu_seconds() -> i64 {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` is a valid timespec for the call to write.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &raw mut now) };
    assert_eq!(rc, 0);
    now.tv_sec
}

// Each search path is about 1 MiB, and expands to 250 MiB or more. Its last entry has the library.
fn a_long_search_path_is_expanded_an_entry_at_a_time(root: &Path, loader: &'static str) {
    let dir = (0..18).fold(root.to_path_buf(), |dir, _| dir.join("d".repeat(200)));
    std::fs::create_dir_all(dir.join("x")).unwrap();
    std::fs::write(dir.join("exe"), "").unwrap();
    std::fs::write(dir.join("x/l"), "").unwrap();
    let shapes = [
        ("one entry again and again", "$ORIGIN:".repeat(124_000)),
        (
            "long entries",
            (0..250).fold(String::new(), |list, i| {
                list + &"$ORIGIN".repeat(584) + &format!("{i}:")
            }),
        ),
        (
            "different short entries",
            (0..74_000).fold(String::new(), |list, i| list + &format!("$ORIGIN/{i:05}:")),
        ),
    ];
    for (shape, list) in shapes {
        let source = Deep(loader, list + "$ORIGIN/x");
        let before = HELD.load(Relaxed);
        PEAK.store(before, Relaxed);
        let started = cpu_seconds();
        let walked = resolve_with(&dir.join("exe"), &Sysroot::new(root), &[], &source).unwrap();
        let peak = PEAK.load(Relaxed) - before;
        let shape = format!("{shape} with {loader}");
        assert_eq!((walked.libs.len(), walked.missing.len()), (1, 0), "{shape}");
        assert!(peak < 32 << 20, "{shape}: peak {peak}");
        // About 2 s in all. A scan of the list for each entry takes many minutes.
        let took = cpu_seconds() - started;
        assert!(took < 60, "{shape}: {took} s");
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
        a_long_search_path_is_expanded_an_entry_at_a_time(&root, loader);
    }
    a_chain_of_origins_does_not_double_the_path(&root);
}
