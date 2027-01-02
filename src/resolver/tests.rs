use super::*;
use crate::display::breaks_a_line;
use crate::test_support::{dso_bytes, optional, required};

// TASK-482. Only `/` is the host: a canonical directory is a sysroot, and a resolution
// with none set reads the host.
#[test]
fn only_slash_is_the_host_root() {
    assert!(Root::host().is_host());
    assert!(Root::new("/").is_host());
    let tmp = tempfile::tempdir().unwrap();
    let dir = std::fs::canonicalize(tmp.path()).unwrap();
    assert!(!Root::new(&dir).is_host());
    assert!(!Sysroot::new(&dir).root().is_host());
    let host = Resolution::default();
    assert!(host.sysroot.is_host());
    assert_eq!(host.root(), Path::new("/"));
}

thread_local! {
    // TASK-563: a swap of a directory for a link, armed for one helper's read.
    static SWAP_AT: std::cell::RefCell<Option<(&'static str, PathBuf, PathBuf)>> =
        const { std::cell::RefCell::new(None) };
}

thread_local! {
    // TASK-563: the swap a test hook makes: the directory, and the value of the link that
    // replaces it. Set by the pack and stager tests, and read by `swap_once`.
    pub(crate) static SWAP: std::cell::RefCell<Option<(PathBuf, PathBuf)>> =
        const { std::cell::RefCell::new(None) };
}

thread_local! {
    // Whether `listed_as` changes the case of a name.
    pub(super) static OTHER_CASE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

// What `names_of` reads for `name`. In the other case, a file is as in a directory that ignores case: a
// lookup finds it by a name that the list does not have.
pub(super) fn listed_as(name: &[u8]) -> Cow<'_, [u8]> {
    if OTHER_CASE.get() {
        name.to_ascii_uppercase().into()
    } else {
        name.into()
    }
}

// Swap `dir` for a link to `link`, keeping `dir` beside it as `<dir>.walked`.
pub(crate) fn swap_dir(dir: &Path, link: &Path) {
    fs::rename(dir, dir.with_extension("walked")).unwrap();
    std::os::unix::fs::symlink(link, dir).unwrap();
}

// A hook that makes the swap `SWAP` holds, once.
pub(crate) fn swap_once(_: &Path) {
    if let Some((dir, link)) = SWAP.with(|swap| swap.borrow_mut().take()) {
        swap_dir(&dir, &link);
    }
}

// Called in `cached_as`, `arch_fits` and `arch_of`, before their
// read. The helper's caller already walked the path, so the swap lands between that walk
// and the helper's read. It is undone when the helper returns, so the rest of the walk sees
// the root as it was.
pub(super) fn swap_before(at: &str) -> Option<Unswap> {
    let (_, dir, link) = SWAP_AT.with(|s| s.borrow_mut().take_if(|(name, ..)| *name == at))?;
    swap_dir(&dir, &link);
    Some(Unswap(dir))
}

pub(super) struct Unswap(PathBuf);

impl Drop for Unswap {
    fn drop(&mut self) {
        // While a panic unwinds, a second one would abort the test and hide the first.
        if std::thread::panicking() {
            return;
        }
        fs::remove_file(&self.0).unwrap();
        fs::rename(self.0.with_extension("walked"), &self.0).unwrap();
    }
}

#[test]
fn push_unique_drops_repeats() {
    let mut v = Vec::new();
    push_unique(&mut v, "a");
    push_unique(&mut v, "b");
    push_unique(&mut v, "a");
    assert_eq!(v, ["a", "b"]);
}

// TASK-589. A test that panics with a swap in place shows its own panic: the undo, which
// would fail too, does not panic a second time and abort the run.
#[test]
fn an_unswap_during_a_panic_keeps_the_first_panic() {
    let tmp = tempfile::tempdir().unwrap();
    let gone = tmp.path().join("never-swapped");
    let caught = std::panic::catch_unwind(|| {
        let _undo = Unswap(gone);
        panic!("the test's own failure");
    });
    let payload = caught.unwrap_err();
    assert_eq!(
        payload.downcast_ref::<&str>(),
        Some(&"the test's own failure")
    );
}

// TASK-563: scripted facts by host path, each read walked in the root it is given. A read
// through a swapped directory finds nothing in the root but the host's file on the host.
struct InRoot(HashMap<PathBuf, ElfInfo>);

impl InRoot {
    fn lookup(&self, root: &Path, path: &Path) -> Option<ElfInfo> {
        canonical_in(root, path).and_then(|real| self.0.get(&real).cloned())
    }
}

impl LinkInfoSource for InRoot {
    fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
        Ok(self.lookup(Path::new("/"), path))
    }

    fn read_pinned_in(
        &self,
        root: &Path,
        path: &Path,
        _regular_only: bool,
    ) -> Result<(Option<ElfInfo>, Option<Pin>)> {
        Ok((self.lookup(root, path), None))
    }

    fn read_in(&self, root: &Path, path: &Path) -> Result<Option<ElfInfo>> {
        Ok(self.lookup(root, path))
    }
}

// Resolve `exe` in `root` with `at` armed to swap `dir` for a link to `host`.
pub(super) fn resolve_swapped(
    exe: &Path,
    root: &Path,
    infos: &[(PathBuf, ElfInfo)],
    swap: Option<(&'static str, PathBuf, PathBuf)>,
) -> Resolution {
    SWAP_AT.with(|s| *s.borrow_mut() = swap);
    let source = InRoot(infos.iter().cloned().collect());
    let res = resolve_with(exe, &Sysroot::new(root), &[], &source).unwrap();
    let unused = SWAP_AT.with(|s| s.borrow_mut().take());
    assert!(unused.is_none(), "the swap never ran: {unused:?}");
    res
}

// A 64-bit aarch64 library: what the host's copy reads as in the swap tests.
pub(super) fn elf_aarch64() -> ElfInfo {
    let mut info = elf(&[], &[], &[], None);
    info.machine = goblin::elf::header::EM_AARCH64;
    info
}

// TASK-427 (criterion 1): each copy limit takes exactly its limit and refuses one more.
#[test]
fn the_copy_limits_take_exactly_their_limit() {
    Copied::check_len("DT_NEEDED", &"a".repeat(NAME_MAX)).unwrap();
    let err = Copied::check_len("DT_NEEDED", &"a".repeat(NAME_MAX + 1)).unwrap_err();
    assert!(err.to_string().contains("over the limit of 4096"), "{err}");

    let mut copied = Copied::default();
    copied
        .count("DT_NEEDED", &"a".repeat(COPIED_BYTES_MAX))
        .unwrap();
    let err = copied.count("DT_NEEDED", "a").unwrap_err();
    assert!(err.is::<CopyLimit>(), "{err}");

    let mut copied = Copied::default();
    for _ in 0..COPIED_NAMES_MAX {
        copied.count("DT_NEEDED", "").unwrap();
    }
    let err = copied.count("DT_NEEDED", "").unwrap_err();
    assert!(err.is::<CopyLimit>(), "{err}");
}

// TASK-424: a 64-bit ELF with one PT_LOAD of `flags` over `payload` and, when `section`
// is set, a `.go.buildinfo` section of that type over it too. `payload` sits at file
// offset 0x200 and at address `addr`, so an `addr` off a 16-byte boundary moves where
// Go's aligned search starts.
pub(crate) fn go_elf(payload: &[u8], addr: u64, flags: u32, section: Option<u32>) -> Vec<u8> {
    let word = |b: &mut Vec<u8>, v: u64, n: usize| b.extend(&v.to_le_bytes()[..n]);
    let data_at = 0x200u64;
    let shstrtab = b"\0.go.buildinfo\0.shstrtab\0";
    let shstr_at = data_at + payload.len() as u64;
    let sh_at = (shstr_at + shstrtab.len() as u64).next_multiple_of(8);
    let shnum = if section.is_some() { 3 } else { 0 };
    let mut b = b"\x7fELF\x02\x01\x01".to_vec();
    b.resize(16, 0);
    word(&mut b, 2, 2); // ET_EXEC
    word(&mut b, 62, 2); // EM_X86_64
    word(&mut b, 1, 4);
    word(&mut b, 0, 8); // e_entry
    word(&mut b, 64, 8); // e_phoff
    word(&mut b, if shnum > 0 { sh_at } else { 0 }, 8);
    word(&mut b, 0, 4);
    for half in [64, 56, 1, 64, shnum, if shnum > 0 { 2 } else { 0 }] {
        word(&mut b, half, 2);
    }
    word(&mut b, 1, 4); // PT_LOAD
    word(&mut b, u64::from(flags), 4);
    for v in [
        data_at,
        addr,
        addr,
        payload.len() as u64,
        payload.len() as u64,
        16,
    ] {
        word(&mut b, v, 8);
    }
    b.resize(usize::try_from(data_at).unwrap(), 0);
    b.extend(payload);
    b.extend(shstrtab);
    b.resize(usize::try_from(sh_at).unwrap(), 0);
    if let Some(kind) = section {
        b.extend([0u8; 64]);
        // name, type, flags, addr, offset, size, link, info, addralign, entsize
        word(&mut b, 1, 4);
        word(&mut b, u64::from(kind), 4);
        for v in [3, addr, data_at, payload.len() as u64] {
            word(&mut b, v, 8);
        }
        word(&mut b, 0, 8);
        for v in [16, 0] {
            word(&mut b, v, 8);
        }
        word(&mut b, 15, 4);
        word(&mut b, 3, 4); // SHT_STRTAB
        for v in [0, 0, shstr_at, shstrtab.len() as u64] {
            word(&mut b, v, 8);
        }
        word(&mut b, 0, 8);
        for v in [1, 0] {
            word(&mut b, v, 8);
        }
    }
    b
}

// `len` bytes with Go's magic at `at`.
pub(crate) fn go_payload(len: usize, at: usize) -> Vec<u8> {
    let mut p = vec![0u8; len];
    let magic = b"\xff Go buildinf:";
    p[at..at + magic.len()].copy_from_slice(magic);
    p
}

// TASK-425: a file takes a slot only while fewer than the cap are held, and gives it back
// when it closes. A count of the test's own, so other tests' pins do not race it.
#[test]
fn a_pin_takes_a_slot_under_the_cap_and_gives_it_back_on_drop() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static LIVE: AtomicUsize = AtomicUsize::new(0);
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("lib.so");
    fs::write(&path, b"\x7fELF").unwrap();
    let open = || {
        let file = fs::File::open(&path).unwrap();
        let read = ReadStamp::new(4, &file.metadata().unwrap());
        (file, read)
    };
    let first = PinnedFile::hold_in(&LIVE, open(), 2).expect("a slot is free");
    let second = PinnedFile::hold_in(&LIVE, open(), 2).expect("a slot is free");
    assert_eq!(LIVE.load(Ordering::Acquire), 2);
    assert!(
        PinnedFile::hold_in(&LIVE, open(), 2).is_none(),
        "a third file is held past a cap of 2"
    );
    assert_eq!(LIVE.load(Ordering::Acquire), 2);
    drop(first);
    assert_eq!(LIVE.load(Ordering::Acquire), 1);
    let third = PinnedFile::hold_in(&LIVE, open(), 2).expect("the closed file's slot is free");
    drop((second, third));
    assert_eq!(LIVE.load(Ordering::Acquire), 0);
}

// TASK-425: `merge` takes every file the other set holds and, on the same path, keeps the
// first one kept, as `insert` does.
#[test]
fn merging_pins_takes_the_union_and_keeps_the_first() {
    let [a, b, c] = ["/lib/a.so", "/lib/b.so", "/lib/c.so"].map(PathBuf::from);
    let mut ours = Pins::default();
    assert!(ours.is_empty());
    assert_eq!(ours.len(), 0);
    ours.insert(a.clone(), Some(Pin::Digest([1; 32])));
    ours.insert(b.clone(), Some(Pin::Digest([2; 32])));
    assert!(!ours.is_empty());
    assert_eq!(ours.len(), 2);
    let mut theirs = Pins::default();
    theirs.insert(b.clone(), Some(Pin::Digest([3; 32])));
    theirs.insert(c.clone(), Some(Pin::Digest([4; 32])));
    ours.merge(theirs);
    assert_eq!(ours.len(), 3);
    assert_eq!(ours.digest(&a), Some(&[1; 32]));
    assert_eq!(ours.digest(&b), Some(&[2; 32]));
    assert_eq!(ours.digest(&c), Some(&[4; 32]));
}

// TASK-425: what a resolution holds open is no fact about the binary, so two resolutions
// of it compare equal whatever their pins hold.
#[test]
fn two_resolutions_compare_equal_whatever_their_pins_hold() {
    let plain = Resolution::default();
    let mut pinned = plain.clone();
    pinned
        .pins
        .insert(PathBuf::from("/lib/libc.so.6"), Some(Pin::Digest([0; 32])));
    assert_eq!(plain, pinned);
}

// TASK-425: the glibc walk keeps the ELF type of a library the binary named and of an
// `--include`d ELF alike, so the stager checks each copy (TASK-370, TASK-405).
#[test]
fn a_declared_library_and_an_include_keep_their_elf_type() {
    use goblin::elf::header::{ET_DYN, ET_EXEC};
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = root.join("app/exe");
    let dep = root.join("app/lib/libdep.so.1");
    let plug = root.join("plug/plugin.so");
    for p in [&exe, &dep, &plug] {
        touch(p);
    }
    let mut plugin = elf(&[], &[], &[], None);
    plugin.e_type = ET_EXEC;
    let infos = HashMap::from([
        (
            canonical(&exe),
            elf(&["libdep.so.1"], &[], &["$ORIGIN/lib"], None),
        ),
        (canonical(&dep), elf(&[], &[], &[], None)),
        (canonical(&plug), plugin),
    ]);
    let include = plug.display().to_string();
    let res = resolve_with(
        &exe,
        &Sysroot::new(root),
        std::slice::from_ref(&include),
        &MapSource { infos },
    )
    .unwrap();
    assert_eq!(res.elf_types.get(&canonical(&dep)), Some(&ET_DYN));
    assert_eq!(res.elf_types.get(&canonical(&plug)), Some(&ET_EXEC));
}

#[test]
fn go_build_info_is_read_from_a_section_unless_it_holds_no_bytes() {
    use goblin::elf::section_header::{SHT_NOBITS, SHT_PROGBITS};
    let payload = go_payload(64, 16);
    // The section is searched, whatever the PT_LOAD's flags say.
    assert!(has_go_build_info(&go_elf(
        &payload,
        0x1000,
        4,
        Some(SHT_PROGBITS)
    )));
    // A NOBITS section holds no file bytes, so the magic under it does not count, and
    // Go does not fall back to the PT_LOAD when the section is there.
    assert!(!has_go_build_info(&go_elf(
        &payload,
        0x1000,
        6,
        Some(SHT_NOBITS)
    )));
}

#[test]
fn go_build_info_without_a_section_is_in_a_writable_data_pt_load_only() {
    use goblin::elf::program_header::{PF_R, PF_W, PF_X};
    let payload = go_payload(64, 16);
    let found = |flags| has_go_build_info(&go_elf(&payload, 0x1000, flags, None));
    assert!(found(PF_R | PF_W));
    assert!(!found(PF_R | PF_W | PF_X), "executable");
    assert!(!found(PF_R), "read-only");
}

#[test]
fn go_build_info_needs_its_whole_header_past_an_aligned_magic() {
    use goblin::elf::section_header::SHT_PROGBITS;
    // The address sits 8 bytes before a 16-byte boundary, so the search starts 8 bytes in
    // and the fourth chunk (i = 3) begins 56 bytes into the section.
    let at = 8 + 3 * 16;
    let found =
        |len| has_go_build_info(&go_elf(&go_payload(len, at), 0x1008, 4, Some(SHT_PROGBITS)));
    assert!(found(at + 32), "a whole 32-byte header after the magic");
    assert!(!found(at + 31), "one byte short of the header");
    assert!(!found(at + 16), "half the header");
}

#[test]
fn a_host_path_you_typed_is_escaped_when_it_cannot_be_located() {
    // With no --sysroot the path is the host's, and its error escapes it like a root's.
    let tmp = tempfile::tempdir().unwrap();
    let missing = tmp.path().join("John's\napp");
    let err = format!("{:#}", locate(Path::new("/"), &missing).unwrap_err());
    assert!(
        err.contains("locating ") && err.contains("John\\'s\\napp"),
        "{err}"
    );
    assert!(!err.contains('\n'), "{err}");
}

#[test]
fn a_file_past_the_cap_is_kept_by_its_digest() {
    // TASK-410. With no slot free the file closes and its bytes' SHA-256 is kept.
    let exe = std::env::current_exe().unwrap();
    let bytes = std::fs::read(&exe).unwrap();
    let held = || {
        let file = std::fs::File::open(&exe).unwrap();
        let read = ReadStamp::new(bytes.len() as u64, &file.metadata().unwrap());
        (file, read)
    };
    match keep(held(), &bytes, 0) {
        Pin::Digest(digest) => assert_eq!(digest, sha256(&bytes)),
        Pin::Open(_) => panic!("a file past the cap is held open"),
    }
    assert!(matches!(keep(held(), &bytes, usize::MAX), Pin::Open(_)));
    let mut pins = Pins::default();
    pins.insert(exe.clone(), Some(Pin::Digest(sha256(&bytes))));
    assert!(pins.get(&exe).is_none(), "a digest is no file to copy from");
    assert_eq!(pins.digest(&exe), Some(&sha256(&bytes)));
}

// TASK-456. `read` keeps nothing, so with every slot taken it hashes nothing either.
#[test]
fn a_plain_read_takes_no_digest_when_every_pin_slot_is_full() {
    let exe = std::env::current_exe().unwrap();
    PIN_CAP.with(|c| c.set(Some(0)));
    DIGESTS.with(|n| n.set(0));
    let info = GoblinSource.read(&exe).unwrap();
    let info_in = GoblinSource.read_in(Path::new("/"), &exe).unwrap();
    let digests = DIGESTS.with(std::cell::Cell::get);
    // The counter can count: a pinned read past the cap takes a digest.
    let (_, pin) = GoblinSource.read_pinned(&exe).unwrap();
    let pinned_digests = DIGESTS.with(std::cell::Cell::get);
    PIN_CAP.with(|c| c.set(None));
    assert!(info.is_some() && info_in.is_some());
    assert_eq!(digests, 0, "a plain read hashed the file");
    assert!(matches!(pin, Some(Pin::Digest(_))));
    assert_eq!(pinned_digests, 1);
}

#[test]
fn a_glibc_release_is_two_or_three_numbers_and_nothing_else() {
    assert_eq!(glibc_release("GLIBC_2.34"), Some(vec![2, 34]));
    assert_eq!(glibc_release("GLIBC_2.3.4"), Some(vec![2, 3, 4]));
    for name in [
        "GLIBC_PRIVATE",
        "GLIBC_ABI_DT_RELR",
        "GLIBC_2",
        "GLIBC_2.3.4.5",
        "GLIBC_2.+3",
        "GLIBC_2..3",
        "GLIBCXX_3.4.30",
        "2.34",
    ] {
        assert_eq!(glibc_release(name), None, "{name}");
    }
    // Ordered as numbers, not as text: 2.10 is newer than 2.9.
    assert!(glibc_release("GLIBC_2.10") > glibc_release("GLIBC_2.9"));
}

#[test]
fn symbol_versions_read_what_a_real_binary_needs_and_its_libc_defines() {
    let id = required!(std::fs::read("/usr/bin/id").ok(), "no /usr/bin/id to read");
    let needed = symbol_versions(&id).unwrap().needed;
    assert!(
        needed
            .iter()
            .any(|(file, v)| file == "libc.so.6" && glibc_release(v).is_some()),
        "{needed:?}"
    );
    // The libc it runs against defines every GLIBC_ version it needs from libc.so.6.
    let resolution = resolve(Path::new("/usr/bin/id"), &Sysroot::new("/")).unwrap();
    let libc = resolution
        .libs
        .iter()
        .find(|lib| lib.soname == "libc.so.6")
        .expect("id links libc.so.6");
    let defined = symbol_versions(&std::fs::read(&libc.path).unwrap())
        .unwrap()
        .defined;
    for (file, version) in &needed {
        if file == "libc.so.6" {
            assert!(defined.contains(version), "{version} not in {defined:?}");
        }
    }
    // Not an ELF: an error, and no panic.
    assert!(symbol_versions(b"not an elf").is_err());
}

#[test]
fn no_interpreter_and_no_needed_is_static() {
    assert_eq!(elf(&[], &[], &[], None).linking(), Linking::Static);
}

#[test]
fn an_interpreter_means_dynamic() {
    assert_eq!(
        elf(&[], &[], &[], Some("/lib64/ld-linux-x86-64.so.2")).linking(),
        Linking::Dynamic
    );
}

#[test]
fn needed_libs_mean_dynamic_even_without_an_interpreter() {
    // A shared object has DT_NEEDED but no PT_INTERP; it still needs resolution.
    assert_eq!(
        elf(&["libc.so.6"], &[], &[], None).linking(),
        Linking::Dynamic
    );
}

// A 64-bit ET_DYN ELF whose dynamic section holds `needed` DT_NEEDED entries, every one
// naming the same string of `len` bytes.
fn elf_naming_one_string(needed: usize, len: usize) -> Vec<u8> {
    elf_with_entries(1, needed, &"a".repeat(len)) // DT_NEEDED
}

// A shared object whose DT_SONAME is `soname`, the same on every host.
fn dso_named(soname: &str) -> Vec<u8> {
    elf_with_entries(14, 1, soname) // DT_SONAME
}

// An ELF whose `count` dynamic entries of `tag` all name the one string `name`.
fn elf_with_entries(tag: u64, count: usize, name: &str) -> Vec<u8> {
    let mut strtab = vec![0u8];
    strtab.extend(name.as_bytes());
    strtab.push(0);
    // All at string offset 1.
    let entries = std::iter::repeat_n((tag, 1), count);
    dso_bytes(goblin::elf::header::EM_X86_64, entries, strtab)
}

#[test]
fn an_elf_whose_entries_share_one_long_string_is_refused() {
    // TASK-367 (F71): each DT_NEEDED entry was copied, so memory grew with entries x length.
    let fine = parse_elf_info(&elf_naming_one_string(3, 16)).unwrap();
    assert_eq!(fine.needed, vec!["a".repeat(16); 3]);
    // A name longer than PATH_MAX.
    let err = parse_elf_info(&elf_naming_one_string(1, NAME_MAX + 1)).unwrap_err();
    assert!(
        format!("{err:#}").contains("DT_NEEDED entry is 4097 bytes"),
        "{err:#}"
    );
    // Names within the length limit that add up past the byte budget: a 1 MiB file that
    // would copy 1 GiB.
    let bytes = elf_naming_one_string(4096, NAME_MAX);
    let err = parse_elf_info(&bytes).unwrap_err();
    assert!(format!("{err:#}").contains("over the limit of"), "{err:#}");
    // And past the count, with empty names.
    let err = parse_elf_info(&elf_naming_one_string(COPIED_NAMES_MAX + 1, 0)).unwrap_err();
    assert!(format!("{err:#}").contains("65536 names"), "{err:#}");
}

#[test]
fn a_search_path_list_is_bounded_per_entry_not_as_a_whole() {
    // ld.so splits DT_RPATH and DT_RUNPATH on ':' and limits no whole list, so a build with
    // one -rpath per dependency can hold a list past PATH_MAX. Only an entry is a path.
    let entry = format!("/nix/store/{}-dep/lib", "a".repeat(32));
    let long_list = vec![entry; 200].join(":");
    assert!(long_list.len() > NAME_MAX);
    for tag in [15, 29] {
        // DT_RPATH, DT_RUNPATH
        let info = parse_elf_info(&elf_with_entries(tag, 1, &long_list)).unwrap();
        let lists = if tag == 15 {
            info.rpaths
        } else {
            info.runpaths
        };
        assert_eq!(lists, vec![long_list.clone()]);
    }
    // One entry of the list past PATH_MAX is refused, as a name is.
    let list = format!("/lib:{}", "a".repeat(NAME_MAX + 1));
    let err = parse_elf_info(&elf_with_entries(29, 1, &list)).unwrap_err();
    assert!(err.is::<CopyLimit>(), "{err:#}");
    assert!(
        format!("{err:#}").contains("DT_RUNPATH entry is 4097 bytes"),
        "{err:#}"
    );
}

#[test]
fn rpath_and_runpath_are_kept_distinct() {
    // One ELF with both tags, each naming its own string.
    let strtab = b"\0/opt/rpath\0/opt/runpath\0".to_vec();
    let entries = [(15, 1), (29, 12)]; // DT_RPATH, DT_RUNPATH
    let bytes = dso_bytes(goblin::elf::header::EM_X86_64, entries, strtab);
    let info = parse_elf_info(&bytes).unwrap();
    assert_eq!(info.rpaths, vec!["/opt/rpath".to_string()]);
    assert_eq!(info.runpaths, vec!["/opt/runpath".to_string()]);
}

#[test]
fn an_elf_past_the_copy_limits_is_not_called_damaged() {
    // The file is intact, so asking for a rebuild or a reinstall would give the same refusal.
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("app");
    fs::write(&path, elf_naming_one_string(1, NAME_MAX + 1)).unwrap();
    for err in [
        read_elf_info(&path).unwrap_err(),
        GoblinSource.read(&path).unwrap_err(),
    ] {
        let text = format!("{err:#}");
        assert!(err.is::<CopyLimit>(), "{text}");
        assert!(!err.is::<UnparsableElf>(), "{text}");
        assert!(
            text.contains("not damage") && !text.contains("corrupt"),
            "{text}"
        );
    }
}

#[test]
fn a_weak_version_need_is_left_out() {
    let id = fs::read("/usr/bin/id").ok();
    let mut bytes = required!(id, "no /usr/bin/id to build the ELF from");
    let elf = goblin::elf::Elf::parse(&bytes).unwrap();
    let verneed = goblin::elf::section_header::SHT_GNU_VERNEED;
    let at = elf
        .section_headers
        .iter()
        .find(|h| h.sh_type == verneed)
        .filter(|_| elf.is_64 && elf.little_endian)
        .map(|h| usize::try_from(h.sh_offset).unwrap());
    let why = "/usr/bin/id is not a 64-bit little-endian ELF with version needs";
    let at = required!(at, why);
    drop(elf);
    let before = symbol_versions(&bytes).unwrap().needed;
    // The first need's vn_aux is at 8, and vna_flags at 4 in the entry that it points to.
    let aux = u32::from_le_bytes(bytes[at + 8..at + 12].try_into().unwrap());
    bytes[at + usize::try_from(aux).unwrap() + 4] |= 2; // VER_FLG_WEAK
    assert_eq!(symbol_versions(&bytes).unwrap().needed, before[1..]);
}

#[test]
fn symbol_versions_stops_at_the_copy_budget() {
    // TASK-368 (F72): every version-need entry can point at one shared chain of aux
    // entries, so pairs grow with needs x aux, and each pair copied the file name again.
    let id = fs::read("/usr/bin/id").ok();
    let mut bytes = required!(id, "no /usr/bin/id to build the ELF from");
    let elf = goblin::elf::Elf::parse(&bytes).unwrap();
    let verneed = goblin::elf::section_header::SHT_GNU_VERNEED;
    let at = elf
        .section_headers
        .iter()
        .position(|h| h.sh_type == verneed)
        .filter(|_| elf.is_64 && elf.little_endian);
    let why = "/usr/bin/id is not a 64-bit little-endian ELF with version needs";
    let at = required!(at, why);
    let sh = &elf.section_headers[at];
    let header =
        usize::try_from(elf.header.e_shoff).unwrap() + at * usize::from(elf.header.e_shentsize);
    let word = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    // The first need's file name and its first version's name, as dynstr offsets.
    let first = usize::try_from(sh.sh_offset).unwrap();
    let file = word(&bytes, first + 4);
    let version = word(&bytes, first + word(&bytes, first + 8) as usize + 8);
    drop(elf);
    assert_ne!(
        symbol_versions(&bytes).unwrap().needed,
        [] as [(String, String); 0]
    );

    // Append 300 needs that each walk one chain of 300 aux entries: 90000 pairs.
    let (needs, auxes) = (300usize, 300usize);
    let start = bytes.len();
    let chain = start + needs * 16;
    for n in 0..needs {
        let here = start + n * 16;
        bytes.extend(1u16.to_le_bytes()); // vn_version
        bytes.extend(u16::try_from(auxes).unwrap().to_le_bytes()); // vn_cnt
        bytes.extend(file.to_le_bytes()); // vn_file
        bytes.extend(u32::try_from(chain - here).unwrap().to_le_bytes()); // vn_aux
        bytes.extend((if n + 1 < needs { 16u32 } else { 0 }).to_le_bytes());
        // vn_next
    }
    for a in 0..auxes {
        bytes.extend([0u8; 8]); // vna_hash, vna_flags, vna_other
        bytes.extend(version.to_le_bytes()); // vna_name
        bytes.extend((if a + 1 < auxes { 16u32 } else { 0 }).to_le_bytes());
        // vna_next
    }
    let size = (bytes.len() - start) as u64;
    // Elf64_Shdr: sh_offset at 24, sh_size at 32, sh_info at 44.
    bytes[header + 24..header + 32].copy_from_slice(&(start as u64).to_le_bytes());
    bytes[header + 32..header + 40].copy_from_slice(&size.to_le_bytes());
    bytes[header + 44..header + 48].copy_from_slice(&u32::try_from(needs).unwrap().to_le_bytes());
    let err = symbol_versions(&bytes).unwrap_err();
    assert!(format!("{err:#}").contains("over the limit of"), "{err:#}");
    // The same walk over entries that give no pair: weak ones, and ones with no readable name.
    let mut skipped = bytes.clone();
    for (flags, name) in [(2u16, version), (0, u32::MAX)] {
        for entry in skipped[chain..].as_chunks_mut::<16>().0 {
            entry[4..6].copy_from_slice(&flags.to_le_bytes());
            entry[8..12].copy_from_slice(&name.to_le_bytes());
        }
        let err = symbol_versions(&skipped).expect_err("skipped entries count too");
        assert!(format!("{err:#}").contains("over the limit of"), "{err:#}");
    }
    // TASK-582: the walk's read of such a library keeps its facts and reads no versions.
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("lib");
    fs::write(&path, &bytes).unwrap();
    let read = GoblinSource
        .read_object_in(Path::new("/"), &path, true)
        .unwrap();
    assert!(read.info.is_some(), "{read:?}");
    assert_eq!(read.versions, SymbolVersions::default());
}

#[test]
fn non_elf_bytes_are_rejected() {
    let err = parse_elf_info(b"not an elf at all").unwrap_err();
    assert!(err.to_string().contains("ELF"));
}

#[test]
fn musl_is_detected_and_names_its_libc() {
    let musl = elf(&["libc.so"], &[], &[], Some("/lib/ld-musl-x86_64.so.1"));
    assert!(musl.is_musl());
    assert_eq!(musl.uses_libc(), Some(Libc::Musl));
    assert_eq!(elf(&[], &[], &[], None).uses_libc(), None);
    assert_eq!(Libc::Musl.to_string(), "musl");
    assert_eq!(serde_json::to_string(&Libc::Glibc).unwrap(), "\"glibc\"");
}

#[test]
fn the_file_name_of_the_loader_tells_musl() {
    for (loader, musl) in [
        ("/opt/ld-musl-tools/ld-linux-x86-64.so.2", false),
        ("/opt/libc.musl/lib/ld-linux-x86-64.so.2", false),
        ("/opt/ld-musl-tools/..", false),
        ("", false),
        ("/opt/glibc/ld-musl-x86_64.so.1", true),
        ("ld-musl-x86_64.so.1", true),
        ("/lib/libc.musl-x86_64.so.1", true),
    ] {
        assert_eq!(elf(&[], &[], &[], Some(loader)).is_musl(), musl, "{loader}");
    }
}

#[test]
fn glibc_is_accepted() {
    let glibc = elf(
        &["libc.so.6"],
        &[],
        &[],
        Some("/lib64/ld-linux-x86-64.so.2"),
    );
    assert!(!glibc.is_musl());
    assert_eq!(glibc.uses_libc(), Some(Libc::Glibc));
}

// --- ld.so search-order emulation ------------------------------------------
// These drive the search logic through a scripted dependency graph so we can
// exercise RPATH/RUNPATH/$ORIGIN precisely without building real ELF files.

use std::collections::HashMap;
use std::fs;

pub(super) struct MapSource {
    pub(super) infos: HashMap<PathBuf, ElfInfo>,
}

impl LinkInfoSource for MapSource {
    // A path with no scripted entry is a LEAF, not a read failure. That is what these
    // fixtures always meant; it used to be spelled as an `Err` that the resolver swallowed.
    fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
        Ok(self.infos.get(&canonical(path)).cloned())
    }
}

pub(crate) fn elf(
    needed: &[&str],
    rpaths: &[&str],
    runpaths: &[&str],
    interp: Option<&str>,
) -> ElfInfo {
    ElfInfo {
        interpreter: interp.map(str::to_owned),
        needed: needed.iter().map(ToString::to_string).collect(),
        rpaths: rpaths.iter().map(ToString::to_string).collect(),
        runpaths: runpaths.iter().map(ToString::to_string).collect(),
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
    }
}

pub(super) fn touch(path: &Path) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, b"\x7fELF-ish").unwrap();
}

pub(super) fn has(res: &Resolution, soname: &str) -> bool {
    res.libs.iter().any(|l| l.soname == soname)
}

// A source that READS every scripted path but fails on one, to separate the two shapes
// the resolver must treat differently.
struct FailingSource {
    infos: HashMap<PathBuf, ElfInfo>,
    unreadable: PathBuf,
}

impl LinkInfoSource for FailingSource {
    fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
        let key = canonical(path);
        if key == canonical(&self.unreadable) {
            anyhow::bail!("simulated IO failure reading {}", key.display());
        }
        Ok(self.infos.get(&key).cloned())
    }
}

// Graph shared by the two tests below: exe -> libmid -> libleaf, all resolvable.
fn chain_fixture(root: &Path) -> (PathBuf, PathBuf, PathBuf, HashMap<PathBuf, ElfInfo>) {
    let loader = root.join("lib64/ld-linux-x86-64.so.2");
    let exe = root.join("app/exe");
    let mid = root.join("app/libs/libmid.so");
    let leaf = root.join("app/libs/libleaf.so");
    for p in [&loader, &exe, &mid, &leaf] {
        touch(p);
    }
    let mut infos = HashMap::new();
    infos.insert(
        canonical(&exe),
        elf(
            &["libmid.so"],
            &["$ORIGIN/libs"],
            &[],
            Some("/lib64/ld-linux-x86-64.so.2"),
        ),
    );
    infos.insert(canonical(&mid), elf(&["libleaf.so"], &[], &[], None));
    infos.insert(canonical(&leaf), elf(&[], &[], &[], None));
    infos.insert(canonical(&loader), elf(&[], &[], &[], None));
    (exe, mid, leaf, infos)
}

// A binary outside `--sysroot` keeps its own directory: its `$ORIGIN` entries are read
// there, not under the root, while the loader still comes from the root.
#[test]
fn origin_of_a_binary_outside_the_sysroot_is_its_own_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let root = base.join("root");
    let loader = root.join("lib64/ld-linux-x86-64.so.2");
    let exe = base.join("app/exe");
    let mid = base.join("app/libs/libmid.so");
    for p in [&loader, &exe, &mid] {
        touch(p);
    }
    let mut infos = HashMap::new();
    infos.insert(
        exe.clone(),
        elf(
            &["libmid.so"],
            &[],
            &["$ORIGIN/libs"],
            Some("/lib64/ld-linux-x86-64.so.2"),
        ),
    );
    infos.insert(mid.clone(), elf(&[], &[], &[], None));
    infos.insert(loader.clone(), elf(&[], &[], &[], None));
    let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
    assert!(res.missing.is_empty(), "{:?}", res.missing);
    let found = res.libs.iter().find(|l| l.soname == "libmid.so").unwrap();
    assert_eq!(found.path, mid);
}

// TASK-364 (F68): `$ORIGIN` in an object at the top of the root expands as ld.so in a
// chroot of the root expands it, so it never names a host directory beside the root.
#[test]
fn origin_at_the_top_of_the_sysroot_stays_in_the_root() {
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let root = base.join("sr");
    let loader = root.join("lib64/ld-linux-x86-64.so.2");
    let exe = root.join("exe");
    for p in [&loader, &exe] {
        touch(p);
    }
    for dir in ["sr-x", "srx"] {
        touch(&base.join(dir).join("libhost.so"));
    }
    let resolve = |runpath: &str| {
        let mut infos = HashMap::new();
        infos.insert(
            exe.clone(),
            elf(
                &["libhost.so"],
                &[],
                &[runpath],
                Some("/lib64/ld-linux-x86-64.so.2"),
            ),
        );
        infos.insert(loader.clone(), elf(&[], &[], &[], None));
        // Every candidate reads as a library, so only the search decides.
        for lib in [
            base.join("sr-x/libhost.so"),
            base.join("srx/libhost.so"),
            root.join("-x/libhost.so"),
            root.join("lib/libhost.so"),
        ] {
            infos.insert(lib, elf(&[], &[], &[], None));
        }
        resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap()
    };
    for runpath in ["$ORIGIN-x", "${ORIGIN}x", "$ORIGINx"] {
        let res = resolve(runpath);
        assert!(
            res.libs.iter().all(|l| l.path.starts_with(&root)),
            "{runpath}: {:?}",
            res.libs
        );
        assert_eq!(res.missing, ["libhost.so"], "{runpath}");
    }
    // The root's own `/-x` is what ld.so reads in the chroot.
    touch(&root.join("-x/libhost.so"));
    let res = resolve("$ORIGIN-x");
    assert!(res.missing.is_empty(), "{:?}", res.missing);
    assert_eq!(res.libs[0].path, root.join("-x/libhost.so"));
    // `$ORIGIN/..` climbs no higher than the root.
    touch(&root.join("lib/libhost.so"));
    let res = resolve("$ORIGIN/../../lib");
    assert_eq!(res.libs[0].path, root.join("lib/libhost.so"));
}

// TASK-355 (F59): a relative PT_INTERP names no file in the root, so it is missing, not
// read from the host's working directory. TASK-339 (F46): a binary under the root is found
// as the root sees it.
#[test]
fn a_sysroot_never_falls_back_to_the_host_walk() {
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let root = base.join("sr");
    assert_eq!(canonical_in(&root, Path::new("lib/ld.so")), None);
    assert_eq!(canonical_in(&root, Path::new(".")), None);
    assert!(canonical_in(Path::new("/"), Path::new(".")).is_some());
    let exe = root.join("exe");
    touch(&exe);
    let mut infos = HashMap::new();
    infos.insert(exe.clone(), elf(&[], &[], &[], Some("Cargo.toml")));
    let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
    assert_eq!(res.missing, ["Cargo.toml"]);
    assert!(res.interpreter.is_none());

    touch(&base.join("host/app"));
    fs::create_dir_all(root.join("bin")).unwrap();
    std::os::unix::fs::symlink(base.join("host/app"), root.join("bin/abs")).unwrap();
    std::os::unix::fs::symlink("../../host/app", root.join("bin/up")).unwrap();
    for link in ["bin/abs", "bin/up"] {
        let err = locate(&root, &root.join(link)).unwrap_err().to_string();
        assert!(err.contains("not in the --sysroot root"), "{err}");
        assert_eq!(locate_in(&root, &root.join(link)), None);
    }
    std::os::unix::fs::symlink("/exe", root.join("bin/in")).unwrap();
    assert_eq!(locate(&root, &root.join("bin/in")).unwrap(), exe);
    // The root spelled through a host link, to it or to a directory in it, is the root.
    std::os::unix::fs::symlink(&root, base.join("alias")).unwrap();
    std::os::unix::fs::symlink(root.join("bin"), base.join("bins")).unwrap();
    for named in ["alias/bin/abs", "alias/bin/up", "bins/abs", "bins/up"] {
        let err = locate(&root, &base.join(named)).unwrap_err().to_string();
        assert!(err.contains("not in the --sysroot root"), "{named}: {err}");
        assert_eq!(locate_in(&root, &base.join(named)), None, "{named}");
    }
    assert_eq!(locate(&root, &base.join("alias/bin/in")).unwrap(), exe);
    assert_eq!(locate(&root, &base.join("bins/in")).unwrap(), exe);
    // The name the user typed, with its directory in the root and its link kept.
    assert_eq!(
        named_in(&root, &base.join("alias/bin/in")),
        Some(root.join("bin/in"))
    );
    assert_eq!(
        named_in(&root, &root.join("bin/../bin/in")),
        Some(root.join("bin/in"))
    );
    assert_eq!(named_in(&root, &base.join("host/app")), None);
    // Outside the root, or with no root, the host's walk.
    assert_eq!(
        locate_in(&root, &base.join("host/app")),
        Some(base.join("host/app"))
    );
    assert_eq!(
        locate_in(Path::new(""), &root.join("bin/abs")),
        Some(base.join("host/app"))
    );
}

// TASK-873: a host link can name a link in the root. If that one leads out, the path is walked in the
// root from there.
#[test]
fn a_host_link_to_a_link_in_the_sysroot_is_followed_in_the_root() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let (root, host) = (base.join("sr"), base.join("host"));
    for file in ["host/app", "host/dir/app", "sr/real/app", "sr/bin/app"] {
        touch(&base.join(file));
    }
    let host_app = host.join("app");
    // Each entry leads the host's walk out of the root, or loops.
    symlink(&host_app, root.join("bin/abs")).unwrap();
    symlink("../../host/app", root.join("bin/up")).unwrap();
    symlink(host.join("dir"), root.join("dir")).unwrap();
    symlink("up", root.join("bin/chain")).unwrap();
    symlink(host.join("back"), root.join("bin/out")).unwrap();
    symlink(root.join("bin/abs"), host.join("back")).unwrap();
    symlink("loop", root.join("bin/loop")).unwrap();
    for (n, to) in [
        "bin/abs",
        "bin/up",
        "dir/app",
        "bin/chain",
        "bin/out",
        "bin/loop",
    ]
    .iter()
    .enumerate()
    {
        let mine = base.join(format!("mine{n}"));
        symlink(root.join(to), &mine).unwrap();
        // A second host link, with a relative value.
        let second = base.join(format!("second{n}"));
        symlink(format!("host/../mine{n}"), &second).unwrap();
        for typed in [mine, second] {
            let err = locate(&root, &typed).unwrap_err().to_string();
            assert_eq!(
                err,
                format!(
                    "locating {}: {}. If it is a link, give the path of the file itself",
                    typed.display(),
                    not_in_root(&root)
                ),
                "{to}"
            );
            assert_eq!(locate_in(&root, &typed), None, "{to}");
        }
    }
    symlink(root.join("dir"), base.join("dir")).unwrap();
    assert_eq!(locate_in(&root, &base.join("dir/app")), None);
    // For a caller that can keep a link, the user's own link stays the user's. An entry behind a
    // directory link of the root does not.
    assert_eq!(entry_under_root(&root, &base.join("mine0")), None);
    assert_eq!(
        entry_under_root(&root, &base.join("dir/app")),
        Some(root.join("dir/app"))
    );

    // The root's own file, also where the host has another at that path, or none.
    let inside = root.join(host_app.strip_prefix("/").unwrap());
    touch(&inside);
    assert_eq!(locate(&root, &base.join("mine0")).unwrap(), inside);
    symlink("/real", root.join("only")).unwrap();
    symlink(root.join("only"), base.join("only")).unwrap();
    let typed = base.join("only/../real/app");
    assert_eq!(locate(&root, &typed).unwrap(), root.join("real/app"));

    // An absolute --include, and one that only the host has, which stays missing.
    let include = |typed: &Path| PathBuf::from(include_in_root(&root, typed.to_str().unwrap()));
    assert_eq!(include(&base.join("only/app")), root.join("only/app"));
    let missing = base.join("dir/app");
    assert_eq!(include(&missing), missing);

    // No link in the root on the way: the host's walk, also past the root.
    symlink(root.join("bin/app"), base.join("plain")).unwrap();
    symlink(root.join("bin/../../host/app"), base.join("past")).unwrap();
    symlink(&host, base.join("outside")).unwrap();
    for (typed, real) in [
        ("plain", root.join("bin/app")),
        ("past", host_app.clone()),
        ("outside/app", host_app.clone()),
    ] {
        assert_eq!(locate(&root, &base.join(typed)).unwrap(), real, "{typed}");
    }
    // A part that is no directory stays an error of the host.
    symlink(root.join("bin/app/../app"), base.join("bad")).unwrap();
    assert_eq!(locate_in(&root, &base.join("bad")), None);
    // A link in the root that names the root's file by its host path, as before.
    symlink(root.join("bin/app"), root.join("bin/full")).unwrap();
    symlink(root.join("bin/full"), base.join("full")).unwrap();
    assert_eq!(
        locate(&root, &base.join("full")).unwrap(),
        root.join("bin/app")
    );
}

// TASK-955: the same for a path that the walk makes, such as a relative --include or a library
// that `$ORIGIN` names beside a program outside the root.
#[test]
fn the_walk_from_outside_the_sysroot_takes_no_link_of_the_root_to_a_host_file() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let (root, host, app) = (base.join("sr"), base.join("host"), base.join("app"));
    for file in ["host/x.so", "sr/lib/x.so", "sr/opt/y.so", "app/own.so"] {
        touch(&base.join(file));
    }
    symlink(host.join("x.so"), root.join("lib/abs.so")).unwrap();
    symlink("../../host/x.so", root.join("lib/up.so")).unwrap();
    symlink(&host, root.join("lib/dir")).unwrap();
    symlink("/opt/y.so", root.join("lib/y.so")).unwrap();
    symlink(root.join("lib/x.so"), root.join("lib/full.so")).unwrap();
    symlink("../opt", root.join("lib/opt")).unwrap();
    symlink(root.join("lib"), app.join("lib")).unwrap();
    symlink(root.join("lib/abs.so"), app.join("mine.so")).unwrap();
    symlink(&host, app.join("host")).unwrap();
    // In the last one, the link stays in the root, and the `..` after it lead out.
    let climbs = "lib/opt/../../host/x.so";
    assert!(app.join(climbs).exists());
    for out in ["mine.so", "lib/abs.so", "lib/up.so", "lib/dir/x.so", climbs] {
        assert_eq!(canonical_in(&root, &app.join(out)), None, "{out}");
        assert!(!exists_in(&root, &app.join(out)), "{out}");
    }
    for (path, real) in [
        // The user's own files and links, and links that stay in the root.
        ("own.so", app.join("own.so")),
        ("host/x.so", host.join("x.so")),
        ("lib/x.so", root.join("lib/x.so")),
        ("lib/full.so", root.join("lib/x.so")),
        ("lib/../../host/x.so", host.join("x.so")),
        // Only the root has the target.
        ("lib/y.so", root.join("opt/y.so")),
    ] {
        assert_eq!(canonical_in(&root, &app.join(path)), Some(real), "{path}");
    }
    // The root's own file, where it has one at that path.
    let inside = root.join(host.strip_prefix("/").unwrap()).join("x.so");
    touch(&inside);
    assert_eq!(canonical_in(&root, &app.join("mine.so")), Some(inside));
}

// TASK-694. Only an absolute --include is looked for at a second path. A relative one is read
// from the binary's directory alone, also when the working directory is inside the root.
#[test]
fn a_relative_include_shows_one_read_from_a_working_directory_in_the_root() {
    const ROOT: &str = "SCRATCHSMITH_RELATIVE_INCLUDE_ROOT";
    let Some(root) = std::env::var_os(ROOT) else {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(tmp.path());
        touch(&root.join("app/exe"));
        crate::test_support::rerun(
            "resolver::tests::a_relative_include_shows_one_read_from_a_working_directory_in_the_root",
            [(ROOT, root)],
        )
        .unwrap();
        return;
    };
    let root = PathBuf::from(root);
    std::env::set_current_dir(&root).unwrap();
    let exe = root.join("app/exe");
    let infos = HashMap::from([(exe.clone(), elf(&[], &[], &[], None))]);
    let include = ["lib/x.so".to_owned()];
    let res = resolve_with(&exe, &Sysroot::new(&root), &include, &MapSource { infos }).unwrap();
    let sr = root.to_str().unwrap();
    assert_eq!(
        res.missing_for_display(),
        format!(
            "\"lib/x.so\" (read as \"/app/lib/x.so\" in the --sysroot root \"{sr}\", from the \
             directory of \"{sr}/app/exe\")"
        )
    );
}

// TASK-674: an --include path that spells the root by a host link, as `--sysroot` can, is
// read in the root. A link in the root still leads to no host file.
#[test]
fn an_include_under_a_linked_sysroot_is_read_in_the_root() {
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let (root, alias) = (base.join("sr"), base.join("alias"));
    let exe = root.join("exe");
    let host = base.join("host/libx.so");
    for f in [&exe, &root.join("lib/libx.so"), &host] {
        touch(f);
    }
    std::os::unix::fs::symlink(&root, &alias).unwrap();
    std::os::unix::fs::symlink(&host, root.join("lib/abs.so")).unwrap();
    std::os::unix::fs::symlink("../../host/libx.so", root.join("lib/up.so")).unwrap();
    // A path that names a file in the root as it is typed keeps that meaning.
    let twice = root.join(alias.strip_prefix("/").unwrap()).join("both.so");
    touch(&twice);
    touch(&root.join("both.so"));
    let resolve = |include: PathBuf| {
        let infos = HashMap::from([(exe.clone(), elf(&[], &[], &[], None))]);
        let include = [include.to_str().unwrap().to_owned()];
        resolve_with(&exe, &Sysroot::new(&root), &include, &MapSource { infos }).unwrap()
    };

    let res = resolve(alias.join("lib/libx.so"));
    assert!(res.missing.is_empty(), "{:?}", res.missing);
    assert_eq!(res.libs[0].path, root.join("lib/libx.so"));
    assert_eq!(resolve(alias.join("both.so")).libs[0].path, twice);
    // Missing, and named as the user typed it.
    for outside in [
        "alias/lib/abs.so",
        "alias/lib/up.so",
        "alias/../host/libx.so",
    ] {
        let res = resolve(base.join(outside));
        assert_eq!(res.missing, [base.join(outside).to_str().unwrap()]);
        assert!(res.libs.is_empty(), "{outside}");
    }

    // The error names both reads of a missing one. A DT_NEEDED path is read only as typed.
    let gone = alias.join("lib/gone.so");
    let (gone, sr) = (gone.to_str().unwrap(), root.to_str().unwrap());
    let mut res = resolve(gone.into());
    let end = format!("in the --sysroot root \"{sr}\")");
    assert_eq!(
        res.missing_for_display(),
        format!("\"{gone}\" (read as \"{gone}\" and \"/lib/gone.so\" {end}")
    );
    res.edges[0].declared = true;
    assert_eq!(
        res.missing_for_display(),
        format!("\"{gone}\" (read as \"{gone}\" {end}")
    );
}

#[test]
fn a_library_that_cannot_be_read_fails_the_resolution() {
    // libmid resolves and is staged, but cannot be READ. Swallowing that used to leave
    // libmid in `libs` while libleaf -- its only DT_NEEDED -- was never queued, never
    // resolved and never staged, and never reached `missing` either, because nothing ever
    // asked for it. `graph` then exited 0 reporting a tree with that branch absent, and
    // `pack` failed only later, at the stager's copy of the same file, naming a copy
    // rather than the read.
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let (exe, mid, leaf, infos) = chain_fixture(root);
    let sysroot = Sysroot::new(root);

    let src = FailingSource {
        infos,
        unreadable: mid.clone(),
    };
    let err = match resolve_with(&exe, &sysroot, &[], &src) {
        Ok(res) => panic!(
            "an unreadable library must fail the resolution, but it returned {} libs \
             and missing={:?} (libleaf present: {})",
            res.libs.len(),
            res.missing,
            has(&res, "libleaf.so")
        ),
        Err(e) => format!("{e:#}"),
    };
    assert!(
        err.contains(&mid.display().to_string()),
        "the error must name the library that could not be read ({}), got: {err}",
        mid.display()
    );
    // Guard the fixture itself: libleaf must be reachable, so the failure above is the
    // simulated read and not an unresolvable graph.
    let ok = resolve_with(
        &exe,
        &sysroot,
        &[],
        &MapSource {
            infos: chain_fixture(root).3,
        },
    )
    .unwrap();
    assert!(has(&ok, "libleaf.so"), "fixture must resolve {leaf:?}");
}

// Scripted facts where the fixture has them, and the real parse of the file's bytes where
// it does not, so the magic-byte split in `GoblinSource` is what decides.
struct ScriptedOrGoblin {
    infos: HashMap<PathBuf, ElfInfo>,
}

impl LinkInfoSource for ScriptedOrGoblin {
    fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
        match self.infos.get(&canonical(path)) {
            Some(info) => Ok(Some(info.clone())),
            None => GoblinSource.read(path),
        }
    }
}

#[test]
fn an_unparsable_elf_library_fails_and_a_data_file_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let (exe, mid, _leaf, mut infos) = chain_fixture(root);
    // No scripted facts for libmid, and `touch` wrote the ELF magic into it: an ELF by
    // its own claim that does not parse. Its DT_NEEDED entries are unknown.
    infos.remove(&canonical(&mid));
    let src = ScriptedOrGoblin { infos };

    let err = resolve_with(&exe, &Sysroot::new(root), &[], &src).unwrap_err();
    assert!(err.is::<UnparsableElf>(), "{err:#}");
    let msg = format!("{err:#}");
    let (start, advice) = msg.split_once(". Replace it").expect(&msg);
    assert!(
        start.contains(&canonical(&mid).display().to_string())
            && start.contains("cannot be parsed (truncated or corrupt): not a valid ELF binary: ")
            && !advice.contains(": not a valid"),
        "the error must name the file, the cause and then the fix: {msg}"
    );

    // Same graph, but the file makes no claim to be an ELF. The binary's DT_NEEDED picked
    // it, and that name can point at any host file, so it must not ship in the image.
    fs::write(&mid, b"just data").unwrap();
    let err = format!(
        "{:#}",
        resolve_with(&exe, &Sysroot::new(root), &[], &src).unwrap_err()
    );
    assert!(
        err.contains("`libmid.so`")
            && err.contains(&canonical(&mid).display().to_string())
            && err.contains("not an ELF"),
        "{err}"
    );
}

// A host file no packed binary may pull into an image, standing in for a credential.
pub(super) fn secret(root: &Path) -> PathBuf {
    let p = root.join("home/user/.docker/config.json");
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(&p, br#"{"auths":{"registry.example":{"auth":"c2VjcmV0"}}}"#).unwrap();
    p
}

pub(super) fn resolve_err(exe: &Path, root: &Path, includes: &[String], src: &MapSource) -> String {
    match resolve_with(exe, &Sysroot::new(root), includes, src) {
        Ok(res) => panic!("must fail, but staged {:?}", res.libs),
        Err(e) => format!("{e:#}"),
    }
}

#[test]
fn a_needed_path_to_a_data_file_fails_the_resolution() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = root.join("app/exe");
    touch(&exe);
    let secret = secret(root);

    // Absolute, as the finding describes. The sysroot reroots it under `root`.
    let abs = "/home/user/.docker/config.json";
    let infos = HashMap::from([(canonical(&exe), elf(&[abs], &[], &[], None))]);
    let err = resolve_err(&exe, root, &[], &MapSource { infos });
    assert!(
        err.contains(&format!("`{abs}`"))
            && err.contains(&canonical(&secret).display().to_string()),
        "{err}"
    );

    // Origin-relative, the other shape a soname with a slash takes.
    fs::create_dir_all(root.join("app/conf")).unwrap();
    fs::write(root.join("app/conf/token"), b"hunter2").unwrap();
    let infos = HashMap::from([(canonical(&exe), elf(&["conf/token"], &[], &[], None))]);
    let err = resolve_err(&exe, root, &[], &MapSource { infos });
    assert!(err.contains("`conf/token`"), "{err}");

    // A lower object's DT_NEEDED came out of an ELF too, not only the binary's.
    let mid = root.join("usr/lib/libmid.so");
    touch(&mid);
    let infos = HashMap::from([
        (canonical(&exe), elf(&["libmid.so"], &[], &[], None)),
        (canonical(&mid), elf(&[abs], &[], &[], None)),
    ]);
    let err = resolve_err(&exe, root, &[], &MapSource { infos });
    assert!(
        err.contains(&canonical(&mid).display().to_string()) && err.contains(abs),
        "{err}"
    );
}

#[test]
fn origin_of_a_library_reached_through_a_symlink_is_the_symlinks_directory() {
    // TASK-231. A/lib/libbar.so -> ../../B/libbar.so has RUNPATH $ORIGIN/deps, and
    // libdep.so is in A/lib/deps. glibc names A/lib, the directory it found the link in.
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = root.join("A/bin/app");
    let real_bar = root.join("B/libbar.so");
    let dep = root.join("A/lib/deps/libdep.so");
    for f in [&exe, &real_bar, &dep] {
        touch(f);
    }
    std::os::unix::fs::symlink("../../B/libbar.so", root.join("A/lib/libbar.so")).unwrap();
    let infos = HashMap::from([
        (
            canonical(&exe),
            elf(&["libbar.so"], &[], &["$ORIGIN/../lib"], None),
        ),
        (
            canonical(&real_bar),
            elf(&["libdep.so"], &[], &["$ORIGIN/deps"], None),
        ),
        (canonical(&dep), elf(&[], &[], &[], None)),
    ]);
    let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
    assert!(res.missing.is_empty(), "{:?}", res.missing);
    // Dedup and staging still use the real file.
    let paths: Vec<_> = res.libs.iter().map(|l| l.path.clone()).collect();
    assert_eq!(paths, [canonical(&real_bar), canonical(&dep)]);
}

// TASK-678. glibc expands `$ORIGIN` in a DT_NEEDED or dlopen name, with the directory each
// object was found in. A file at the path as written still wins, as before 2.7.
#[test]
fn origin_in_a_name_is_the_directory_of_the_object() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let (exe, bar) = (root.join("A/bin/app"), root.join("B/libbar.so"));
    let (x, y) = (root.join("A/bin/libx.so"), root.join("A/lib/liby.so"));
    // ld.so does not normalize the RUNPATH that finds libbar.so.
    let y_at = root.join("A/bin/../lib/liby.so");
    let literal = root.join("A/bin/$ORIGIN/libx.so");
    for f in [&exe, &bar, &x, &y] {
        touch(f);
    }
    std::os::unix::fs::symlink("../../B/libbar.so", root.join("A/lib/libbar.so")).unwrap();
    let resolve = |sysroot: &Path, needed: &[&str], includes: &[&str]| {
        let infos = HashMap::from([
            (exe.clone(), elf(needed, &[], &["$ORIGIN/../lib"], None)),
            (bar.clone(), elf(&["${ORIGIN}/liby.so"], &[], &[], None)),
            (x.clone(), elf(&[], &[], &[], None)),
            (y.clone(), elf(&[], &[], &[], None)),
            (literal.clone(), elf(&[], &[], &[], None)),
        ]);
        let includes: Vec<_> = includes.iter().map(ToString::to_string).collect();
        resolve_with(
            &exe,
            &Sysroot::new(sysroot),
            &includes,
            &MapSource { infos },
        )
        .unwrap()
    };
    let climbs = "$ORIGIN/../../../../../../A/bin/libx.so";
    for sysroot in [Path::new("/"), root] {
        let names = ["$ORIGIN/libx.so", "libbar.so"];
        for res in [
            resolve(sysroot, &names, &[]),
            resolve(sysroot, &names[1..], &names[..1]),
        ] {
            assert!(res.missing.is_empty(), "{:?}", res.missing);
            for (lib, at) in [(&x, &x), (&y, &y_at)] {
                let edge = res.edges.iter().find(|e| e.to.as_ref() == Some(lib));
                assert_eq!(edge.unwrap().opened.as_ref(), Some(at));
            }
            // The image can hold libbar.so in B alone, so liby.so is opened there too.
            let opened = res.opened_paths().filter(|(.., to)| *to == y);
            let opened: Vec<_> = opened.map(|(_, at, _)| at).collect();
            assert_eq!(opened, [y_at.clone(), root.join("B/liby.so")]);
        }
        // `..` stops at a sysroot, and on the host it climbs out of the tempdir.
        let found = resolve(sysroot, &[climbs], &[]).missing.is_empty();
        assert_eq!(found, sysroot == root, "{sysroot:?}");
    }

    let res = resolve(root, &["$ORIGIN/gone.so"], &[]);
    assert_eq!(
        res.missing_for_display(),
        format!(
            "\"$ORIGIN/gone.so\" (read as \"/A/bin/gone.so\" in the --sysroot root {})",
            quoted(root.to_str().unwrap())
        )
    );
    assert!(res.hints.is_empty(), "{:?}", res.hints);
    // Read in the directory of the link to libbar.so, so the error does not name B.
    std::fs::remove_file(&y).unwrap();
    assert_eq!(
        resolve(root, &["libbar.so"], &[]).missing_for_display(),
        format!(
            "\"${{ORIGIN}}/liby.so\" (read as \"/A/bin/../lib/liby.so\" in the --sysroot root {})",
            quoted(root.to_str().unwrap())
        )
    );

    touch(&literal);
    let res = resolve(root, &["$ORIGIN/libx.so"], &[]);
    assert_eq!(res.libs[0].path, literal);
    assert_eq!(res.edges[0].opened.as_ref(), Some(&x));
    assert!(res.edges[0].as_written);
    // The loader does not open it at `x`, so the stager must not link it there.
    let opened: Vec<_> = res.opened_paths().map(|(_, at, _)| at).collect();
    assert_eq!(opened, [literal.as_path()]);
    let (_, elsewhere, _) = res.opened_elsewhere().next().unwrap();
    assert_eq!(elsewhere, [Path::new("/A/bin/libx.so"); 2]);
    // An --include alone says nothing of how the program opens it.
    let res = resolve(root, &[], &["$ORIGIN/libx.so"]);
    assert!(res.edges[0].as_written);
    assert!(res.opened_elsewhere().next().is_none());
}

// TASK-744. The image's reading of an `$ORIGIN` inside an entry comes first, and the host's after
// it, for each `$LIB` value. A library under the root reads its own entries the same way.
#[test]
fn an_origin_inside_an_entry_is_read_as_the_image_names_it_first() {
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let root = base.join("sr");
    let (exe, outside) = (root.join("opt/m/exe"), base.join("app/exe"));
    let mid = root.join("opt/l/libmid.so");
    let host = |lib: &str| root.join(format!("x{}/{lib}/libf.so", root.join("opt/m").display()));
    let copies = [
        root.join("x/opt/m/lib64/libf.so"),
        host("lib64"),
        root.join(format!("x{}/lib64/libf.so", base.join("app").display())),
        root.join("x/opt/l/libg.so"),
    ];
    for f in [&exe, &outside, &mid].into_iter().chain(&copies) {
        touch(f);
    }
    let resolve = |exe: &Path| {
        let mut infos = HashMap::from([
            (mid.clone(), elf(&["libg.so"], &[], &["/x/${ORIGIN}"], None)),
            (
                exe.to_path_buf(),
                elf(
                    &["libf.so", "libmid.so"],
                    &[],
                    &["/x/$ORIGIN/$LIB:/opt/l"],
                    None,
                ),
            ),
        ]);
        infos.extend(copies.iter().map(|f| (f.clone(), elf(&[], &[], &[], None))));
        resolve_with(exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap()
    };
    let paths = |res: &Resolution| res.libs.iter().map(|l| l.path.clone()).collect::<Vec<_>>();
    let res = resolve(&exe);
    assert_eq!(
        paths(&res),
        [&copies[0], &mid, &copies[3]].map(PathBuf::clone)
    );
    assert!(res.notes.is_empty(), "{:?}", res.notes);
    // Outside the root, the host's name of the directory is the image's too.
    let res = resolve(&outside);
    assert_eq!(res.libs[0].path, copies[2]);
    assert!(res.notes.is_empty(), "{:?}", res.notes);
    // Only the host's reading has it, so a note says that ld.so does not look there.
    std::fs::remove_file(&copies[0]).unwrap();
    let res = resolve(&exe);
    assert_eq!(res.libs[0].path, copies[1]);
    assert_eq!(res.notes.len(), 1, "{:?}", res.notes);
    let why = "it expands `$ORIGIN` to `/opt/m`, the directory in the image, so `libf.so` loads \
               only through the image's ld.so.cache";
    assert!(res.notes[0].contains(why), "{}", res.notes[0]);
}

// TASK-744. Only the binary's own entry, also as an RPATH that a library inherits, ties it to its
// host directory. A library stages at one place, wherever `--add-binary` puts the program.
#[test]
fn only_the_binarys_own_entry_needs_its_host_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let (exe, mid) = (root.join("opt/m/exe"), root.join("opt/l/libmid.so"));
    let host = |dir: &Path| root.join(format!("x{}/g.so", dir.display()));
    let copies = [host(&root.join("opt/m")), host(&root.join("opt/l"))];
    for f in [&exe, &mid].into_iter().chain(&copies) {
        touch(f);
    }
    let old = "/x/$ORIGIN";
    let own = elf(&["libmid.so"], &[], &["/opt/l"], None);
    let inherited = elf(&["libmid.so"], &["/x/$ORIGIN:/opt/l"], &[], None);
    let needs_g = |runpaths: &[&str]| elf(&["g.so"], &[], runpaths, None);
    for (exe_info, mid_info, needs) in [
        (own, needs_g(&[old]), false),
        (inherited, needs_g(&[]), true),
        (needs_g(&[old]), needs_g(&[]), true),
    ] {
        let mut infos = HashMap::from([(exe.clone(), exe_info), (mid.clone(), mid_info)]);
        infos.extend(copies.iter().map(|f| (f.clone(), elf(&[], &[], &[], None))));
        let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
        assert_eq!(res.missing, [] as [&str; 0]);
        assert_eq!(res.notes.len(), 1, "{:?}", res.notes);
        assert_eq!(res.needs_host_dir, needs, "{:?}", res.notes);
    }
}

// TASK-724. The walk expands only these as the loader does.
#[test]
fn an_origin_that_does_not_start_its_name_is_told_apart() {
    for (name, leads) in [
        ("libx.so", true),
        ("$ORIGIN/libx.so", true),
        ("/x/$ORIGIN/libx.so", false),
        ("$ORIGIN/$ORIGIN/libx.so", false),
        ("$ORIGIN-x/libx.so", false),
    ] {
        assert_eq!(origin_leads(&elf(&[name], &[], &[], None)), leads, "{name}");
    }
}

#[test]
fn only_a_leading_origin_expands_in_a_name() {
    let origin = |name| at_origin(name, Path::new("/app"));
    for (name, at) in [
        ("$ORIGIN/x.so", "/app/x.so"),
        ("${ORIGIN}//lib/x.so", "/app/lib/x.so"),
        ("$ORIGIN/../a$b/$LIBx/x.so", "/app/../a$b/$LIBx/x.so"),
    ] {
        assert_eq!(origin(name).as_deref(), Some(Path::new(at)), "{name}");
    }
    // glibc expands a token in these too. They stay missing, with a hint.
    for name in [
        "$LIB/x.so",
        "lib/$ORIGIN/x.so",
        "$ORIGIN/${LIB}/x.so",
        "x$PLATFORM",
    ] {
        assert_eq!(origin(name), None, "{name}");
        assert!(names_token(name), "{name}");
    }
    // No token to glibc, which opens each as it is written.
    for name in [
        "$ORIGINx/x.so",
        "$ORIGIN_/x.so",
        "${ORIGIN/x.so",
        "$/x.so",
        "lib/x.so",
    ] {
        assert_eq!(origin(name), None, "{name}");
        assert!(!names_token(name), "{name}");
    }

    let tmp = tempfile::tempdir().unwrap();
    let exe = canonical(tmp.path()).join("app/exe");
    touch(&exe);
    let hint = "ld.so expands the token in the name `$LIB/x\\n.so`. Scratchsmith expands only \
                a `$ORIGIN/` at the start of a name, and no other token after it.";
    let name = "$LIB/x\n.so".to_string();
    for (needed, includes, fix) in [
        (vec![name.as_str()], vec![], ""),
        (
            vec![],
            vec![name.clone()],
            " Give --include a path with no token.",
        ),
    ] {
        let infos = HashMap::from([(exe.clone(), elf(&needed, &[], &[], None))]);
        let root = Sysroot::new(tmp.path());
        let res = resolve_with(&exe, &root, &includes, &MapSource { infos }).unwrap();
        assert_eq!(res.missing, [name.as_str()]);
        assert_eq!(res.hints, [format!("{hint}{fix}")]);
    }
}

// TASK-737. As ld.so expands a name, in one pass: a value that holds a token is not read again.
#[test]
fn a_token_name_expands_as_the_loader_expands_it() {
    use goblin::elf::header::{EM_AARCH64, EM_RISCV, EM_X86_64};
    let info = |machine| ElfInfo {
        machine,
        ..elf(&[], &[], &[], None)
    };
    let expand =
        |machine, name: &str| expanded_names(name, Path::new("/a/$LIB"), &info(machine), "lib/x");
    for (name, want) in [
        ("$LIB/${ORIGIN}/f.so", "lib/x//a/$LIB/f.so"),
        ("$ORIGIN-x$LIB", "/a/$LIB-xlib/x"),
        ("$LIBx/$/$$LIB", "$LIBx/$/$lib/x"),
    ] {
        assert_eq!(expand(EM_X86_64, name), [want], "{name}");
    }
    let name = "f-$PLATFORM.so";
    let x86 = ["f-x86_64.so", "f-haswell.so", "f-xeon_phi.so"];
    assert_eq!(expand(EM_X86_64, name), x86);
    assert_eq!(expand(EM_AARCH64, name), ["f-aarch64.so"]);
    assert_eq!(expand(EM_RISCV, name), ["f-<platform>.so"]);
    // A path past PATH_MAX does not open, so no more of it is kept.
    let long = expanded_names(
        &"$ORIGIN/".repeat(3000),
        Path::new(&format!("/{}", "\u{e9}".repeat(1000))),
        &info(EM_AARCH64),
        "lib/x",
    );
    assert!(
        long[0].ends_with("...") && long[0].len() > 4090,
        "{}",
        long[0].len()
    );
    assert!(long[0].len() <= 4099, "{}", long[0].len());
}

// The stager links a bare name only where the loader looks for it, so an edge says whether a
// loaded object answered the name, by its DT_SONAME here.
#[test]
fn an_edge_says_who_named_the_library_and_whether_the_loader_looks_for_it() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = root.join("app/exe");
    let (real, mid) = (root.join("lib/libx.so.1.0"), root.join("lib/libmid.so"));
    for f in [&exe, &real, &mid] {
        touch(f);
    }
    for name in ["libx.so.1", "libx.so.2"] {
        std::os::unix::fs::symlink("libx.so.1.0", root.join("lib").join(name)).unwrap();
    }
    let mut x = elf(&[], &[], &[], None);
    x.soname = Some("libx.so".into());
    let infos = HashMap::from([
        (
            canonical(&exe),
            elf(&["libx.so.1", "libmid.so"], &[], &[], None),
        ),
        (real.clone(), x),
        (mid.clone(), elf(&["libx.so"], &[], &[], None)),
    ]);
    let includes = ["libx.so.2".to_string()];
    let res = resolve_with(&exe, &Sysroot::new(root), &includes, &MapSource { infos }).unwrap();
    let edges: Vec<_> = res
        .edges
        .iter()
        .filter(|e| e.to.as_ref() == Some(&real))
        .map(|e| (e.soname.as_str(), e.declared, e.beside_file))
        .collect();
    assert_eq!(
        edges,
        [
            ("libx.so.1", true, true),
            ("libx.so", true, false),
            ("libx.so.2", false, true),
        ]
    );
}

#[test]
fn a_cpu_copy_beside_a_symlinked_library_is_noted_from_the_links_directory() {
    // The `$PLATFORM` probes take `$ORIGIN` from the link's directory too, as the search does.
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = root.join("A/bin/app");
    let real_bar = root.join("B/libbar.so");
    let dep = root.join("A/lib/x86_64/libdep.so");
    for f in [&exe, &real_bar, &dep, &root.join("A/lib/haswell/libdep.so")] {
        touch(f);
    }
    std::os::unix::fs::symlink("../../B/libbar.so", root.join("A/lib/libbar.so")).unwrap();
    let infos = HashMap::from([
        (
            canonical(&exe),
            elf(&["libbar.so"], &[], &["$ORIGIN/../lib"], None),
        ),
        (
            canonical(&real_bar),
            elf(&["libdep.so"], &[], &["$ORIGIN/$PLATFORM"], None),
        ),
        (canonical(&dep), elf(&[], &[], &[], None)),
    ]);
    let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
    assert!(res.missing.is_empty(), "{:?}", res.missing);
    // The binary's `$ORIGIN/../lib` is not normalized, as ld.so does not normalize it.
    let haswell = canonical(&exe).parent().unwrap().join("../lib/haswell");
    assert_eq!(res.notes.len(), 1, "{:?}", res.notes);
    assert!(
        res.notes[0].contains(&format!("loads the copy in {} instead", haswell.display())),
        "{}",
        res.notes[0]
    );
}

#[test]
fn a_bare_needed_found_through_the_binarys_search_path_must_be_an_elf() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let exe = root.join("app/exe");
    touch(&exe);
    secret(root);

    // The binary sets the directory and names the file in it: through RPATH, then RUNPATH.
    let dir = ["/home/user/.docker"];
    for (rpaths, runpaths) in [(&dir[..], &[][..]), (&[][..], &dir[..])] {
        let infos = HashMap::from([(
            canonical(&exe),
            elf(&["config.json"], rpaths, runpaths, None),
        )]);
        let err = resolve_err(&exe, root, &[], &MapSource { infos });
        assert!(
            err.contains("`config.json`") && err.contains("not an ELF"),
            "rpaths={rpaths:?} runpaths={runpaths:?}: {err}"
        );
    }

    // The same search reaching an ELF still resolves, so the check is on content alone.
    let lib = root.join("home/user/.docker/libok.so");
    touch(&lib);
    let infos = HashMap::from([
        (canonical(&exe), elf(&["libok.so"], &dir, &[], None)),
        (canonical(&lib), elf(&[], &[], &[], None)),
    ]);
    let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
    assert!(has(&res, "libok.so"));
}

#[test]
fn a_needed_elf_that_is_not_a_shared_object_fails_but_an_include_stays() {
    use goblin::elf::header::{ET_CORE, ET_EXEC, ET_REL};
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let (exe, mid, _leaf, base) = chain_fixture(root);
    for (e_type, what) in [
        (ET_CORE, "a core dump (ET_CORE)"),
        (ET_EXEC, "an executable (ET_EXEC)"),
        (ET_REL, "an object file (ET_REL)"),
        (0xfe00, "an ELF of type 65024"),
    ] {
        // libmid parses as an ELF, but not as a shared object: the binary's DT_NEEDED
        // reached a host file such as a core dump.
        let mut infos = base.clone();
        infos.get_mut(&canonical(&mid)).unwrap().e_type = e_type;
        let err = resolve_with(
            &exe,
            &Sysroot::new(root),
            &[],
            &MapSource {
                infos: infos.clone(),
            },
        )
        .expect_err("a non-shared-object library is refused");
        let msg = format!("{err:#}");
        assert!(msg.contains(what) && msg.contains("not a shared"), "{msg}");

        // The same file named with --include is the operator's choice and stages.
        let mut infos = base.clone();
        infos.get_mut(&canonical(&exe)).unwrap().needed.clear();
        infos.get_mut(&canonical(&mid)).unwrap().e_type = e_type;
        let include = mid.display().to_string();
        let res = resolve_with(
            &exe,
            &Sysroot::new(root),
            std::slice::from_ref(&include),
            &MapSource { infos },
        )
        .expect("an --include of any ELF stages");
        assert!(has(&res, &include), "{:?}", res.libs);
        // TASK-405: its type is kept, so a staged copy by path is checked against it.
        assert_eq!(res.elf_types.get(&canonical(&mid)), Some(&e_type));
    }
}

#[test]
fn a_pt_interp_the_kernel_cannot_load_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let (exe, _mid, _leaf, mut infos) = chain_fixture(root);
    let loader = canonical(&root.join("lib64/ld-linux-x86-64.so.2"));
    let mut core = elf(&[], &[], &[], None);
    core.e_type = goblin::elf::header::ET_CORE;
    infos.insert(loader.clone(), core);
    let err = resolve_with(
        &exe,
        &Sysroot::new(root),
        &[],
        &MapSource {
            infos: infos.clone(),
        },
    )
    .expect_err("a core dump as PT_INTERP is refused");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("PT_INTERP") && msg.contains("a core dump (ET_CORE)"),
        "{msg}"
    );

    // The kernel loads an ET_EXEC interpreter, so a static non-PIE loader still stages.
    let mut exec = elf(&[], &[], &[], None);
    exec.e_type = goblin::elf::header::ET_EXEC;
    infos.insert(loader.clone(), exec);
    let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
    assert_eq!(res.interpreter.map(|i| i.source), Some(loader));
}

#[test]
fn a_pt_interp_that_does_not_parse_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let (exe, _mid, _leaf, mut infos) = chain_fixture(root);
    let loader = canonical(&root.join("lib64/ld-linux-x86-64.so.2"));
    infos.remove(&loader);
    // The loader's bytes go through `GoblinSource`, which fails them as corrupt. No
    // library in this graph lists the loader as DT_NEEDED, so only PT_INTERP reaches it.
    let src = ScriptedOrGoblin { infos };
    let err = resolve_with(&exe, &Sysroot::new(root), &[], &src).unwrap_err();
    assert!(err.is::<UnparsableElf>(), "{err:#}");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("PT_INTERP")
            && msg.contains(&format!(
                "{} starts like an ELF and cannot be parsed",
                loader.display()
            )),
        "{msg}"
    );
}

#[test]
fn an_include_of_a_data_file_stays_a_quiet_leaf_and_a_corrupt_elf_fails() {
    // --include is the operator's own choice, and it is how a non-ELF plugin asset ships.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let exe = root.join("app/exe");
    touch(&exe);
    let data = root.join("usr/lib/plugin.conf");
    fs::create_dir_all(data.parent().unwrap()).unwrap();
    fs::write(&data, b"just data").unwrap();
    // The binary's own DT_NEEDED comes first, so the include sits past it in `needed`.
    let lib = root.join("usr/lib/libok.so");
    touch(&lib);
    let infos = HashMap::from([
        (canonical(&exe), elf(&["libok.so"], &[], &[], None)),
        (canonical(&lib), elf(&[], &[], &[], None)),
    ]);
    let src = ScriptedOrGoblin { infos };

    for include in ["plugin.conf".to_string(), data.display().to_string()] {
        let res = resolve_with(
            &exe,
            &Sysroot::new(root),
            std::slice::from_ref(&include),
            &src,
        )
        .unwrap();
        assert!(has(&res, &include), "{include}: {:?}", res.libs);
    }

    // The operator's choice does not cover a corrupt ELF: its own DT_NEEDED are unknown.
    let corrupt = root.join("usr/lib/plugin.so");
    touch(&corrupt);
    let err =
        resolve_with(&exe, &Sysroot::new(root), &["plugin.so".to_string()], &src).unwrap_err();
    assert!(err.is::<UnparsableElf>(), "{err:#}");
}

#[test]
fn the_interpreter_must_be_a_regular_elf_file() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = root.join("app/exe");
    touch(&exe);
    secret(root);
    let loader = root.join("lib64/ld-linux-x86-64.so.2");
    touch(&loader);
    let resolve_interp = |interp: &str| {
        let infos = HashMap::from([
            (canonical(&exe), elf(&[], &[], &[], Some(interp))),
            (canonical(&loader), elf(&[], &[], &[], None)),
        ]);
        resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos })
    };

    let res = resolve_interp("/lib64/ld-linux-x86-64.so.2").unwrap();
    let interp = res.interpreter.expect("a real loader resolves");
    assert_eq!(interp.source, canonical(&loader));

    // A data file, then a directory.
    for bad in ["/home/user/.docker/config.json", "/home/user/.docker"] {
        let err = format!("{:#}", resolve_interp(bad).unwrap_err());
        assert!(
            err.contains(&format!("`{bad}`")) && err.contains("not an ELF"),
            "{err}"
        );
    }

    // An absent loader is still reported as missing, not as an error.
    let res = resolve_interp("/lib64/ld-absent.so.2").unwrap();
    assert_eq!(res.missing, ["/lib64/ld-absent.so.2"]);
}

#[test]
fn a_fifo_interpreter_fails_without_blocking() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let exe = root.join("app/exe");
    touch(&exe);
    let fifo = root.join("lib64/ld-fifo.so.2");
    fs::create_dir_all(fifo.parent().unwrap()).unwrap();
    let made = std::process::Command::new("mkfifo").arg(&fifo).status();
    if !made.is_ok_and(|s| s.success()) {
        crate::test_support::skip_required("mkfifo unavailable");
        return;
    }
    let infos = HashMap::from([(
        canonical(&exe),
        elf(&[], &[], &[], Some("/lib64/ld-fifo.so.2")),
    )]);
    let err = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap_err();
    assert!(format!("{err:#}").contains("not an ELF"), "{err:#}");
}

#[test]
fn a_dotdot_path_to_a_real_elf_still_resolves() {
    // `..` reads nothing an absolute path cannot, so content is the only thing checked.
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = root.join("app/exe");
    let loader = root.join("lib64/ld-linux-x86-64.so.2");
    let lib = root.join("lib/libfoo.so");
    for p in [&exe, &loader, &lib] {
        touch(p);
    }
    let interp = "/lib64/../lib64/ld-linux-x86-64.so.2";
    let infos = HashMap::from([
        (
            canonical(&exe),
            elf(&["../lib/libfoo.so"], &[], &[], Some(interp)),
        ),
        (canonical(&lib), elf(&[], &[], &[], None)),
        (canonical(&loader), elf(&[], &[], &[], None)),
    ]);
    let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
    let resolved = res
        .interpreter
        .as_ref()
        .expect("in-tree `..` loader resolves");
    assert_eq!(resolved.image_path, PathBuf::from(interp));
    assert_eq!(resolved.source, canonical(&loader));
    assert!(has(&res, "../lib/libfoo.so"), "{:?}", res.libs);
    assert_eq!(res.missing, [] as [String; 0]);
}

// TASK-503: the loader is read, and returned, at the path the in-root walk found. Here the
// root is reached through a link, so a host re-walk would return the real/ path, not a
// path under the given root.
#[test]
fn the_loader_is_read_at_the_path_the_in_root_walk_found() {
    struct Recording(std::cell::RefCell<Vec<PathBuf>>);
    impl LinkInfoSource for Recording {
        fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
            self.0.borrow_mut().push(path.to_path_buf());
            Ok(Some(elf(&[], &[], &[], None)))
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let real = tmp.path().join("real");
    touch(&real.join("lib64/ld-linux-x86-64.so.2"));
    let root = tmp.path().join("alias");
    std::os::unix::fs::symlink(&real, &root).unwrap();
    let source = Recording(std::cell::RefCell::default());
    let (found, _, _) = find_loader(&Sysroot::new(&root), "/lib64/ld-linux-x86-64.so.2", &source)
        .unwrap()
        .expect("the loader is in the sysroot");
    assert_eq!(*source.0.borrow(), std::slice::from_ref(&found));
    assert!(found.starts_with(&root), "{}", found.display());
}

// TASK-558: a source that swaps `dir` in the root for a link to `link` right before it
// reads `target`, after the in-root walk found it there.
struct SwapBeforeRead {
    exe: PathBuf,
    info: ElfInfo,
    target: PathBuf,
    dir: PathBuf,
    link: PathBuf,
}

impl LinkInfoSource for SwapBeforeRead {
    fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
        if path == self.exe {
            Ok(Some(self.info.clone()))
        } else {
            GoblinSource.read(path)
        }
    }

    fn read_pinned_in(
        &self,
        root: &Path,
        path: &Path,
        regular_only: bool,
    ) -> Result<(Option<ElfInfo>, Option<Pin>)> {
        self.swap(path);
        GoblinSource.read_pinned_in(root, path, regular_only)
    }

    fn read_in(&self, root: &Path, path: &Path) -> Result<Option<ElfInfo>> {
        if path == self.exe {
            return Ok(Some(self.info.clone()));
        }
        GoblinSource.read_in(root, path)
    }
}

impl SwapBeforeRead {
    // Swap once, before the read of `target`.
    fn swap(&self, path: &Path) {
        if path == self.target && !self.dir.is_symlink() {
            swap_dir(&self.dir, &self.link);
        }
    }
}

// The swapped read must fail to open: no byte of the host file is read.
pub(crate) fn assert_not_found(err: &anyhow::Error) {
    let io = err.root_cause().downcast_ref::<std::io::Error>();
    assert_eq!(
        io.map(std::io::Error::kind),
        Some(std::io::ErrorKind::NotFound),
        "{err:#}"
    );
}

// Each swap test runs through openat2, then through `walk_in_root`, its fallback.
pub(super) fn with_both_opens(test: impl Fn(&str)) {
    for (walk, how) in [(false, "openat2"), (true, "walk_in_root")] {
        FORCE_WALK.with(|force| force.set(walk));
        test(how);
    }
    FORCE_WALK.with(|force| force.set(false));
}

#[test]
fn a_loader_dir_swapped_for_a_host_link_after_the_walk_reads_no_host_byte() {
    with_both_opens(|how| {
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        let (root, host) = (base.join("root"), base.join("host"));
        let exe = root.join("app/exe");
        let loader = root.join("lib64/ld-linux-x86-64.so.2");
        for p in [&exe, &loader] {
            touch(p);
        }
        fs::create_dir_all(&host).unwrap();
        fs::write(host.join("ld-linux-x86-64.so.2"), b"HOST SECRET").unwrap();
        let src = SwapBeforeRead {
            exe: exe.clone(),
            info: elf(&[], &[], &[], Some("/lib64/ld-linux-x86-64.so.2")),
            target: loader,
            dir: root.join("lib64"),
            link: host,
        };
        let res = resolve_with(&exe, &Sysroot::new(&root), &[], &src);
        let err = res.expect_err(&format!(
            "{how}: a loader swapped for a host file is refused"
        ));
        assert_not_found(&err);
    });
}

#[test]
fn a_library_dir_swapped_for_a_host_link_after_the_walk_reads_no_host_byte() {
    with_both_opens(|how| {
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        let (root, host) = (base.join("root"), base.join("host"));
        let exe = root.join("app/exe");
        let lib = root.join("app/libs/libswap.so");
        for p in [&exe, &lib] {
            touch(p);
        }
        // A real shared object on the host side (the test binary is a PIE, so ET_DYN),
        // which every check after the read accepts.
        fs::create_dir_all(&host).unwrap();
        fs::copy(std::env::current_exe().unwrap(), host.join("libswap.so")).unwrap();
        let src = SwapBeforeRead {
            exe: exe.clone(),
            // Named by path, so the swap lands after the walk's last walk of the path, at the
            // first read of the library (the arch check's since TASK-455).
            info: elf(&[lib.to_str().unwrap()], &[], &[], None),
            target: lib.clone(),
            dir: root.join("app/libs"),
            link: host,
        };
        let res = resolve_with(&exe, &Sysroot::new(&root), &[], &src);
        let err = res.expect_err(&format!(
            "{how}: a library swapped for a host file is refused"
        ));
        assert_not_found(&err);
    });
}

// TASK-582. The arch check reads the library whole, then `dir` is swapped for a link out of
// the root before the walk's own read: that read fails, and reads no host byte.
#[test]
fn a_library_read_that_fails_after_the_pick_reads_no_host_byte() {
    struct SwapAfterRead {
        exe: PathBuf,
        info: ElfInfo,
        target: PathBuf,
        dir: PathBuf,
        link: PathBuf,
        read: std::cell::Cell<bool>,
    }
    impl LinkInfoSource for SwapAfterRead {
        fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
            GoblinSource.read(path)
        }
        fn read_in(&self, root: &Path, path: &Path) -> Result<Option<ElfInfo>> {
            if path == self.exe {
                Ok(Some(self.info.clone()))
            } else {
                GoblinSource.read_in(root, path)
            }
        }
        fn read_object_in(
            &self,
            root: &Path,
            path: &Path,
            regular_only: bool,
        ) -> Result<ObjectRead> {
            let read = GoblinSource.read_object_in(root, path, regular_only);
            if path == self.target && !self.dir.is_symlink() {
                assert!(read.as_ref().is_ok_and(|r| r.info.is_some()), "{read:?}");
                self.read.set(true);
                swap_dir(&self.dir, &self.link);
            }
            read
        }
    }
    with_both_opens(|how| {
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        let (root, host) = (base.join("root"), base.join("host"));
        let exe = root.join("app/exe");
        let lib = root.join("app/libs/libswap.so");
        touch(&exe);
        let dso = crate::test_support::dso_bytes(goblin::elf::header::EM_X86_64, [], vec![0]);
        fs::create_dir_all(lib.parent().unwrap()).unwrap();
        fs::write(&lib, &dso).unwrap();
        // A shared object on the host side too, which every check after the read accepts.
        fs::create_dir_all(&host).unwrap();
        fs::write(host.join("libswap.so"), &dso).unwrap();
        let src = SwapAfterRead {
            exe: exe.clone(),
            // Named by path, so no walk of the path follows the arch check's read.
            info: elf(&[lib.to_str().unwrap()], &[], &[], None),
            target: lib.clone(),
            dir: root.join("app/libs"),
            link: host,
            read: std::cell::Cell::default(),
        };
        let res = resolve_with(&exe, &Sysroot::new(&root), &[], &src);
        assert!(src.read.get(), "{how}: the arch check read the library");
        let err = res.expect_err(&format!(
            "{how}: a library swapped for a host file after its pick is refused"
        ));
        assert_not_found(&err);
    });
}

// TASK-563. A root whose `d` climbs out of it: inside the root, `..` stops at the root, so
// `d` names `<root>/host`, which is not there. Through the host, `d` names `<base>/host`.
pub(crate) fn climbing_root() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let (root, host) = (base.join("root"), base.join("host"));
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&host).unwrap();
    std::os::unix::fs::symlink("../host", root.join("d")).unwrap();
    (tmp, root, host)
}

// TASK-563. `read_elf_info_in` opens the file inside the root.
#[test]
fn read_elf_info_in_reads_no_host_file() {
    with_both_opens(|how| {
        let (_tmp, root, host) = climbing_root();
        let exe = std::env::current_exe().unwrap();
        fs::copy(&exe, host.join("exe")).unwrap();
        fs::create_dir_all(root.join("in")).unwrap();
        fs::copy(&exe, root.join("in/exe")).unwrap();
        read_elf_info_in(&root, &root.join("in/exe")).unwrap_or_else(|e| panic!("{how}: {e:#}"));
        let err = read_elf_info_in(&root, &root.join("d/exe")).unwrap_err();
        assert_not_found(&err);
    });
}

// TASK-614. The one read of a packed file opens it inside the root, and only a regular file.
#[test]
fn read_start_reads_a_regular_file_in_the_root() {
    with_both_opens(|how| {
        let (_tmp, root, host) = climbing_root();
        let exe = std::env::current_exe().unwrap();
        fs::copy(&exe, host.join("exe")).unwrap();
        fs::create_dir_all(root.join("in")).unwrap();
        fs::copy(&exe, root.join("in/exe")).unwrap();
        let read = |path: &Path| read_start(&root, path, path);
        let (start, bytes) = read(&root.join("in/exe")).unwrap_or_else(|e| panic!("{how}: {e:#}"));
        assert_eq!(start.path, root.join("in/exe"));
        assert_eq!(start.object.info, parse_elf_info(&bytes).unwrap());
        assert_eq!(start.object.versions, symbol_versions(&bytes).unwrap());
        let err = read(&root.join("d/exe")).unwrap_err();
        assert_not_found(&err);
        let err = read(&root.join("in")).unwrap_err();
        assert!(
            err.to_string().ends_with("in is not a regular file"),
            "{err:#}"
        );
    });
}

// TASK-614. An `--include` can name the packed binary, and then takes the one read of it too.
// With no pin slot free, each read takes a digest.
#[test]
fn an_include_of_the_start_file_takes_the_one_read_of_it() {
    let exe = canonical(&std::env::current_exe().unwrap());
    let name = format!("./{}", exe.file_name().unwrap().to_str().unwrap());
    let (start, _) = read_start(Path::new("/"), &exe, &exe).unwrap();
    let reads = |includes: &[String]| {
        PIN_CAP.with(|c| c.set(Some(0)));
        DIGESTS.with(|n| n.set(0));
        let res = resolve_start(&start, &Sysroot::new("/"), includes);
        PIN_CAP.with(|c| c.set(None));
        (res.unwrap(), DIGESTS.with(std::cell::Cell::get))
    };
    let (_, without) = reads(&[]);
    let (res, with) = reads(std::slice::from_ref(&name));
    let edge = res.edges.iter().find(|e| e.soname == name);
    assert_eq!(edge.unwrap().to.as_ref(), Some(&exe));
    assert!(without > 0);
    assert_eq!(with, without, "the include read the file again");
}

// TASK-614. An added file can need the packed binary. The merge keeps our pin of it and drops
// the record from the added file's walk, so our own walk must have left one.
#[test]
fn the_packed_binary_that_an_added_file_needs_keeps_its_record() {
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let (app, tool) = (base.join("app"), base.join("tool"));
    fs::write(&app, dso_named("app")).unwrap();
    let needs_app = elf_with_entries(1, 1, app.to_str().unwrap()); // DT_NEEDED
    fs::write(&tool, needs_app).unwrap();
    let walk = |path: &Path| {
        let (start, _) = read_start(Path::new("/"), path, path).unwrap();
        resolve_start(&start, &Sysroot::new("/"), &[]).unwrap()
    };
    let mut res = walk(&app);
    res.merge(walk(&tool));
    assert!(res.libs.iter().any(|lib| lib.path == app));
    assert_eq!(
        res.objects.get(&app).map(|o| o.info.soname.as_deref()),
        Some(Some("app"))
    );
}

// TASK-563: a scripted source that refuses any read through another root than `root`, so a
// call that opens through the host fails where it reads as the root's.
pub(super) struct RootSpy {
    root: PathBuf,
    infos: HashMap<PathBuf, ElfInfo>,
}

impl RootSpy {
    pub(super) fn new(root: &Path, infos: &[(PathBuf, ElfInfo)]) -> Self {
        Self {
            root: root.to_path_buf(),
            infos: infos.iter().cloned().collect(),
        }
    }

    fn checked(&self, root: &Path, path: &Path) -> Result<Option<ElfInfo>> {
        if root != self.root {
            anyhow::bail!("{} was read through {}", path.display(), root.display());
        }
        Ok(self.infos.get(path).cloned())
    }
}

impl LinkInfoSource for RootSpy {
    fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
        self.checked(Path::new("/"), path)
    }

    fn read_pinned_in(
        &self,
        root: &Path,
        path: &Path,
        _regular_only: bool,
    ) -> Result<(Option<ElfInfo>, Option<Pin>)> {
        Ok((self.checked(root, path)?, None))
    }

    fn read_in(&self, root: &Path, path: &Path) -> Result<Option<ElfInfo>> {
        self.checked(root, path)
    }
}

// A 32-bit x86 library: of another arch than the 64-bit test binaries.
pub(super) fn elf_32() -> ElfInfo {
    let mut info = elf(&[], &[], &[], None);
    info.is_64 = false;
    info.machine = goblin::elf::header::EM_386;
    info
}

// TASK-563. The arch and cache checks read a library through the `--sysroot` root.
#[test]
fn the_arch_and_cache_checks_read_through_the_root() {
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let lib = root.join("lib/libfoo.so.1");
    touch(&lib);
    let mut other = elf(&[], &[], &[], None);
    other.soname = Some("libbar.so.1".into());
    let spy = RootSpy::new(&root, &[(lib.clone(), other)]);
    let why = cache_miss("libfoo.so.1", &lib, &spy, &root);
    assert!(why.is_some_and(|w| w.contains("libbar.so.1")));
    let spy = RootSpy::new(&root, &[(lib.clone(), elf_32())]);
    let other = mismatch(&spy, &root, &lib, &elf(&[], &[], &[], None)).unwrap();
    assert_eq!(other.theirs, "32-bit 386");
}

// TASK-563. A cached copy is found and read inside the root, through a link that climbs out.
#[test]
fn a_cached_copy_is_found_and_read_in_the_root() {
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let root = base.join("root");
    // Inside the root, `d` names `<root>/host`. Through the host it names `<base>/host`,
    // which is not there.
    touch(&root.join("host/libfoo.so.1"));
    std::os::unix::fs::symlink("../host", root.join("d")).unwrap();
    let mut other = elf(&[], &[], &[], None);
    other.soname = Some("libbar.so.1".into());
    let spy = RootSpy::new(&root, &[(root.join("host/libfoo.so.1"), other)]);
    let mut not_cached = NotTaken::default();
    let found = find_cached(
        "libfoo.so.1",
        &[root.join("d")],
        &spy,
        &|_| true,
        &mut not_cached,
        &root,
    );
    assert_eq!(found, None);
    assert_eq!(not_cached.hints.len(), 1, "{:?}", not_cached.hints);
    // The search finds it there too, by name and by path.
    let lib = Some(root.join("d/libfoo.so.1"));
    assert_eq!(
        find_lib(
            "libfoo.so.1",
            &[root.join("d")],
            &root,
            &root,
            &RefCell::default()
        ),
        lib
    );
    assert_eq!(
        find_lib("/d/libfoo.so.1", &[], &root, &root, &RefCell::default()),
        lib
    );
}

// TASK-563. `$LIB`'s value comes from the libc that fits, read through the root.
#[test]
fn the_lib_value_reads_libc_through_the_root() {
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let (wrong, right) = (
        root.join("lib64/libc.so.6"),
        root.join("lib/x86_64-linux-gnu/libc.so.6"),
    );
    touch(&wrong);
    touch(&right);
    let spy = RootSpy::new(
        &root,
        &[(wrong, elf_32()), (right, elf(&[], &[], &[], None))],
    );
    let values = lib_values(&Sysroot::new(&root), &elf(&[], &[], &[], None), &spy, false);
    assert_eq!(values, ["lib/x86_64-linux-gnu", "lib64"]);
}

// TASK-1155. A libc of the other ARM float type gives the value only if there is no better one.
#[test]
fn the_lib_value_comes_from_a_libc_of_the_float_type() {
    const DIRS: [&str; 2] = ["lib/arm-linux-gnueabi", "lib/arm-linux-gnueabihf"];
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let libcs = DIRS.map(|dir| root.join(dir).join("libc.so.6"));
    for libc in &libcs {
        touch(libc);
    }
    let mut sysroot = Sysroot::new(&root);
    sysroot.default_dirs = DIRS.map(|dir| root.join(dir)).to_vec();
    for (second, new) in [(arm(0x400), DIRS[1]), (arm(0x200), DIRS[0])] {
        let infos = [(libcs[0].clone(), arm(0x200)), (libcs[1].clone(), second)];
        let source = MapSource {
            infos: infos.into(),
        };
        let values = |old| lib_values(&sysroot, &arm(0x400), &source, old);
        assert_eq!(values(false), [new, "lib"]);
        assert_eq!(values(true), [DIRS[0], "lib"]);
    }
}

// TASK-1155. `$LIB` leads to another copy than in 2.9.3. If that one lacks a library, the old one stays.
#[test]
fn the_old_lib_value_stays_if_the_new_one_leads_to_no_whole_program() {
    const DIRS: [&str; 2] = ["lib/arm-linux-gnueabi", "lib/arm-linux-gnueabihf"];
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let exe = root.join("exe");
    let mut sysroot = Sysroot::new(&root);
    sysroot.default_dirs = DIRS.map(|dir| root.join(dir)).to_vec();
    let at = |i: usize, name: &str| root.join("opt").join(DIRS[i]).join(name);
    for (needs, taken) in [(&[][..], 1), (&["libgone.so"][..], 0)] {
        let program = ElfInfo {
            needed: vec!["libx.so".into()],
            runpaths: vec!["/opt/$LIB".into()],
            ..arm(0x400)
        };
        let second = ElfInfo {
            needed: needs.iter().map(|&name| name.to_owned()).collect(),
            ..arm(0)
        };
        let infos: HashMap<_, _> = [
            (exe.clone(), program),
            (root.join(DIRS[0]).join("libc.so.6"), arm(0x200)),
            (root.join(DIRS[1]).join("libc.so.6"), arm(0x400)),
            (at(0, "libx.so"), arm(0)),
            (at(1, "libx.so"), second),
        ]
        .into();
        for file in infos.keys() {
            touch(file);
        }
        let res = resolve_with(&exe, &sysroot, &[], &MapSource { infos }).unwrap();
        assert_eq!(res.libs[0].path, at(taken, "libx.so"), "{res:?}");
        assert!(res.missing.is_empty(), "{res:?}");
        let kept = res.arch_warnings.iter();
        let kept = kept.filter(|w| {
            w.contains(" misses `libgone.so`. So Scratchsmith keeps the old value")
                && w.contains("read as lib/arm-linux-gnueabi (the loader reads it as lib/arm-linux-gnueabihf)")
        });
        assert_eq!(
            (kept.count(), res.arch_warnings.len()),
            (1 - taken, 1 - taken)
        );
    }
}

// TASK-563. A glibc-hwcaps copy is judged by its arch read through the root.
#[test]
fn a_hwcaps_copy_is_judged_through_the_root() {
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let copy = root.join("lib/glibc-hwcaps/x86-64-v3/libfoo.so.1");
    touch(&copy);
    let spy = RootSpy::new(&root, &[(copy, elf_32())]);
    let binary = elf(&[], &[], &[], None);
    let at = HwcapsAt {
        source: &spy,
        root_info: &binary,
        root: &root,
        conf: None,
    };
    assert_eq!(
        hwcaps_copies(&root.join("lib"), "libfoo.so.1", &at, None),
        []
    );
}

// TASK-1155. The loader takes no library of the other byte order from the cache either.
#[test]
fn a_library_of_another_byte_order_is_in_no_cache_for_the_program() {
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let lib = root.join("opt/libfoo.so.1");
    touch(&lib);
    let binary = elf(&[], &[], &[], None);
    let walk = Resolution {
        sysroot: Sysroot::new(&root).root().clone(),
        libs: vec![ResolvedLib {
            soname: "libfoo.so.1".into(),
            path: lib.clone(),
        }],
        ..Resolution::default()
    };
    for big_endian in [false, true] {
        let info = ElfInfo {
            big_endian,
            ..binary.clone()
        };
        let infos = [(lib.clone(), info)].into();
        let cached = caches(&walk, "libfoo.so.1", &binary, &MapSource { infos });
        assert_eq!(cached, !big_endian);
    }
}

// TASK-1155. The loader takes no copy of the other byte order, so there is no note for one.
#[test]
fn a_hwcaps_copy_of_another_byte_order_does_not_count() {
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let copy = root.join("lib/glibc-hwcaps/power10/libfoo.so.1");
    touch(&copy);
    let binary = elf(&[], &[], &[], None);
    for big_endian in [false, true] {
        let info = ElfInfo {
            big_endian,
            ..binary.clone()
        };
        let infos = [(copy.clone(), info)].into();
        let at = HwcapsAt {
            source: &MapSource { infos },
            root_info: &binary,
            root: &root,
            conf: None,
        };
        let copies = hwcaps_copies(&root.join("lib"), "libfoo.so.1", &at, None);
        assert_eq!(copies.is_empty(), big_endian);
    }
}

// TASK-563. The glibc walk's arch warning and gap note read the library through the root.
#[test]
fn the_glibc_walks_arch_warning_and_gap_note_read_through_the_root() {
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let loader = root.join("lib64/ld-linux-x86-64.so.2");
    let exe = root.join("a/exe");
    let lib = root.join("a/lib/libx.so.1");
    for f in [&loader, &exe, &lib] {
        touch(f);
    }
    let mut copy = elf_32();
    copy.soname = Some("libother.so.1".into());
    let interp = Some("/lib64/ld-linux-x86-64.so.2");
    let spy = RootSpy::new(
        &root,
        &[
            (
                exe.clone(),
                elf(&["libx.so.1"], &["lib:$ORIGIN/lib64"], &[], interp),
            ),
            (lib, copy),
            (loader, elf(&[], &[], &[], None)),
        ],
    );
    let res = resolve_with(&exe, &Sysroot::new(&root), &[], &spy).unwrap();
    assert!(
        res.arch_warnings
            .iter()
            .any(|w| w.contains("32-bit 386 library")),
        "{:?}",
        res.arch_warnings
    );
    assert!(
        res.notes.iter().any(|n| n.contains("libother.so.1")),
        "{:?}",
        res.notes
    );
}

// TASK-563. A CPU copy is found, and the shipped copy's cache entry read, inside the root.
#[test]
fn a_cpu_copy_note_finds_and_reads_through_the_root() {
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let root = base.join("root");
    let exe = root.join("a/exe");
    let shipped = root.join("a/x86_64/libfoo.so.1");
    touch(&exe);
    touch(&shipped);
    // Inside the root, `a/haswell` names `<root>/cpu`. Through the host it names
    // `<base>/cpu`, which is not there.
    touch(&root.join("cpu/libfoo.so.1"));
    std::os::unix::fs::symlink("../../cpu", root.join("a/haswell")).unwrap();
    let mut own = elf(&[], &[], &[], None);
    own.soname = Some("libother.so.1".into());
    let spy = RootSpy::new(
        &root,
        &[
            (
                exe.clone(),
                elf(&["libfoo.so.1"], &[], &["$ORIGIN/$PLATFORM"], None),
            ),
            (shipped, own),
            (root.join("cpu/libfoo.so.1"), elf(&[], &[], &[], None)),
        ],
    );
    let res = resolve_with(&exe, &Sysroot::new(&root), &[], &spy).unwrap();
    let [note] = &res.notes[..] else {
        panic!("one note: {:?}", res.notes);
    };
    assert!(note.contains("`haswell`"), "{note}");
    assert!(note.contains("cannot find `libfoo.so.1` at all"), "{note}");
}

// The glibc fixture of the gap note and arch warning, with `a/lib` in the root, a host copy
// of `libx.so.1` beside the root, and `at` armed to swap `a/lib` for a link to it.
fn glibc_gap_swapped(at: Option<&'static str>, ours: ElfInfo, host: ElfInfo) -> Resolution {
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let (root, host_dir) = (base.join("root"), base.join("host"));
    let loader = root.join("lib64/ld-linux-x86-64.so.2");
    let exe = root.join("a/exe");
    let lib = root.join("a/lib/libx.so.1");
    for f in [&loader, &exe, &lib, &host_dir.join("libx.so.1")] {
        touch(f);
    }
    let interp = Some("/lib64/ld-linux-x86-64.so.2");
    let infos = [
        (
            exe.clone(),
            elf(&["libx.so.1"], &["lib:$ORIGIN/lib64"], &[], interp),
        ),
        (lib, ours),
        (host_dir.join("libx.so.1"), host),
        (loader, elf(&[], &[], &[], None)),
    ];
    let swap = at.map(|at| (at, root.join("a/lib"), host_dir));
    resolve_swapped(&exe, &root, &infos, swap)
}

// TASK-563. The gap note's cache check reads the library inside the root: with its
// directory swapped for a host link after the walk, it reads nothing, not the host's copy.
#[test]
fn the_gap_notes_cache_check_reads_no_host_copy_after_a_swap() {
    let mut other = elf(&[], &[], &[], None);
    other.soname = Some("libother.so.1".into());
    let names_other = |res: &Resolution| res.notes.iter().any(|n| n.contains("libother.so.1"));
    let res = glibc_gap_swapped(None, other.clone(), elf(&[], &[], &[], None));
    assert!(names_other(&res), "{:?}", res.notes);
    let res = glibc_gap_swapped(Some("cache_miss"), elf(&[], &[], &[], None), other);
    assert!(!names_other(&res), "{:?}", res.notes);
}

// TASK-563. The glibc arch warning names the arch it reads inside the root, never the
// host's copy behind a directory swapped after the walk.
#[test]
fn the_glibc_arch_warning_reads_no_host_copy_after_a_swap() {
    let res = glibc_gap_swapped(Some("arch_of"), elf_32(), elf_aarch64());
    assert!(
        res.arch_warnings
            .iter()
            .any(|w| w.contains("which is a different library")),
        "{:?}",
        res.arch_warnings
    );
    assert!(
        !res.arch_warnings.iter().any(|w| w.contains("AARCH64")),
        "{:?}",
        res.arch_warnings
    );
}

// On the host an entry over PATH_MAX is skipped, and `$PLATFORM` has values of 6, 7 and 8 bytes. So an
// entry can fit with some of them and not with the others.
#[test]
fn an_entry_that_only_some_cpu_names_make_too_long_is_skipped_for_those() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = canonical(tmp.path());
    let (exe, lib) = (dir.join("exe"), dir.join("lib/libfoo.so.1"));
    touch(&exe);
    touch(&lib);
    for tokens in [1, 3] {
        for len in PATH_MAX - 9 * tokens..=PATH_MAX + 2 {
            // `len` bytes with `x86_64`.
            let pad = "/.".repeat(len)[..len - 7 * tokens].to_owned();
            let entry = pad + &"/$PLATFORM".repeat(tokens);
            for (search, missing) in [(format!("{entry}:$ORIGIN/lib"), 0), (entry, 1)] {
                let infos = HashMap::from([
                    (exe.clone(), elf(&["libfoo.so.1"], &[], &[&search], None)),
                    (lib.clone(), elf(&[], &[], &[], None)),
                ]);
                let source = MapSource { infos };
                let res = resolve_with(&exe, &Sysroot::new("/"), &[], &source).unwrap();
                assert_eq!(res.missing.len(), missing, "{tokens} {len}");
                assert_eq!(res.notes, Vec::<String>::new(), "{tokens} {len}");
            }
        }
    }
}

// Both backends name their directories with it in a `--verbose` line.
#[test]
fn a_list_of_directories_shows_only_the_start_of_a_long_one() {
    let long = PathBuf::from("/a".repeat(PATH_MAX));
    let shown = dirs_for_display(&[long, PathBuf::from("/b")]);
    assert_eq!(shown, format!("{}..., /b", "/a".repeat(PATH_MAX / 2)));
}

thread_local! {
    // How many times `walk_glibc_once` ran in this thread.
    pub(super) static ROUNDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    // The retries of `drain`, and the most that a test allows.
    static RETRIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static RETRIES_MAX: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
    // How many paths were looked up in this thread, and how many entries expanded.
    pub(super) static LOOKUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    // How often `walk_links` asked the disk: for a part of a path, for a link that it knew, or if a folder
    // can be searched.
    pub(super) static PARTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    // How many parts `walk_links` went through, without those of the last directory it met.
    pub(super) static WALKED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    // How many parts `walk_in_root` opened, and `PATH_MAX` for each `canonical` of a path outside the root.
    pub(super) static OPENED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static EXPANDED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    // How many texts were built from the levels of a folder of `ld.so.conf`.
    pub(super) static LEVEL_TEXTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

// So a walk that never ends fails its test.
pub(super) fn count_retry() {
    RETRIES.set(RETRIES.get() + 1);
    assert!(RETRIES.get() <= RETRIES_MAX.get(), "the walk goes on");
}

// TASK-1001. The lookups are a few per entry and a few per name, not entries times names.
#[test]
fn a_long_search_path_is_not_searched_for_each_name() {
    const ENTRIES: usize = 500;
    const NAMES: usize = 200;
    let tmp = tempfile::tempdir().unwrap();
    let dir = canonical(tmp.path());
    let exe = dir.join("exe");
    std::fs::create_dir_all(dir.join("lib")).unwrap();
    touch(&exe);
    let names: Vec<String> = (0..NAMES).map(|i| format!("libx{i}.so")).collect();
    // Every second name is missing.
    let found: Vec<_> = names.iter().step_by(2).collect();
    let mut infos = HashMap::new();
    for name in &found {
        touch(&dir.join("lib").join(name));
        infos.insert(dir.join("lib").join(name), elf(&[], &[], &[], None));
    }
    let needed: Vec<&str> = names.iter().map(String::as_str).collect();
    let missing = |i: usize| format!("$ORIGIN/no/{i}:");
    // Other paths of one directory.
    let same = |i: usize| {
        let bits = (0..9).map(|bit| if i >> bit & 1 == 1 { "/./" } else { "/" });
        format!("$ORIGIN{}lib:", bits.collect::<String>())
    };
    for entry in [&missing as &dyn Fn(usize) -> String, &same] {
        let search = (0..ENTRIES).map(entry).collect::<String>() + "$ORIGIN/lib";
        for (rpaths, runpaths) in [(vec![&*search], vec![]), (vec![], vec![&*search])] {
            for root in [Path::new("/"), &dir] {
                let mut infos = infos.clone();
                infos.insert(exe.clone(), elf(&needed, &rpaths, &runpaths, None));
                LOOKUPS.set(0);
                EXPANDED.set(0);
                let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos });
                let res = res.unwrap();
                let lookups = LOOKUPS.get() + EXPANDED.get();
                assert_eq!(res.libs.len(), found.len());
                assert_eq!(res.missing.len(), NAMES - found.len());
                assert!(lookups < 10 * (ENTRIES + 10 * NAMES), "{lookups}");
            }
        }
    }
}

// Only the first walk asks for the parts that all entries share.
#[test]
fn a_deep_search_path_is_walked_once() {
    const DEPTH: usize = 60;
    const ENTRIES: usize = 100;
    let tmp = tempfile::tempdir().unwrap();
    let dir = canonical(tmp.path());
    let deep = dir.join("d/".repeat(DEPTH));
    let (exe, lib) = (deep.join("exe"), deep.join("lib/libx.so"));
    touch(&exe);
    touch(&lib);
    std::os::unix::fs::symlink("d", deep.join("../link")).unwrap();
    // The last entry has the library. It goes through a link, where the ones before it met a directory.
    let search = (0..ENTRIES).map(|i| format!("$ORIGIN{}:", "/.".repeat(i)));
    let search = search.collect::<String>() + "$ORIGIN/../link/../link/lib";
    for root in [Path::new("/"), &dir] {
        let infos = HashMap::from([
            (exe.clone(), elf(&["libx.so"], &[], &[&search], None)),
            (lib.clone(), elf(&[], &[], &[], None)),
        ]);
        PARTS.set(0);
        let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
        assert_eq!(res.libs[0].path, lib);
        let parts = PARTS.get();
        assert!(parts < 20 * DEPTH, "{}: {parts}", root.display());
    }
}

// Each link leads through 200 folders and back to the next one. The entries share all but the first.
#[test]
fn the_links_that_entries_share_are_walked_once() {
    const ENTRIES: usize = 300;
    const LINKS: usize = 39;
    let detour = "a/../b/../".repeat(100);
    with_both_opens(|how| {
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        let (root, lib) = (base.join("root"), base.join("root/good/libx.so"));
        for dir in ["l/a", "l/b", "none"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        touch(&lib);
        let link = |name: String, to: &str| {
            let to = format!("{detour}{to}");
            std::os::unix::fs::symlink(to, root.join("l").join(name)).unwrap();
        };
        link(format!("c{LINKS}"), "../none");
        for i in 1..LINKS {
            link(format!("c{i}"), &format!("c{}", i + 1));
        }
        link("lost".into(), "c1/no");
        // A chain that is too long, whatever the link that an entry starts at.
        for i in 0..ENTRIES + 41 {
            link(format!("d{i}"), &format!("d{}", i + 1));
        }
        for i in 0..ENTRIES {
            link(
                format!("e{i}"),
                ["c1", "lost", "e0", &format!("d{i}")][i % 4],
            );
        }
        for loader in ["ld-linux-x86-64.so.2", "ld-musl-x86_64.so.1"] {
            touch(&root.join("lib").join(loader));
            let interp = format!("/lib/{loader}");
            for (exe, dir) in [("root/app/exe", "/l"), ("out/exe", "$ORIGIN/../root/l")] {
                let exe = base.join(exe);
                touch(&exe);
                let search: Vec<_> = (0..ENTRIES).map(|i| format!("{dir}/e{i}")).collect();
                let search = search.join(":");
                let search = search + ":" + dir + "/../good";
                for (rpaths, runpaths) in [(vec![&*search], vec![]), (vec![], vec![&*search])] {
                    let infos = HashMap::from([
                        (
                            exe.clone(),
                            elf(&["libx.so", "liby.so"], &rpaths, &runpaths, Some(&interp)),
                        ),
                        (lib.clone(), elf(&[], &[], &[], None)),
                        (root.join("lib").join(loader), elf(&[], &[], &[], None)),
                    ]);
                    PARTS.set(0);
                    WALKED.set(0);
                    OPENED.set(0);
                    let source = MapSource { infos };
                    let res = resolve_with(&exe, &Sysroot::new(&root), &[], &source).unwrap();
                    let case = format!("{how} {loader} {}", exe.display());
                    assert_eq!(res.libs[0].path, lib, "{case}");
                    assert_eq!(res.missing, ["liby.so"], "{case}");
                    // The value of each link once in the root, and once on the host for a program outside. But each
                    // walk in the chain that is too long asks for 40 links again.
                    let (walked, asked) = (WALKED.get() + OPENED.get(), PARTS.get());
                    assert!(walked < 1000 * (ENTRIES + LINKS), "{case}: {walked}");
                    assert!(asked < 150 * (ENTRIES + LINKS), "{case}: {asked}");
                }
            }
        }
    });
}

// Where `path` ends in `root`, and whether a `..` follows a file on its way. A path outside the root is the
// host's up to the first link in the root.
fn plain_walk(root: &Path, path: &Path) -> (Option<PathBuf>, bool) {
    let parts = |path: &Path| -> Vec<std::ffi::OsString> {
        let parts = path.as_os_str().as_bytes().split(|&b| b == b'/').rev();
        parts
            .map(|part| std::ffi::OsStr::from_bytes(part).to_owned())
            .collect()
    };
    let inside = path.strip_prefix(root);
    let mut in_root = inside.is_ok();
    let mut base = if in_root { root } else { Path::new("/") };
    let mut todo = parts(inside.unwrap_or(path));
    let (mut done, mut links) = (PathBuf::new(), 0);
    let (mut is_file, mut through_file) = (false, false);
    while let Some(part) = todo.pop() {
        if part == ".." {
            through_file |= is_file;
            is_file = false;
            done.pop();
        } else if !part.is_empty() && part != "." {
            done.push(part);
            let at = base.join(&done);
            let Ok(meta) = at.symlink_metadata() else {
                return (None, through_file);
            };
            is_file = meta.is_file();
            if meta.is_symlink() {
                if !in_root && at.starts_with(root) {
                    (base, in_root, links) = (root, true, 0);
                    done = at.strip_prefix(root).unwrap().to_path_buf();
                }
                links += 1;
                if links > 40 {
                    return (None, through_file);
                }
                let to = std::fs::read_link(&at).unwrap();
                done.pop();
                if to.is_absolute() {
                    done = PathBuf::new();
                }
                todo.extend(parts(&to));
            }
        }
    }
    (Some(base.join(done)), through_file)
}

// `root` and `out` in `base`, with links of both that can lead to the other one and through files, loops, a
// chain of 45 links, and folders of these modes. `path` gives a path that can lead through all of them.
fn linked_folders(base: &Path, path: &dyn Fn(&str) -> String, pick: usize) -> Vec<(u32, PathBuf)> {
    let (root, out) = (base.join("root"), base.join("out"));
    for dir in [root.join("a/c"), root.join("b"), out.join("a")] {
        std::fs::create_dir_all(dir).unwrap();
    }
    let mut closed = Vec::new();
    for dir in [&root, &root.join("a"), &out] {
        // Without root's rights, nothing in the first one can be reached, and nothing lists the second one.
        for (mode, name) in [(0o000, "closed"), (0o111, "passes")] {
            let dir = dir.join(name);
            std::fs::create_dir(&dir).unwrap();
            touch(&dir.join("f"));
            closed.push((mode, dir));
        }
    }
    for file in [root.join("f"), root.join("a/c/f"), out.join("f")] {
        touch(&file);
    }
    let link = |to: &str, at: PathBuf| {
        std::os::unix::fs::symlink(if to.is_empty() { "." } else { to }, at).unwrap();
    };
    for i in 0..5 {
        let dir = root.join(["", "a", "b", "a/c", ""][i]);
        link(
            &path(["", "", "/", "../"][i % 4]),
            dir.join(format!("l{i}")),
        );
        let start = ["../root/", "../root/", "", "f/../", "../root/b/"][(i + pick) % 5];
        link(&path(start), out.join(format!("l{i}")));
    }
    // Out of the root for the host, and back.
    for (name, to) in [("l3", "out/"), ("l4", "out/../root/")] {
        link(
            base.join(path(to)).to_str().unwrap(),
            root.join("b").join(name),
        );
    }
    for i in 0..45 {
        let to = match i {
            0 => "../a".into(),
            43 => "../f/../b/42".into(),
            _ => format!("{}", i - 1),
        };
        link(&to, root.join("b").join(i.to_string()));
    }
    // 39 links, with a `..` after a file before the others, and three links to that.
    for (name, to) in [
        ("s", "../f/../b/37"),
        ("t0", "s"),
        ("t1", "t0"),
        ("t2", "t1"),
    ] {
        link(to, root.join("b").join(name));
    }
    closed
}

// What the walks before it met changes no walk and no open.
#[test]
fn remembered_links_change_no_walk() {
    use rustix::io::Errno;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    const NAMES: [&str; 17] = [
        "a", "b", "c", "f", "l0", "l1", "l2", "l3", "l4", "closed", "passes", "root", "out", "..",
        "..", ".", "",
    ];
    let seed = std::cell::Cell::new(1_u64);
    let below = |n: usize| {
        let next = seed.get().wrapping_mul(6_364_136_223_846_793_005);
        seed.set(next.wrapping_add(1));
        usize::try_from(seed.get() >> 33).unwrap() % n
    };
    let path = |start: &str| {
        let parts: Vec<_> = (0..=below(5)).map(|_| NAMES[below(NAMES.len())]).collect();
        format!("{start}{}", parts.join("/"))
    };
    with_both_opens(|how| {
        let mut found = [0; 4];
        for _ in 0..150 {
            let tmp = tempfile::tempdir().unwrap();
            let base = canonical(tmp.path());
            let root = base.join("root");
            let closed = linked_folders(&base, &path, below(5));
            let set_modes = |modes: &dyn Fn(u32) -> u32| {
                for (mode, dir) in &closed {
                    let mode = PermissionsExt::from_mode(modes(*mode));
                    std::fs::set_permissions(dir, mode).unwrap();
                }
            };
            let mut paths: Vec<_> = (0..40).map(|_| root.join(path(""))).collect();
            paths.extend((0..20).map(|_| base.join("out/../root").join(path(""))));
            paths.extend((0..60).map(|_| base.join(path("out/"))));
            // A walk that starts in the chain meets its end before the limit.
            let chain = ["44", "43", "39", "40", "20", "41", "s", "t0", "t2"];
            paths.extend(chain.map(|name| root.join(format!("b/{name}/c/f"))));
            let outside = |i| base.join(format!("out/a/../../root/b/{i}/c/f"));
            paths.extend([38, 44, 39, 40, 41].map(outside));
            set_modes(&|mode| mode);
            let walk = |path: &PathBuf, remembered: bool| {
                let real = canonical_in(&root, path);
                let open = || {
                    let opened = open_in(&root, path, true).and_then(|file| file.metadata());
                    let opened = opened.map(|meta| (meta.dev(), meta.ino()));
                    opened.map_err(|e| e.raw_os_error())
                };
                // The kernel's ELOOP can be wrong, see `retried`. One from a remembered link must not be.
                let right = |opened: &Result<_, _>| {
                    let wrong = real.is_some() && *opened == Err(Some(Errno::LOOP.raw_os_error()));
                    if wrong && !remembered {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    !wrong || remembered
                };
                // The host opens a path outside the root, with no remembered link.
                let opened = path.starts_with(&root).then(|| retried(open, right));
                let through_file = goes_through_file(&root, path);
                (real, through_file, exists_in(&root, path), opened)
            };
            let fresh: Vec<_> = paths.iter().map(|path| walk(path, false)).collect();
            for (path, fresh) in paths.iter().zip(&fresh) {
                let (real, through_file) = plain_walk(&root, path);
                assert_eq!(fresh.1, through_file, "{how} {}", path.display());
                if path.starts_with(&root) {
                    assert_eq!(fresh.0, real, "{how} {}", path.display());
                }
            }
            let _links = remember_links(&root);
            for _ in 0..2 {
                for (path, fresh) in paths.iter().zip(&fresh) {
                    assert_eq!(walk(path, true), *fresh, "{how} {}", path.display());
                }
            }
            // So that `tmp` can go.
            set_modes(&|_| 0o755);
            for (real, through_file, _, opened) in fresh {
                let opened = opened.is_some_and(|opened| opened.is_ok());
                let is = [real.is_some(), real.is_none(), through_file, opened];
                (0..4).for_each(|i| found[i] += usize::from(is[i]));
            }
        }
        assert!(found.iter().all(|&n| n > 50), "{how}: {found:?}");
    });
}

// Also for a file, which no later part of the path would show.
#[test]
fn a_remembered_folder_that_becomes_a_link_is_walked_again() {
    with_both_opens(|how| {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(tmp.path());
        for file in ["d/lib.so", "e/lib.so", "e/other.so"] {
            touch(&root.join(file));
        }
        let _links = remember_links(&root);
        let walk = || canonical_in(&root, &root.join("d/lib.so"));
        assert_eq!(walk(), Some(root.join("d/lib.so")), "{how}");
        std::fs::remove_file(root.join("d/lib.so")).unwrap();
        std::os::unix::fs::symlink("../e/other.so", root.join("d/lib.so")).unwrap();
        assert_eq!(walk(), Some(root.join("e/other.so")), "{how}");
        std::fs::rename(root.join("d"), root.join("old")).unwrap();
        std::os::unix::fs::symlink("e", root.join("d")).unwrap();
        assert_eq!(walk(), Some(root.join("e/lib.so")), "{how}");
    });
}

// The directory that one walk leaves for the next is no part of a name, and `..` leaves it.
#[test]
fn a_known_directory_changes_no_walk() {
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    std::fs::create_dir_all(root.join("ab/c")).unwrap();
    std::fs::create_dir_all(root.join("x/c")).unwrap();
    touch(&root.join("ab/file"));
    std::os::unix::fs::symlink("/x", root.join("a")).unwrap();
    std::os::unix::fs::symlink("../x", root.join("ab/l")).unwrap();
    let paths = [
        "ab/c",
        "a/c",
        "ab/c/../l/c",
        "ab/file",
        "ab/file/../c",
        "ab/c/no",
        "ab/c/..",
        "x/c",
        "..",
        "../ab/./c",
        "ab/file/c",
        "ab//c/",
    ];
    for first in paths {
        for second in paths {
            let mut way = Way::default();
            canonical_by(&root, &root.join(first), &mut way);
            way.through_file = false;
            let mut fresh = Way::default();
            let second = root.join(second);
            let expected = canonical_by(&root, &second, &mut fresh);
            let real = canonical_by(&root, &second, &mut way);
            assert_eq!(real, expected, "{first}, {}", second.display());
            assert_eq!(way.through_file, fresh.through_file, "{first}, {second:?}");
        }
    }
}

// A path of one directory gets its list long before `LOOKUPS_MAX`.
#[test]
fn a_short_search_path_is_listed_early() {
    const NAMES: usize = 4 * LOOKUPS_PER_DIR;
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let names: Vec<String> = (0..NAMES).map(|i| format!("libno{i}.so")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let twice = [&names[..], &names[..1]].concat();
    touch(&root.join("a/libx.so"));
    let listed = std::fs::File::open(root.join("a"));
    optional!(
        names_of(&RandomState::new(), &listed.unwrap()).ok(),
        "the temporary directory is on another file system"
    );
    let (lib, exe) = (root.join("a/libx.so"), root.join("exe"));
    for loader in BOTH_LOADERS {
        touch(&exe);
        let at = root.join(&loader[1..]);
        touch(&at);
        let loads = (at, elf(&[], &[], &[], None));
        let infos = HashMap::from([
            loads.clone(),
            (exe.clone(), elf(&["libx.so"], &[], &["/a"], Some(loader))),
            (lib.clone(), elf(&twice, &["/a"], &[], None)),
        ]);
        let lookups = |infos| {
            LOOKUPS.set(0);
            let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
            (LOOKUPS.get(), res)
        };
        let plain = (exe.clone(), elf(&names, &[], &[], Some(loader)));
        let (few, _) = lookups(HashMap::from([loads, plain]));
        let (all, res) = lookups(infos);
        assert_eq!(res.missing, names);
        // More than without the search path. With musl, the library searches the list of the program too.
        let more = all.saturating_sub(few);
        assert!(more < 3 * LOOKUPS_PER_DIR, "{loader}: {more}");
    }
}

// The last of up to 10 runs, or the first that is `ok`. For a valid path of 21 to 40 links: now and then the
// kernel starts its lookup again but goes on counting the links, and fails with ELOOP.
pub(crate) fn retried<T>(run: impl Fn() -> T, ok: impl Fn(&T) -> bool) -> T {
    let mut tries = (0..9).map(|_| run());
    tries.find(|got| ok(got)).unwrap_or_else(&run)
}

// The look-up in the real directory of an entry answers as one by the path as written does. Many names that
// are not there need few look-ups by that path.
#[test]
fn a_directory_behind_links_is_searched_as_its_path_says() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let (lib, other, exe) = (
        base.join("far/lib/libx.so"),
        base.join("real/liby.so"),
        base.join("exe"),
    );
    // `k/lib` is where the entry leads if `..` does not follow the links before it.
    for file in [&lib, &other, &exe, &base.join("k/lib/libno.so")] {
        touch(file);
    }
    std::fs::create_dir(base.join("far/deep")).unwrap();
    for i in 0..39 {
        symlink(format!("s{}", i + 1), base.join(format!("k/s{i}"))).unwrap();
    }
    symlink("../far/deep", base.join("k/s39")).unwrap();
    // One link more than a path can have.
    symlink("libx.so", base.join("far/lib/libl.so")).unwrap();
    // Both lead to nothing on the host, and to `other` in the root.
    std::fs::create_dir(base.join("other")).unwrap();
    symlink("/other", base.join("abs")).unwrap();
    symlink("/real/liby.so", base.join("other/liby.so")).unwrap();
    for (root, prefix) in [(Path::new("/"), base.to_str().unwrap()), (&base, "")] {
        let dir = format!("{prefix}/k/s0/../lib");
        let search = format!("{dir}:{prefix}/abs");
        let by_path = |name: &str| format!("{dir}/{name}");
        // Each is missing, so that the test needs none of the host.
        for loader in BOTH_LOADERS.map(|loader| format!("/no{loader}")) {
            let run = |needed: &[&str], search: &str| {
                let mut infos: HashMap<_, _> = [&lib, &other]
                    .map(|lib| (lib.clone(), elf(&[], &[], &[], None)))
                    .into();
                infos.insert(exe.clone(), elf(needed, &[], &[search], Some(&loader)));
                LOOKUPS.set(0);
                let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos });
                (LOOKUPS.get(), res.unwrap())
            };
            let names = ["libno.so", "libl.so", "liby.so", "libx.so"];
            let paths = names.map(by_path);
            let in_abs = prefix.is_empty();
            for (needed, finds_y) in [(names, in_abs), (paths.each_ref().map(|p| &**p), false)] {
                // `libl.so`, one link too far, has no part in the retry.
                let finds_x = |(_, res): &(_, Resolution)| res.libs.iter().any(|at| at.path == lib);
                let (_, res) = retried(|| run(&needed, &search), finds_x);
                let found: Vec<_> = res.libs.iter().map(|lib| &lib.path).collect();
                let expected = if finds_y {
                    vec![&other, &lib]
                } else {
                    vec![&lib]
                };
                assert_eq!(found, expected, "{loader} {prefix} {needed:?}");
                for (i, name) in needed.iter().enumerate() {
                    let missing = i < 2 || (i == 2 && !finds_y);
                    let told = res.missing.iter().any(|m| m == name);
                    assert_eq!(told, missing, "{loader} {prefix} {name}");
                }
            }

            let many: Vec<String> = (0..50).map(|i| format!("libm{i}.so")).collect();
            let needed: Vec<&str> = many.iter().map(String::as_str).collect();
            let few = |lookups: &usize| *lookups < 20;
            let more = retried(|| run(&needed, &search).0 - run(&needed, "/no").0, few);
            assert!(more < 20, "{loader} {prefix}: {more}");
            let many: Vec<String> = many.iter().map(|name| by_path(name)).collect();
            let needed: Vec<&str> = many.iter().map(String::as_str).collect();
            let all = retried(|| run(&needed, "/no").0, few);
            assert!(all < 20, "{loader} {prefix}: {all}");
        }
    }
}

#[test]
fn a_folder_with_many_entries_is_walked_once() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let (first, last) = (base.join("real/d20/libx.so"), base.join("real/d30/liby.so"));
    let (linked, exe) = (base.join("else/libown.so"), base.join("exe"));
    for file in [&first, &last, &linked, &exe, &base.join("real/file")] {
        touch(file);
    }
    for i in 0..40 {
        std::fs::create_dir_all(base.join(format!("real/d{i}"))).unwrap();
    }
    symlink("../else", base.join("real/link")).unwrap();
    symlink("real", base.join("to")).unwrap();
    for (root, prefix) in [(Path::new("/"), base.to_str().unwrap()), (&base, "")] {
        // `gone` holds nothing, and `d25` twice is one directory.
        let names = (0..40).map(|i| format!("to/d{i}"));
        let others = ["to/file", "to/link", "to/d25"].map(str::to_owned);
        let gone = (0..40).map(|i| format!("gone/d{i}"));
        let entries: Vec<_> = names.chain(others).chain(gone).collect();
        let entries = entries.iter().map(|entry| format!("{prefix}/{entry}"));
        let search = entries.collect::<Vec<_>>().join(":");
        for loader in BOTH_LOADERS.map(|loader| format!("/no{loader}")) {
            let run = |search: &str| {
                let libs =
                    [&first, &last, &linked].map(|lib| (lib.clone(), elf(&[], &[], &[], None)));
                let mut infos = HashMap::from(libs);
                let needed = ["libx.so", "libno.so", "liby.so", "libown.so"];
                infos.insert(exe.clone(), elf(&needed, &[], &[search], Some(&loader)));
                LOOKUPS.set(0);
                let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos });
                (LOOKUPS.get(), res.unwrap())
            };
            let (all, res) = run(&search);
            let mut found: Vec<_> = res.libs.iter().map(|lib| &lib.path).collect();
            found.sort();
            assert_eq!(found, [&linked, &first, &last], "{loader} {prefix}");
            assert!(res.missing.iter().any(|name| name == "libno.so"));
            assert!(all < 55, "{loader} {prefix}: {all}");
        }
    }
    // Only a look-up by the path as written tells what a folder that cannot be searched holds.
    let shut = base.join("shut");
    std::fs::create_dir_all(shut.join("d")).unwrap();
    std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut folders = Folders::default();
    let told = (0..20).map(|_| folders.dir(Path::new("/"), &shut.join("d")));
    let told: Vec<_> = told.collect();
    let is_root = shut.join("d").exists();
    std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(is_root || told.iter().all(|at| matches!(at, RealDir::Unsure)));
}

#[test]
fn a_default_directory_behind_links_is_searched_as_its_path_says() {
    use std::os::unix::fs::symlink;
    for (links, found) in [(38, true), (40, false)] {
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        let (lib, exe) = (base.join("far/libx.so"), base.join("exe"));
        for file in [&lib, &exe] {
            touch(file);
        }
        for i in 0..links {
            symlink(format!("s{}", i + 1), base.join(format!("s{i}"))).unwrap();
        }
        symlink("far", base.join(format!("s{links}"))).unwrap();
        symlink("s0", base.join("lib")).unwrap();
        let run = |needed: &[&str]| {
            let mut infos = HashMap::from([(lib.clone(), elf(&[], &[], &[], None))]);
            infos.insert(
                exe.clone(),
                elf(needed, &[], &[], Some("/no/ld-linux-x86-64.so.2")),
            );
            LOOKUPS.set(0);
            let res = resolve_with(&exe, &Sysroot::new(&base), &[], &MapSource { infos });
            (LOOKUPS.get(), res.unwrap())
        };
        let res = run(&["libx.so"]).1;
        assert_eq!(!res.libs.is_empty(), found, "{links}: {:?}", res.missing);
        let many: Vec<String> = (0..50).map(|i| format!("libm{i}.so")).collect();
        let needed: Vec<&str> = many.iter().map(String::as_str).collect();
        let (all, res) = run(&needed);
        assert!(needed
            .iter()
            .all(|name| res.missing.iter().any(|m| m == name)));
        assert!(all < 40, "{links}: {all}");
    }
}

// The text of a link in `/proc` can name another directory than the link leads to.
#[test]
fn a_link_whose_text_is_not_its_target_gives_no_real_directory() {
    use std::os::fd::AsRawFd;
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let host = Path::new("/");
    let real = |dir: &Path| walk_real(host, dir, &mut Way::default(), &mut 0);
    std::fs::create_dir(base.join("a")).unwrap();
    let held = std::fs::File::open(base.join("a")).unwrap();
    let at = PathBuf::from(format!("/proc/self/fd/{}", held.as_raw_fd()));
    optional!(
        real(&at),
        "statx tells no mount ID here, or /proc is not mounted"
    );
    std::fs::remove_dir(base.join("a")).unwrap();
    std::fs::create_dir(base.join("a (deleted)")).unwrap();
    assert!(at.is_dir());
    assert_eq!(real(&at), None);
}

#[test]
fn a_missing_name_with_a_slash_is_looked_up_once() {
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let (exe, lib) = (root.join("exe"), root.join("d/libx.so"));
    touch(&exe);
    touch(&lib);
    let run = |names: &[&str]| {
        // The RUNPATH hides the RPATH, so a miss looks there for a hint, but not for such a name.
        let infos = HashMap::from([
            (exe.clone(), elf(&["/d/libx.so"], &["/d"], &[], None)),
            (lib.clone(), elf(names, &[], &["/d"], None)),
        ]);
        LOOKUPS.set(0);
        let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
        (LOOKUPS.get(), res.missing)
    };
    let (before, _) = run(&[]);
    let names = ["/no/b.so", "/no/a.so", "/no/b.so"];
    let (after, missing) = run(&names);
    // One for the first name and one for the folder, which does not exist and answers for the others.
    assert_eq!(after - before, 2);
    // Each name once, in the order of the walk.
    assert_eq!(missing, names[..2]);
}

// Two texts of one folder are equal as a `Path`, but the kernel takes no text over PATH_MAX. So the long
// one must not say that the folder is missing.
#[test]
fn a_folder_with_too_long_a_text_is_not_a_missing_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = canonical(tmp.path());
    let (exe, lib) = (dir.join("exe"), dir.join("d/libx.so"));
    touch(&exe);
    touch(&lib);
    let long = format!("$ORIGIN{}/d/b.so", "/.".repeat(PATH_MAX / 2));
    let names = ["$ORIGIN/d/a.so", &long, "$ORIGIN/d/libx.so"];
    let infos = HashMap::from([
        (exe.clone(), elf(&names, &[], &[], None)),
        (lib, elf(&[], &[], &[], None)),
    ]);
    let res = resolve_with(&exe, &Sysroot::new("/"), &[], &MapSource { infos }).unwrap();
    assert_eq!(res.missing, names[..2]);
}

// A directory after the one with the library can be on a mount that does not answer. So a search looks
// at none of them, and a later name goes on where the last search ended.
#[test]
fn a_search_looks_no_further_than_the_directory_with_the_library() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = canonical(tmp.path());
    let exe = dir.join("exe");
    let libs = [dir.join("a/liba.so"), dir.join("b/libb.so")];
    for file in libs.iter().chain([&exe]) {
        touch(file);
    }
    let search = (0..100).fold("$ORIGIN/a:$ORIGIN/b".to_owned(), |list, i| {
        list + &format!(":$ORIGIN/no{i}/x")
    });
    let run = |needed: &[&str], search: &str, runpath: bool| {
        let lists = [search];
        let (rpaths, runpaths): (&[&str], &[&str]) = if runpath {
            (&[], &lists)
        } else {
            (&lists, &[])
        };
        let mut infos = HashMap::from(libs.clone().map(|lib| (lib, elf(&[], &[], &[], None))));
        infos.insert(exe.clone(), elf(needed, rpaths, runpaths, None));
        LOOKUPS.set(0);
        let res = resolve_with(&exe, &Sysroot::new("/"), &[], &MapSource { infos }).unwrap();
        (LOOKUPS.get(), res.missing.len())
    };
    for runpath in [false, true] {
        for needed in [&["liba.so"][..], &["liba.so", "libb.so"]] {
            let short = run(needed, "$ORIGIN/a:$ORIGIN/b", runpath);
            assert_eq!(run(needed, &search, runpath), short, "{needed:?}");
            assert_eq!(short.1, 0);
        }
        // The rest counts for a name that no directory has.
        assert!(run(&["liba.so", "libno.so"], &search, runpath).0 > 100);
        // The first name does not look at the second directory.
        let one = run(&["liba.so"], &search, runpath).0;
        assert_eq!(run(&["liba.so"], "$ORIGIN/a", runpath).0, one);
    }
}

// A directory can be on the search path under several names. A search uses the first one, and the
// notes and hints still tell what the others do.
#[test]
fn a_second_path_of_a_directory_keeps_its_effect() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = canonical(tmp.path());
    let (exe, lib) = (dir.join("exe"), dir.join("lib/libfoo.so.1"));
    let level = dir.join("lib/glibc-hwcaps/x86-64-v3/libbar.so.1");
    for file in [&exe, &lib, &level] {
        touch(file);
    }
    let run = |search: &str| {
        let infos = HashMap::from([
            (
                exe.clone(),
                elf(&["libfoo.so.1", "libbar.so.1"], &[], &[search], None),
            ),
            (lib.clone(), elf(&[], &[], &[], None)),
            (level.clone(), elf(&[], &[], &[], None)),
        ]);
        resolve_with(&exe, &Sysroot::new("/"), &[], &MapSource { infos }).unwrap()
    };
    let hints = |res: &Resolution| {
        let hints = res.hints.iter();
        let copies = hints.filter(|h| h.contains("only as a copy built for"));
        copies.count()
    };
    let gaps = |res: &Resolution| {
        let notes = res.notes.iter();
        notes
            .filter(|n| n.contains("ld.so does not search"))
            .count()
    };
    // ld.so reads `lib` against the working directory, and it does search `$ORIGIN/lib`.
    assert_eq!(gaps(&run("lib")), 1);
    let both = run("lib:$ORIGIN/lib");
    assert_eq!((gaps(&both), both.libs.len(), hints(&both)), (0, 1, 1));
    // One hint for the directory, however many paths lead to it.
    assert_eq!(hints(&run("$ORIGIN/lib:$ORIGIN/lib/../lib")), 1);
    // A name makes the first path too long for the kernel, and not the second.
    let pad = PATH_MAX - 5 - dir.join("lib").as_os_str().len();
    let long = format!("$ORIGIN{}/lib", "/.".repeat(pad / 2));
    let res = run(&format!("{long}:$ORIGIN/lib"));
    assert_eq!(res.edges[0].searched, Some(lib.clone()));
}

// Each library outside the root searches the folder of the next one. So the walk trusts one folder after
// the other, and does not start again for each.
#[test]
fn a_chain_of_folders_outside_the_root_takes_two_rounds() {
    const FOLDERS: usize = 30;
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let (root, exe) = (base.join("root"), base.join("work/exe"));
    let real = root.join("opt/libs.so");
    let name = |i: usize| format!("libx{i}.so");
    let at = |i: usize| base.join(format!("f{i}")).join(name(i));
    for file in (0..FOLDERS).map(at).chain([exe.clone(), real.clone()]) {
        touch(&file);
    }
    std::os::unix::fs::symlink(&real, base.join("work/libs.so")).unwrap();
    let needs: Vec<String> = (0..FOLDERS).map(name).collect();
    let needs: Vec<&str> = needs.iter().map(String::as_str).collect();
    let folders: Vec<_> = (0..FOLDERS).map(|i| format!("$ORIGIN/../f{i}")).collect();
    let mut infos = HashMap::from([
        (
            exe.clone(),
            elf(&["libs.so"], &[], &["$ORIGIN:$ORIGIN/../f0"], None),
        ),
        (real, elf(&needs, &[], &[&folders.join(":")], None)),
    ]);
    for i in 0..FOLDERS {
        let next = format!("$ORIGIN/../f{}", i + 1);
        infos.insert(at(i), elf(&[], &[], &[&next], None));
    }
    ROUNDS.set(0);
    let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
    assert_eq!((res.missing.len(), res.libs.len()), (0, FOLDERS + 1));
    assert_eq!(res.hints, Vec::<String>::new());
    assert_eq!(ROUNDS.get(), 2);
}

// The same hint for a root on disk and for that of an image.
#[test]
fn a_hint_about_a_file_outside_the_root_names_the_image() {
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let (root, exe) = (base.join("root"), base.join("work/exe"));
    let (real, host) = (root.join("opt/libs.so"), base.join("host/libh.so"));
    for file in [&exe, &real, &host] {
        touch(file);
    }
    std::os::unix::fs::symlink(&real, base.join("work/libs.so")).unwrap();
    let hint = || {
        let infos = HashMap::from([
            (exe.clone(), elf(&["libs.so"], &[], &["$ORIGIN"], None)),
            (
                real.clone(),
                elf(&["libh.so"], &[], &["$ORIGIN/../host"], None),
            ),
            (host.clone(), elf(&[], &[], &[], None)),
        ]);
        let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
        assert_eq!(res.hints.len(), 1);
        res.hints[0].to_string()
    };
    let lib = real.display().to_string();
    let plain = hint();
    assert!(
        plain.contains("outside the --sysroot root. A library"),
        "{plain}"
    );
    assert!(
        plain.ends_with(&format!("in the root that {lib} searches.")),
        "{plain}"
    );
    let _held = hold_root(&root, Some("debian@sha256:0"));
    let named = plain
        .replacen(&lib, "/opt/libs.so in --sysroot-image debian@sha256:0", 1)
        .replace(&lib, "/opt/libs.so in that image")
        .replace("the --sysroot root", "the --sysroot-image root");
    let unpack =
        " To change or add a file of an image, unpack it once and name that root with --sysroot";
    assert_eq!(hint(), named + unpack);
}

// A crafted root can name any number of files outside it.
#[test]
fn a_walk_warns_of_a_few_refused_files_only() {
    const FILES: usize = PASSED_SHOWN + 3;
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let (root, exe) = (base.join("root"), base.join("work/exe"));
    let lib = root.join("opt/libs.so");
    let names: Vec<String> = (0..FILES).map(|i| format!("libx{i}.so")).collect();
    let needs: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut infos = HashMap::from([
        (exe.clone(), elf(&["libs.so"], &[], &["$ORIGIN"], None)),
        (lib.clone(), elf(&needs, &[], &["$ORIGIN/../f"], None)),
    ]);
    for name in &names {
        infos.insert(base.join("f").join(name), elf(&[], &[], &[], None));
        infos.insert(root.join("usr/lib").join(name), elf(&[], &[], &[], None));
    }
    for file in infos.keys() {
        touch(file);
    }
    std::os::unix::fs::symlink(&lib, base.join("work/libs.so")).unwrap();
    let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
    let (last, shown) = res.arch_warnings.split_last().unwrap();
    assert_eq!((res.missing.len(), shown.len()), (0, PASSED_SHOWN));
    assert!(shown.iter().all(|w| w.contains(" instead. ")), "{shown:?}");
    assert!(last.contains("more than 16 libraries"), "{last}");
}

// As above, but each file has a copy in the root, which the walk takes until it trusts the folder. The
// files outside open the next folder, their copies do not.
#[test]
fn a_chain_of_files_with_copies_in_the_root_takes_two_rounds() {
    const FOLDERS: usize = 30;
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let (root, exe) = (base.join("root"), base.join("work/exe"));
    let lib = |i: usize| root.join(format!("opt/libs{i}.so"));
    let outside = |i: usize| base.join(format!("f{i}/libx{i}.so"));
    let copy = |i: usize| root.join(format!("usr/lib/libx{i}.so"));
    let mut infos = HashMap::new();
    let needs: Vec<String> = (0..FOLDERS).map(|i| format!("libs{i}.so")).collect();
    let needs: Vec<&str> = needs.iter().map(String::as_str).collect();
    infos.insert(
        exe.clone(),
        elf(&needs, &[], &["$ORIGIN:$ORIGIN/../f0"], None),
    );
    for i in 0..FOLDERS {
        let (needed, own) = (format!("libx{i}.so"), format!("$ORIGIN/../f{i}"));
        let next = format!("$ORIGIN/../f{}", i + 1);
        infos.insert(lib(i), elf(&[&needed], &[], &[&own], None));
        infos.insert(outside(i), elf(&[], &[], &[&next], None));
        infos.insert(copy(i), elf(&[], &[], &[], None));
    }
    for file in infos.keys() {
        touch(file);
    }
    for i in 0..FOLDERS {
        let link = base.join(format!("work/libs{i}.so"));
        std::os::unix::fs::symlink(lib(i), link).unwrap();
    }
    ROUNDS.set(0);
    let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
    let libs: HashSet<_> = res.libs.iter().map(|lib| lib.path.clone()).collect();
    let expected = (0..FOLDERS).flat_map(|i| [lib(i), outside(i)]).collect();
    assert_eq!(libs, expected);
    assert_eq!(ROUNDS.get(), 2);
}

// Here each round takes a copy in the root that hides the next folder, so it opens only one more. Each
// round after the second one must still search again for a file that it refused.
#[test]
fn a_chain_that_opens_one_folder_a_round_ends_with_each_file_outside() {
    const LEVELS: usize = 6;
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let (root, exe) = (base.join("root"), base.join("work/exe"));
    let (mut infos, mut needs, mut expected) = (HashMap::new(), Vec::new(), HashSet::new());
    for i in 1..=LEVELS {
        let name = |lib: &str| format!("lib{lib}{i}.so");
        let mut add = |file: PathBuf, needed: &[&str], search: &str, taken| {
            infos.insert(file.clone(), elf(needed, &[], &[search], None));
            if taken {
                expected.insert(file);
            }
        };
        let (first, hidden, opener, top, middle) =
            (name("a"), name("x"), name("q"), name("y"), name("z"));
        let own = format!("$ORIGIN/../f{i}:/opt/shadow");
        add(root.join("opt/lib").join(&first), &[&hidden], &own, true);
        add(base.join(format!("f{i}")).join(&hidden), &[], "/none", true);
        add(
            root.join("opt/shadow").join(&hidden),
            &[&opener],
            "/opt/shadow",
            false,
        );
        add(root.join("opt/shadow").join(&opener), &[], "/none", false);
        let next = format!("$ORIGIN/../f{}", i + 1);
        add(base.join(format!("q{i}")).join(&opener), &[], &next, true);
        let beside = format!("$ORIGIN/../q{i}");
        add(base.join("work").join(&middle), &[&opener], &beside, true);
        add(base.join("work").join(&top), &[&middle], "$ORIGIN", true);
        needs.extend([first, top]);
    }
    let needs: Vec<&str> = needs.iter().map(String::as_str).collect();
    let search = "$ORIGIN:$ORIGIN/../f1";
    infos.insert(exe.clone(), elf(&needs, &[], &[search], None));
    for file in infos.keys() {
        touch(file);
    }
    for i in 1..=LEVELS {
        let name = format!("liba{i}.so");
        let link = base.join("work").join(&name);
        std::os::unix::fs::symlink(root.join("opt/lib").join(name), link).unwrap();
    }
    ROUNDS.set(0);
    RETRIES_MAX.set(1000);
    let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
    let libs: HashSet<_> = res.libs.iter().map(|lib| lib.path.clone()).collect();
    assert_eq!(libs, expected);
    assert_eq!(res.arch_warnings, Vec::<String>::new());
    assert!(ROUNDS.get() > 3);
}

// The kernel follows no `..` after a file, so ld.so finds nothing there. Up to 2.7.6 the walk did, so it
// falls back on that where the program could not pack otherwise.
#[test]
fn a_sysroot_entry_through_a_file_counts_only_if_nothing_else_does() {
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let at = |path: &str| root.join(path);
    let exe = at("bin/exe");
    let run = |entry: &str, files: &[(&str, &[&str])]| {
        let _ = std::fs::remove_dir_all(at("opt"));
        let _ = std::fs::remove_dir_all(at("usr"));
        let mut infos = HashMap::from([(exe.clone(), elf(&["libv.so.1"], &[], &[entry], None))]);
        for (file, needed) in files {
            infos.insert(at(file), elf(needed, &[], &[], None));
        }
        for file in infos.keys() {
            touch(file);
        }
        std::os::unix::fs::symlink("libv.so.1", at("opt/liblink.so")).unwrap();
        let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
        let libs: Vec<_> = res.libs.iter().map(|lib| lib.path.clone()).collect();
        (libs, res.arch_warnings, res.missing.len())
    };
    let (opt, usr) = ("opt/libv.so.1", "usr/lib/libv.so.1");
    for entry in ["/opt/libv.so.1/..", "$ORIGIN/../opt/liblink.so/.."] {
        let both = run(entry, &[(opt, &[]), (usr, &[])]);
        assert_eq!(both, (vec![at(usr)], vec![], 0), "{entry}");
        let gone: (&str, &[&str]) = (usr, &["libgone.so.1"]);
        // No other copy, or one that cannot load.
        for files in [&[(opt, &[][..])][..], &[(opt, &[]), gone]] {
            let (libs, warnings, missing) = run(entry, files);
            assert_eq!((libs, missing), (vec![at(opt)], 0), "{entry}");
            let told = "ld.so does not search this entry, because it goes on with `..` from a file";
            assert_eq!(warnings.len(), 1, "{warnings:?}");
            assert!(warnings[0].contains(told), "{warnings:?}");
        }
    }
    // The next entry goes through no file.
    let next = run("/opt/libv.so.1/..:/opt", &[(opt, &[]), (usr, &[])]);
    assert_eq!(next, (vec![at(opt)], vec![], 0));
    // A `..` after a directory is as before.
    let plain = run("/opt/../opt", &[(opt, &[]), (usr, &[])]);
    assert_eq!(plain, (vec![at(opt)], vec![], 0));
}

// The image's ld.so finds a file in a directory whose name holds a `:` only through the cache, which
// lists no such name.
#[test]
fn a_refused_file_that_ldconfig_does_not_cache_gives_no_warning() {
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let (root, exe) = (base.join("root"), base.join("work/exe"));
    let lib = root.join("opt/libs.so");
    for (name, warnings) in [("libp.so", 1), ("plug.so", 0)] {
        let infos = HashMap::from([
            (exe.clone(), elf(&["libs.so"], &[], &["$ORIGIN"], None)),
            (lib.clone(), elf(&[name], &[], &["$ORIGIN/../f:x"], None)),
            (base.join("f:x").join(name), elf(&[], &[], &[], None)),
            (root.join("usr/lib").join(name), elf(&[], &[], &[], None)),
        ]);
        for file in infos.keys() {
            touch(file);
        }
        let _ = std::os::unix::fs::symlink(&lib, base.join("work/libs.so"));
        let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
        assert_eq!(res.arch_warnings.len(), warnings, "{:?}", res.arch_warnings);
        assert_eq!((res.missing.len(), res.libs.len()), (0, 2));
    }
}

// A lookup in a directory that ignores case finds a file whose listed name differs in case. A search
// after many others must find the same one.
#[test]
fn a_directory_that_ignores_case_gives_the_same_library_after_many_lookups() {
    for exists in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        let exe = base.join("exe");
        let misses: Vec<String> = (0..LOOKUPS_MAX).map(|i| format!("libno{i}.so")).collect();
        let mut needs: Vec<&str> = misses.iter().map(String::as_str).collect();
        needs.push("libcase.so");
        let search = "$ORIGIN/a:$ORIGIN/b";
        let mut infos = HashMap::from([(exe.clone(), elf(&needs, &[], &[search], None))]);
        for dir in ["a", "b"] {
            infos.insert(base.join(dir).join("libcase.so"), elf(&[], &[], &[], None));
        }
        for file in infos.keys() {
            touch(file);
        }
        if exists {
            // The probe finds this name too, and here the list has both.
            touch(&base.join("a/LIBCASE.SO"));
        }
        OTHER_CASE.set(!exists);
        let res = resolve_with(&exe, &Sysroot::new("/"), &[], &MapSource { infos }).unwrap();
        OTHER_CASE.set(false);
        let found = res.edges.last().unwrap();
        assert_eq!(found.to, Some(base.join("a/libcase.so")), "{exists}");
    }
}

#[test]
fn a_directory_is_listed_only_if_a_lookup_can_find_no_other_name() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let hasher = RandomState::new();
    let names = |other_case| {
        OTHER_CASE.set(other_case);
        let names = names_of(&hasher, &fs::File::open(dir).unwrap()).ok();
        OTHER_CASE.set(false);
        names.map(|names| names.len())
    };
    optional!(
        names(false),
        "the temporary directory is on another file system"
    );
    // `.` and `..` only.
    assert_eq!(names(false), Some(2));
    // No name tells whether case counts.
    touch(&dir.join("1.2"));
    touch(&dir.join("\u{e9}"));
    assert_eq!(names(false), None);
    touch(&dir.join("lib.so"));
    assert_eq!((names(false), names(true)), (Some(5), None));
    touch(&dir.join("LIB.SO"));
    assert_eq!(names(false), Some(6));
    // /proc shows not all that a lookup finds.
    assert!(names_of(&hasher, &fs::File::open("/proc").unwrap()).is_err());
}

// After many lookups, a search reads the names in its directories in place of each path.
#[test]
fn a_listed_search_path_finds_what_each_lookup_finds() {
    const DIRS: usize = 60;
    let tmp = tempfile::tempdir().unwrap();
    for sysroot in ["", "root"] {
        let base = canonical(tmp.path()).join(sysroot);
        let exe = base.join("exe");
        let dir = |i: usize| base.join(format!("d{i}"));
        let mut infos = HashMap::new();
        let names: Vec<String> = (0..300).map(|i| format!("lib{i}.so")).collect();
        for (i, name) in names.iter().enumerate() {
            // Two copies, and the first one is of another arch for some.
            let (first, second) = (i % DIRS, (i * 7 + 1) % DIRS);
            infos.insert(dir(second).join(name), elf(&[], &[], &[], None));
            let mut other = elf(&[], &[], &[], None);
            if i % 5 == 0 {
                other.machine = goblin::elf::header::EM_386;
            }
            infos.insert(dir(first).join(name), other);
        }
        let entries: Vec<_> = (0..DIRS).map(|i| format!("$ORIGIN/d{i}")).collect();
        for file in infos.keys().chain([&exe]) {
            touch(file);
        }
        let mut found = |needs: &[&str]| {
            infos.insert(exe.clone(), elf(needs, &[], &[&entries.join(":")], None));
            let root = if sysroot.is_empty() {
                Path::new("/")
            } else {
                &base
            };
            let source = MapSource {
                infos: infos.clone(),
            };
            let res = resolve_with(&exe, &Sysroot::new(root), &[], &source).unwrap();
            res.edges
                .into_iter()
                .map(|edge| (edge.soname, edge.to, edge.searched))
                .collect::<Vec<_>>()
        };
        let needs: Vec<&str> = names.iter().map(String::as_str).collect();
        // Enough names that do not exist to pass the limit first.
        let misses: Vec<String> = (0..LOOKUPS_MAX / DIRS + 2)
            .map(|i| format!("libno{i}.so"))
            .collect();
        let many: Vec<&str> = misses
            .iter()
            .map(String::as_str)
            .chain(needs.clone())
            .collect();
        let mut listed = found(&many);
        listed.retain(|(name, ..)| !name.starts_with("libno"));
        let each: Vec<_> = needs.iter().flat_map(|name| found(&[name])).collect();
        assert_eq!(each.len(), 300);
        assert_eq!(listed, each);
    }
}

// The CPU-copy fixture: `a/x86_64` ships `libfoo.so.1`, and `a/haswell` links to `cpu`.
fn cpu_copy_swapped(
    haswell: &str,
    at: Option<&'static str>,
    ours: ElfInfo,
    host: ElfInfo,
) -> Resolution {
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let (root, host_dir) = (base.join("root"), base.join("host"));
    let exe = root.join("a/exe");
    let shipped = root.join("a/x86_64/libfoo.so.1");
    for f in [&exe, &shipped, &root.join("cpu/libfoo.so.1")] {
        touch(f);
    }
    touch(&host_dir.join("libfoo.so.1"));
    std::os::unix::fs::symlink(haswell, root.join("a/haswell")).unwrap();
    let infos = [
        (
            exe.clone(),
            elf(&["libfoo.so.1"], &[], &["$ORIGIN/$PLATFORM"], None),
        ),
        (shipped, ours),
        (root.join("cpu/libfoo.so.1"), elf(&[], &[], &[], None)),
        (host_dir.join("libfoo.so.1"), host),
    ];
    let swap = at.map(|at| (at, root.join("a/x86_64"), host_dir));
    resolve_swapped(&exe, &root, &infos, swap)
}

// TASK-563. The CPU note's cache check reads the shipped copy inside the root, never the
// host's copy behind a directory swapped after the walk.
#[test]
fn the_cpu_notes_cache_check_reads_no_host_copy_after_a_swap() {
    let mut other = elf(&[], &[], &[], None);
    other.soname = Some("libother.so.1".into());
    let plain = || elf(&[], &[], &[], None);
    let res = cpu_copy_swapped("../../cpu", Some("cache_miss"), plain(), other);
    let [note] = &res.notes[..] else {
        panic!("one note: {:?}", res.notes);
    };
    assert!(
        note.contains("loads the shipped copy on every CPU"),
        "{note}"
    );
}

// TASK-563. A `$PLATFORM` copy that is the shipped file inside the root is no CPU copy,
// though through the host its link names another place.
#[test]
fn a_cpu_entry_that_is_the_shipped_file_in_the_root_has_no_note() {
    let plain = || elf(&[], &[], &[], None);
    let res = cpu_copy_swapped("../../a/x86_64", None, plain(), plain());
    assert!(res.notes.is_empty(), "{:?}", res.notes);
    let res = cpu_copy_swapped("../../cpu", None, plain(), plain());
    assert_eq!(res.notes.len(), 1, "{:?}", res.notes);
}

// TASK-563: a source that swaps `dir` in the root for a link to `link` right before its
// `read_in` of `target`, after `locate` walked the path in the root.
pub(super) struct SwapBeforeReadIn {
    pub(super) target: PathBuf,
    pub(super) dir: PathBuf,
    pub(super) link: PathBuf,
}

impl LinkInfoSource for SwapBeforeReadIn {
    fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
        GoblinSource.read(path)
    }

    fn read_in(&self, root: &Path, path: &Path) -> Result<Option<ElfInfo>> {
        if path == self.target && !self.dir.is_symlink() {
            swap_dir(&self.dir, &self.link);
        }
        GoblinSource.read_in(root, path)
    }
}

// TASK-563. The binary is read inside the root, also when its directory is swapped for a
// host link after `locate` found it.
#[test]
fn a_binary_dir_swapped_for_a_host_link_after_locate_reads_no_host_byte() {
    with_both_opens(|how| {
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        let (root, host) = (base.join("root"), base.join("host"));
        let exe = std::env::current_exe().unwrap();
        for dir in [root.join("app"), host.clone()] {
            fs::create_dir_all(&dir).unwrap();
            fs::copy(&exe, dir.join("exe")).unwrap();
        }
        let src = SwapBeforeReadIn {
            target: root.join("app/exe"),
            dir: root.join("app"),
            link: host,
        };
        let res = resolve_with(&root.join("app/exe"), &Sysroot::new(&root), &[], &src);
        assert_not_found(&res.expect_err(how));
    });
}

// TASK-589. `graph` and `pack` locate a `--sysroot` binary before they resolve it, and the
// walk locates it again, so a caller that skipped that step still cannot name a host file
// through a link that climbs out of the root. Inside the root, `d/exe` is `<root>/host/exe`,
// which is not there.
#[test]
fn a_binary_behind_a_climbing_link_is_not_located_on_the_host() {
    with_both_opens(|how| {
        let (_tmp, root, host) = climbing_root();
        fs::copy(std::env::current_exe().unwrap(), host.join("exe")).unwrap();
        let err = resolve_with(
            &root.join("d/exe"),
            &Sysroot::new(&root),
            &[],
            &GoblinSource,
        )
        .expect_err(how);
        assert!(
            err.to_string().contains("not in the --sysroot root"),
            "{how}: {err:#}"
        );
    });
}

// TASK-563. A CPU copy is compared with the shipped library as the root sees it. Through a
// link that climbs out of the root, the host would see one file where the root has two.
#[test]
fn a_cpu_copy_is_compared_with_the_library_as_the_root_sees_it() {
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let root = base.join("root");
    let exe = root.join("a/exe");
    touch(&exe);
    let haswell = root.join("a/haswell/libfoo.so.1");
    touch(&haswell);
    // Inside the root, `..` stops at the root: the shipped copy is `<root>/root/a/...`.
    touch(&root.join("root/a/haswell/libfoo.so.1"));
    fs::create_dir_all(root.join("a/x86_64")).unwrap();
    std::os::unix::fs::symlink(
        "../../../root/a/haswell/libfoo.so.1",
        root.join("a/x86_64/libfoo.so.1"),
    )
    .unwrap();
    let leaf = elf(&[], &[], &[], None);
    let infos = HashMap::from([
        (
            canonical(&exe),
            elf(&["libfoo.so.1"], &[], &["$ORIGIN/$PLATFORM"], None),
        ),
        (root.join("root/a/haswell/libfoo.so.1"), leaf.clone()),
        (haswell.clone(), leaf),
    ]);
    let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
    assert!(res.missing.is_empty(), "{res:?}");
    assert_eq!(res.notes.len(), 1, "{:?}", res.notes);
    assert!(res.notes[0].contains("`haswell`"), "{:?}", res.notes);
}

// TASK-563. `lstat_in` reads an entry from its directory opened in the root: a directory
// that is a host link shows no host entry, and an entry in the root keeps its value.
#[test]
fn lstat_in_reads_the_entry_in_the_root_not_through_a_host_link() {
    use rustix::fs::FileType;
    with_both_opens(|how| {
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        let (root, host) = (base.join("root"), base.join("host"));
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::create_dir_all(&host).unwrap();
        std::os::unix::fs::symlink("/HOST SECRET", host.join("l")).unwrap();
        std::os::unix::fs::symlink(&host, root.join("swapped")).unwrap();
        std::os::unix::fs::symlink("v", root.join("etc/l")).unwrap();
        std::os::unix::fs::symlink("top", root.join("l")).unwrap();
        std::os::unix::fs::symlink("etc", root.join("alias")).unwrap();
        fs::write(root.join("etc/f"), b"").unwrap();
        let err = lstat_in(&root, &root.join("swapped/l")).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound, "{how}");
        let link = (FileType::Symlink, Some(PathBuf::from("v")));
        assert_eq!(lstat_in(&root, &root.join("etc/l")).unwrap(), link, "{how}");
        // A directory link in the root is followed there.
        assert_eq!(
            lstat_in(&root, &root.join("alias/l")).unwrap(),
            link,
            "{how}"
        );
        let err = lstat_in(&root, &root.join("etc/f/x")).unwrap_err();
        assert_eq!(
            err.raw_os_error(),
            Some(rustix::io::Errno::NOTDIR.raw_os_error()),
            "{how}"
        );
        let top = (FileType::Symlink, Some(PathBuf::from("top")));
        assert_eq!(lstat_in(&root, &root.join("l")).unwrap(), top, "{how}");
        let file = (FileType::RegularFile, None);
        assert_eq!(lstat_in(&root, &root.join("etc/f")).unwrap(), file, "{how}");
        // The root, and a path in it that ends in `..`, are directories with no value.
        let dir = (FileType::Directory, None);
        assert_eq!(lstat_in(&root, &root).unwrap(), dir, "{how}");
        assert_eq!(lstat_in(&root, &root.join("etc/..")).unwrap(), dir, "{how}");
        let err = lstat_in(&root, &root.join("swapped/..")).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound, "{how}");
        // A relative root is refused for an entry at its top, the root itself, and a path
        // outside it, each of which skips the open in the root.
        for path in ["root/l", "root", "elsewhere"] {
            let err = lstat_in(Path::new("root"), Path::new(path)).unwrap_err();
            assert!(
                err.to_string().contains("is not an absolute path"),
                "{how} {path}: {err}"
            );
        }
        // Outside the root, the host's own entry.
        let host_link = (FileType::Symlink, Some(PathBuf::from("/HOST SECRET")));
        assert_eq!(
            lstat_in(&root, &host.join("l")).unwrap(),
            host_link,
            "{how}"
        );
    });
}

// Only for that root. An error can be printed after the hold, or while another root is held.
#[test]
fn a_message_names_the_image_of_a_held_root() {
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let hint = || format!("{:?}", build_include_hint("lib/x.so", &root));
    assert!(
        hint().contains("path in the --sysroot root instead"),
        "{}",
        hint()
    );
    let held = hold_root(&root, Some("debian@sha256:0"));
    assert_eq!(root_option(&root), "--sysroot-image debian@sha256:0");
    assert_eq!(root_option(Path::new("/srv/r")), "--sysroot /srv/r");
    assert!(
        hint().contains("path in the --sysroot-image root instead"),
        "{}",
        hint()
    );
    assert!(not_in_root(&root).starts_with("it is not in the --sysroot-image root, "));
    assert!(not_in_root(Path::new("/srv/r")).starts_with("it is not in the --sysroot root, "));
    let (lib, odd) = (root.join("lib/x.so"), root.join("a\nb"));
    let named = "/lib/x.so in --sysroot-image debian@sha256:0";
    for _ in ["held", "another held"] {
        assert_eq!(printable(&lib), named);
        let _other = hold_root(Path::new("/"), None);
    }
    drop(held);
    assert_eq!(printable(&lib), named);
    assert_eq!(printable(&root), "--sysroot-image debian@sha256:0");
    assert_eq!(
        printable_all([Path::new("/lib/x.so"), &odd, &lib, &root]),
        [
            "/lib/x.so",
            "/a\\nb in --sysroot-image debian@sha256:0",
            "/lib/x.so in that image",
            "that image"
        ]
    );
    assert_eq!(
        with_image_paths(format!("found {} (no)", lib.display())),
        "found debian@sha256:0:/lib/x.so (no)"
    );
    let advice = |path| advice_on(path, "Replace it.".into());
    assert_eq!(advice(Path::new("/lib/x.so")), "Replace it.");
    assert_eq!(
        advice(&lib),
        "Replace it. To change or add a file of an image, unpack it once and name that root with \
         --sysroot"
    );
    assert_eq!(
        UnparsableElf(lib, "not a valid ELF binary: cut.".into()).to_string(),
        "/lib/x.so in --sysroot-image debian@sha256:0 starts like an ELF and cannot be parsed \
         (truncated or corrupt): not a valid ELF binary: cut. Replace it with an intact copy: reinstall the package that owns \
         it, or rebuild it. To change or add a file of an image, unpack it once and name that root \
         with --sysroot"
    );
}

// TASK-563. While a root is held, its opens start from the held directory: a directory
// renamed in at the root's path is not read, and the path is not looked up again.
#[test]
fn a_held_root_is_opened_once_and_a_root_swapped_in_after_is_not_read() {
    use std::io::Read;
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let root = base.join("root");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("f"), b"HELD").unwrap();
    let read = |root: &Path| {
        let mut bytes = Vec::new();
        open_in(root, &root.join("f"), false)
            .unwrap()
            .read_to_end(&mut bytes)
            .unwrap();
        bytes
    };
    let opens = || ROOT_OPENS.with(std::cell::Cell::get);
    let held = hold_root(&root, None);
    fs::rename(&root, base.join("moved")).unwrap();
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("f"), b"SWAPPED").unwrap();
    let before = opens();
    assert_eq!(read(&root), b"HELD");
    assert_eq!(
        lstat_in(&root, &root.join("f")).unwrap().0,
        rustix::fs::FileType::RegularFile
    );
    assert_eq!(opens(), before, "the held root is not opened again");
    drop(held);
    assert_eq!(read(&root), b"SWAPPED");
    assert_eq!(opens(), before + 1);
}

// `Some` where openat2 answers under `root`. Without it (before Linux 5.6, or blocked by
// seccomp) the walk has nothing to be compared with. CI guarantees it, so `required!`
// fails the test there. One expression, so the skip is no missed line of its own.
fn openat2_answers(root: &Path) -> Option<()> {
    let flags = rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC;
    both_ways(root, Path::new("."), flags, drop)
        .unwrap()
        .map(drop)
}

const NO_OPENAT2: &str = "openat2 is unavailable, so the walk is not compared with it";

// What `walk_in_root` and openat2 read at `rel` under `root`, in that order. The caller
// checked `openat2_answers` first.
fn read_both_ways(root: &Path, rel: &str) -> [rustix::io::Result<Vec<u8>>; 2] {
    use rustix::fs::OFlags;
    use std::io::Read;
    let read = |fd: rustix::fd::OwnedFd| {
        let mut bytes = Vec::new();
        std::fs::File::from(fd).read_to_end(&mut bytes).unwrap();
        bytes
    };
    let flags = OFlags::RDONLY | OFlags::CLOEXEC;
    both_ways(root, Path::new(rel), flags, read)
        .unwrap()
        .expect("openat2 answered the probe")
}

#[test]
fn the_walk_in_the_root_keeps_dotdot_and_absolute_links_inside_it() {
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let root = base.join("root");
    fs::create_dir_all(root.join("a/b")).unwrap();
    required!(openat2_answers(&root), NO_OPENAT2);
    fs::write(base.join("f"), b"HOST").unwrap();
    fs::write(root.join("f"), b"ROOT").unwrap();
    let link = |at: &str, to: &str| std::os::unix::fs::symlink(to, root.join(at)).unwrap();
    link("a/up", "../../../../f");
    link("a/abs", "/f");
    link("a/b/dir", "../../..");
    link("a/host", &base.join("f").display().to_string());
    for rel in ["a/../../f", "a/up", "a/abs", "a/b/dir/f", "../f"] {
        let [walked, kernel] = read_both_ways(&root, rel);
        assert_eq!(walked.as_deref(), Ok(&b"ROOT"[..]), "{rel}");
        assert_eq!(walked, kernel, "{rel}");
    }
    // An absolute link to the host path names `root/<that path>`, which is not there.
    let [walked, kernel] = read_both_ways(&root, "a/host");
    assert_eq!(walked, Err(rustix::io::Errno::NOENT));
    assert_eq!(walked, kernel);
}

// As in the kernel, a `.` part and a trailing `/` need a directory before them, and `/`
// names the root. Found by the `walk_in_root` fuzz target.
#[test]
fn the_walk_keeps_dot_parts_and_a_trailing_slash_as_the_kernel_does() {
    use rustix::io::Errno;
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    required!(openat2_answers(&root), NO_OPENAT2);
    fs::create_dir_all(root.join("d")).unwrap();
    fs::write(root.join("d/f"), b"ROOT").unwrap();
    for (at, to) in [("slash", "d/f/"), ("dot", "d/f/."), ("dir", "d/.")] {
        std::os::unix::fs::symlink(to, root.join(at)).unwrap();
    }
    for rel in ["d/f/", "d/f/.", "slash", "dot", "d/f/..", "dir/f/"] {
        let [walked, kernel] = read_both_ways(&root, rel);
        assert_eq!(walked, Err(Errno::NOTDIR), "{rel}");
        assert_eq!(walked, kernel, "{rel}");
    }
    for rel in ["dir/f", "./d/./f", "d//f"] {
        let [walked, kernel] = read_both_ways(&root, rel);
        assert_eq!(walked.as_deref(), Ok(&b"ROOT"[..]), "{rel}");
        assert_eq!(walked, kernel, "{rel}");
    }
    // The root itself, opened both ways.
    let root_ino = std::os::unix::fs::MetadataExt::ino(&fs::metadata(&root).unwrap());
    for rel in [".", "/", "d/.."] {
        let [walked, kernel] = open_both_ways(&root, Path::new(rel), true)
            .unwrap()
            .expect("openat2 answered the probe");
        assert_eq!(walked.map(|(_, ino)| ino), Ok(root_ino), "{rel}");
        assert_eq!(walked, kernel, "{rel}");
    }
    let [walked, kernel] = read_both_ways(&root, "");
    assert_eq!(walked, Err(Errno::NOENT));
    assert_eq!(walked, kernel);
}

// openat2 fails with EAGAIN when a rename races a `..` step, and with ENOSYS or EPERM where
// it is missing or blocked: each takes the walk. Any other error is the answer.
#[test]
fn an_openat2_that_fails_to_try_takes_the_walk_and_any_other_failure_stands() {
    use rustix::io::Errno;
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    fs::write(root.join("f"), b"IN ROOT").unwrap();
    let read = |errno| {
        OPENAT2_ERRNO.with(|e| e.set(Some(errno)));
        let read = open_in(&root, &root.join("f"), false).map(|mut file| {
            let mut bytes = Vec::new();
            std::io::Read::read_to_end(&mut file, &mut bytes).unwrap();
            bytes
        });
        OPENAT2_ERRNO.with(|e| e.set(None));
        read
    };
    for errno in [Errno::AGAIN, Errno::NOSYS, Errno::PERM] {
        assert_eq!(read(errno).unwrap(), b"IN ROOT", "{errno:?}");
    }
    assert_eq!(
        read(Errno::ACCESS).unwrap_err().raw_os_error(),
        Some(Errno::ACCESS.raw_os_error())
    );
}

// With `regular_only`, a device is never read: `/dev/zero` would fill the cap and fail.
#[test]
fn a_regular_only_read_of_a_device_reads_no_byte() {
    let zero = Path::new("/dev/zero");
    let read = |regular| read_bounded_open(Path::new("/"), zero, zero, regular, TEST_CAP, false);
    let (bytes, file) = read(true).unwrap();
    assert!(bytes.is_empty() && file.is_none());
    assert!(read(false).is_err());
}

// TASK-562. `read_in_root` opens inside the root: a file behind a directory swapped for a
// host link is not read, through openat2 and its fallback walk.
#[test]
fn read_in_root_under_a_dir_swapped_for_a_host_link_reads_no_host_byte() {
    with_both_opens(|how| {
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        let (root, host) = (base.join("root"), base.join("host"));
        touch(&root.join("lib/f"));
        fs::create_dir_all(&host).unwrap();
        fs::write(host.join("f"), b"HOST").unwrap();
        swap_dir(&root.join("lib"), &host);
        assert_not_found(&read_in_root(&root, &root.join("lib/f")).expect_err(how));
    });
}

// A FIFO in the root is refused unread: the bytes its writer put in it are still there.
#[test]
fn read_in_root_refuses_a_fifo_unread() {
    use rustix::fs::{Mode, OFlags};
    use std::io::{Read, Write};
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let fifo = root.join("fifo");
    mkfifo(&fifo);
    // Held read-write, so the FIFO has a writer and never ends.
    let held: fs::File = rustix::fs::open(&fifo, OFlags::RDWR | OFlags::NONBLOCK, Mode::empty())
        .unwrap()
        .into();
    (&held).write_all(b"DATA").unwrap();
    let err =
        returns(move || read_in_root(&root, &fifo).map_err(|e| format!("{e:#}"))).unwrap_err();
    assert!(err.contains("is not a regular file"), "{err}");
    let mut left = [0u8; 8];
    let n = (&held).read(&mut left).unwrap();
    assert_eq!(&left[..n], b"DATA");
}

#[test]
fn a_relative_root_is_refused_not_read_from_the_working_directory() {
    let err = open_in(Path::new("root"), Path::new("root/lib/libc.so.6"), false).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{err}");
}

#[test]
fn the_walk_in_the_root_follows_40_links_and_fails_the_41st_with_eloop() {
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    required!(openat2_answers(&root), NO_OPENAT2);
    fs::write(root.join("f"), b"END").unwrap();
    // l0 -> l1 -> ... -> l40 -> f: from l(41-n), the read follows n links.
    for i in 0..=40 {
        let to = if i == 40 {
            "f".to_string()
        } else {
            format!("l{}", i + 1)
        };
        std::os::unix::fs::symlink(to, root.join(format!("l{i}"))).unwrap();
    }
    // Only the kernel's side may fail and run again.
    let [walked, kernel] = retried(
        || read_both_ways(&root, "l1"),
        |[walked, kernel]| walked.is_err() || *kernel != Err(rustix::io::Errno::LOOP),
    );
    assert_eq!(walked.as_deref(), Ok(&b"END"[..]));
    assert_eq!(walked, kernel);
    let [walked, kernel] = read_both_ways(&root, "l0");
    assert_eq!(walked, Err(rustix::io::Errno::LOOP));
    assert_eq!(walked, kernel);
}

#[test]
fn read_in_under_a_dir_swapped_for_a_host_link_reads_no_host_byte() {
    with_both_opens(|how| {
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        let (root, host) = (base.join("root"), base.join("host"));
        touch(&root.join("lib/libx.so"));
        fs::create_dir_all(&host).unwrap();
        fs::copy(std::env::current_exe().unwrap(), host.join("libx.so")).unwrap();
        swap_dir(&root.join("lib"), &host);
        let read = GoblinSource.read_in(&root, &root.join("lib/libx.so"));
        assert_not_found(&read.expect_err(how));
    });
}

// The smallest 32-bit x86 ELF header: an ET_DYN with no program or section headers.
fn elf32() -> Vec<u8> {
    let mut header = b"\x7fELF\x01\x01\x01".to_vec();
    header.resize(16, 0);
    for half in [3u16, 3] {
        header.extend(half.to_le_bytes()); // e_type ET_DYN, e_machine EM_386
    }
    header.extend(1u32.to_le_bytes()); // e_version
    header.extend([0u8; 16]); // e_entry, e_phoff, e_shoff, e_flags
    for half in [52u16, 32, 0, 40, 0, 0] {
        header.extend(half.to_le_bytes());
    }
    header
}

// The arch check reads each candidate through the walk's one pinned read. A host read there
// would see the host's 32-bit copy and skip `lib` for `lib64`, so the resolution would pass.
#[test]
fn a_dir_swapped_before_the_arch_check_reads_no_host_byte() {
    let parsed = parse_elf_info(&elf32()).unwrap();
    assert!(!parsed.is_64 && parsed.machine == goblin::elf::header::EM_386);
    with_both_opens(|how| {
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        let (root, host) = (base.join("root"), base.join("host"));
        let exe = root.join("a/exe");
        touch(&exe);
        let lib = root.join("a/lib/libx.so.1");
        for copy in [&lib, &root.join("a/lib64/libx.so.1")] {
            fs::create_dir_all(copy.parent().unwrap()).unwrap();
            fs::copy(std::env::current_exe().unwrap(), copy).unwrap();
        }
        fs::create_dir_all(&host).unwrap();
        fs::write(host.join("libx.so.1"), elf32()).unwrap();
        let src = SwapBeforeRead {
            exe: exe.clone(),
            info: elf(&["libx.so.1"], &["$ORIGIN/lib:$ORIGIN/lib64"], &[], None),
            target: lib,
            dir: root.join("a/lib"),
            link: host,
        };
        // The confined read of `lib` fails, so it fits, and the walk after the pick no
        // longer finds it: missing, with no host copy read and no `lib64` picked.
        let res = resolve_with(&exe, &Sysroot::new(&root), &[], &src).unwrap();
        assert!(
            res.libs.is_empty() && res.missing == ["libx.so.1"],
            "{how}: {res:?}"
        );
    });
}

#[test]
fn a_loader_swapped_for_a_data_file_in_the_root_is_refused_by_its_one_read() {
    // The file the walk found starts like an ELF. The swap leads to a data file that stays
    // in the root, so only the bytes of the read can refuse it.
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let exe = root.join("app/exe");
    let loader = root.join("lib64/ld-linux-x86-64.so.2");
    for p in [&exe, &loader] {
        touch(p);
    }
    fs::create_dir_all(root.join("data")).unwrap();
    fs::write(root.join("data/ld-linux-x86-64.so.2"), b"just data").unwrap();
    let src = SwapBeforeRead {
        exe: exe.clone(),
        info: elf(&[], &[], &[], Some("/lib64/ld-linux-x86-64.so.2")),
        target: loader,
        dir: root.join("lib64"),
        link: PathBuf::from("data"),
    };
    let err = resolve_with(&exe, &Sysroot::new(&root), &[], &src).unwrap_err();
    assert!(format!("{err:#}").contains("not an ELF"), "{err:#}");
}

// PT_INTERP can name a device, whose open alone has effects: /dev/ptmx makes a pty, and
// /dev/watchdog arms a reboot timer. A stat refuses it before any open.
#[test]
fn a_device_pt_interp_is_refused_without_an_open() {
    struct Recording(std::cell::RefCell<Vec<PathBuf>>);
    impl LinkInfoSource for Recording {
        fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
            self.0.borrow_mut().push(path.to_path_buf());
            Ok(Some(elf(&[], &[], &[], None)))
        }
    }
    let source = Recording(std::cell::RefCell::default());
    let res = find_loader(&Sysroot::new("/"), "/dev/null", &source);
    let err = format!("{:#}", res.expect_err("a device is no loader"));
    assert!(err.contains("not an ELF"), "{err}");
    assert!(
        source.0.borrow().is_empty(),
        "opened {:?}",
        source.0.borrow()
    );
}

#[test]
fn a_rejected_name_is_escaped_in_the_error() {
    // Both strings come out of the packed binary; neither may forge a line of output.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let exe = root.join("app/exe");
    touch(&exe);
    let evil = root.join("data\nerror: forged\x1b[2J");
    fs::write(&evil, b"just data").unwrap();
    let name = "/data\nerror: forged\x1b[2J";

    let as_needed = HashMap::from([(canonical(&exe), elf(&[name], &[], &[], None))]);
    let as_interp = HashMap::from([(canonical(&exe), elf(&[], &[], &[], Some(name)))]);
    for infos in [as_needed, as_interp] {
        let err = resolve_err(&exe, root, &[], &MapSource { infos });
        assert!(!err.contains('\n') && !err.contains('\x1b'), "{err:?}");
        assert!(err.contains("data\\nerror: forged\\u{1b}[2J"), "{err:?}");
    }
}

#[test]
fn goblin_source_fails_a_corrupt_or_unreadable_file_and_keeps_a_data_file() {
    let tmp = tempfile::tempdir().unwrap();
    let junk = tmp.path().join("libjunk.so");
    fs::write(&junk, b"\x7fELF then nothing an ELF parser accepts").unwrap();
    let err = GoblinSource.read(&junk).unwrap_err();
    assert!(err.is::<UnparsableElf>(), "{err:#}");

    let data = tmp.path().join("plugin.conf");
    fs::write(&data, b"key = value").unwrap();
    assert_eq!(GoblinSource.read(&data).unwrap(), None);

    let absent = tmp.path().join("absent.so");
    assert!(GoblinSource.read(&absent).is_err());
}

#[test]
fn read_elf_info_keeps_the_parse_cause_and_advises_a_rebuild_for_a_truncated_binary() {
    let tmp = tempfile::tempdir().unwrap();
    let exe = tmp.path().join("app");
    fs::write(&exe, b"\x7fELF and then the file ends").unwrap();
    let msg = format!("{:#}", read_elf_info(&exe).unwrap_err());
    assert!(
        msg.contains("cannot be parsed (truncated or corrupt): not a valid ELF binary: ")
            && msg.ends_with(". Rebuild the binary or replace it with an intact copy")
            && !msg.contains("reinstall"),
        "{msg}"
    );
    fs::write(&exe, b"not an elf").unwrap();
    let msg = format!("{:#}", read_elf_info(&exe).unwrap_err());
    assert!(
        msg.contains("parsing ") && !msg.contains("starts like an ELF"),
        "{msg}"
    );
}

// A small device cap, so a test that reads an endless device to it allocates little.
const TEST_CAP: u64 = 64 << 10;

// Scripted facts for the binary, real reads for everything it resolves to.
struct ScriptedRoot {
    root: PathBuf,
    info: ElfInfo,
}

impl LinkInfoSource for ScriptedRoot {
    fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
        if canonical(path) == canonical(&self.root) {
            return Ok(Some(self.info.clone()));
        }
        GoblinSource.read(path)
    }
}

pub(super) fn mkfifo(path: &Path) {
    rustix::fs::mknodat(
        rustix::fs::CWD,
        path,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        0,
    )
    .unwrap();
}

// Run `f` on a thread, and fail rather than hang the suite if it never returns.
pub(super) fn returns<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(std::time::Duration::from_secs(30))
        .expect("the read blocked")
}

#[test]
fn a_needed_fifo_with_no_writer_fails_without_opening_it() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let exe = root.join("app/exe");
    touch(&exe);
    let fifo = root.join("usr/lib/libfifo.so");
    fs::create_dir_all(fifo.parent().unwrap()).unwrap();
    mkfifo(&fifo);
    // The library goes through GoblinSource, so a read that ran would open the FIFO.
    let src = ScriptedRoot {
        root: exe.clone(),
        info: elf(&["/usr/lib/libfifo.so"], &[], &[], None),
    };
    let err = returns(move || {
        format!(
            "{:#}",
            resolve_with(&exe, &Sysroot::new(&root), &[], &src).unwrap_err()
        )
    });
    assert!(
        err.contains("`/usr/lib/libfifo.so`") && err.contains("not a regular file"),
        "{err}"
    );
}

// An --include is the operator's: a FIFO named there is not refused as a declared name.
#[test]
fn an_included_fifo_is_not_refused_as_a_declared_name() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = root.join("app/exe");
    touch(&exe);
    let fifo = root.join("plug/plugin.fifo");
    fs::create_dir_all(fifo.parent().unwrap()).unwrap();
    mkfifo(&fifo);
    // The scripted read opens nothing and finds no ELF, so the FIFO is a leaf.
    let infos = HashMap::from([(canonical(&exe), elf(&[], &[], &[], None))]);
    let res = resolve_with(
        &exe,
        &Sysroot::new(root),
        &["/plug/plugin.fifo".to_string()],
        &MapSource { infos },
    )
    .unwrap();
    assert_eq!(res.libs.len(), 1, "{res:?}");
}

#[test]
fn an_included_fifo_that_starts_like_an_elf_fails_in_2_0() {
    // 1.x did not warn for a file that is not a regular file, and kept it as a leaf.
    // The bytes decide now, so a FIFO whose writer sends the ELF magic and junk fails.
    let tmp = tempfile::tempdir().unwrap();
    let fifo = tmp.path().join("plugin.fifo");
    mkfifo(&fifo);
    let writer = fifo.clone();
    std::thread::spawn(move || {
        let _ = fs::write(&writer, b"\x7fELF and junk");
    });
    let err = returns(move || GoblinSource.read(&fifo).unwrap_err());
    assert!(err.is::<UnparsableElf>(), "{err:#}");
}

// The walk in the other order must not read the FIFO again: it would find the rest of the stream,
// or wait for a writer that is gone.
#[test]
fn an_included_fifo_whose_read_failed_is_not_read_again() {
    struct Capped(ScriptedRoot);
    impl LinkInfoSource for Capped {
        fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
            self.0.read(path)
        }
        fn read_object_in(&self, root: &Path, path: &Path, regular: bool) -> Result<ObjectRead> {
            let (bytes, _) = read_bounded_open(root, path, path, regular, TEST_CAP, false)?;
            Ok(ObjectRead {
                info: link_info_of(path, &bytes)?,
                ..ObjectRead::default()
            })
        }
    }
    let over = vec![0; usize::try_from(TEST_CAP).unwrap() + 1];
    let cases = [
        (over, "yields more than 65536 bytes"),
        (b"\x7fELF and junk".to_vec(), "cannot be parsed"),
    ];
    for (bytes, why) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let exe = canonical(tmp.path()).join("exe");
        touch(&exe);
        let fifo = exe.with_file_name("plugin.fifo");
        mkfifo(&fifo);
        let include = [fifo.display().to_string()];
        std::thread::spawn(move || {
            let _ = fs::write(&fifo, bytes);
        });
        let src = Capped(ScriptedRoot {
            root: exe.clone(),
            info: elf(&[], &[], &[], None),
        });
        let walked = returns(move || resolve_with(&exe, &Sysroot::new("/"), &include, &src));
        let err = format!("{:#}", walked.unwrap_err());
        assert!(err.contains(why), "{err}");
    }
}

// A FIFO loader is refused by the stat before its open, so it cannot block, inside a sysroot
// and at `/`.
#[test]
fn a_fifo_loader_is_refused_by_the_stat_before_any_open() {
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let fifo = root.join("lib64/ld-fifo.so.2");
    fs::create_dir_all(fifo.parent().unwrap()).unwrap();
    mkfifo(&fifo);
    let host = fifo.display().to_string();
    for (at, interp) in [
        (root.clone(), "/lib64/ld-fifo.so.2".to_string()),
        ("/".into(), host),
    ] {
        let err = returns(move || {
            find_loader(&Sysroot::new(&at), &interp, &GoblinSource)
                .map(|_| ())
                .map_err(|e| format!("{e:#}"))
        })
        .unwrap_err();
        assert!(err.contains("not an ELF"), "{err}");
    }
}

// A FIFO swapped in after that stat reaches the one read: the open does not wait for a
// writer, and the read is no ELF and keeps no pin. Through openat2, the walk, and at `/`.
#[test]
fn the_loaders_read_opens_a_fifo_without_blocking_and_reads_no_elf() {
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let fifo = root.join("lib64/ld-fifo.so.2");
    fs::create_dir_all(fifo.parent().unwrap()).unwrap();
    mkfifo(&fifo);
    for (at, walk) in [(root.clone(), false), (root, true), ("/".into(), false)] {
        let fifo = fifo.clone();
        let read = returns(move || {
            FORCE_WALK.with(|force| force.set(walk));
            GoblinSource
                .read_pinned_in(&at, &fifo, true)
                .map(|(info, pin)| (info.is_none(), pin.is_none()))
                .map_err(|e| format!("{e:#}"))
        });
        assert_eq!(read, Ok((true, true)), "walk: {walk}");
    }
}

#[test]
fn an_endless_device_fails_at_the_cap() {
    for dev in ["/dev/zero", "/dev/urandom"] {
        let err = read_bounded(Path::new(dev), TEST_CAP).unwrap_err();
        assert!(
            err.to_string()
                .contains("is a device or a FIFO that yields more than 65536 bytes"),
            "{err}"
        );
    }
}

#[test]
fn an_elf_that_names_dev_zero_fails_instead_of_exhausting_memory() {
    // The read of /dev/zero used to grow one buffer until the host ran out of memory. A
    // name out of an ELF is now refused before the read; the cap still bounds --include.
    let tmp = tempfile::tempdir().unwrap();
    let exe = tmp.path().join("exe");
    touch(&exe);
    // A DT_NEEDED path, and a search dir plus a bare soname: both reach /dev/zero.
    for info in [
        elf(&["/dev/zero"], &[], &[], None),
        elf(&["zero"], &["/dev"], &[], None),
    ] {
        let src = ScriptedRoot {
            root: exe.clone(),
            info,
        };
        let err = resolve_with(&exe, &Sysroot::new("/"), &[], &src).unwrap_err();
        assert!(
            format!("{err:#}").contains("/dev/zero, and that is not a regular file"),
            "{err:#}"
        );
    }
}

#[test]
fn a_procfs_file_reads_past_its_reported_length() {
    // A regular file that reports a length of 0, as every procfs file does.
    let path = Path::new("/proc/self/status");
    assert_eq!(fs::metadata(path).unwrap().len(), 0);
    let bytes = read_bounded(path, DEVICE_READ_CAP).unwrap();
    assert!(bytes.starts_with(b"Name:"), "{bytes:?}");
}

#[test]
fn a_regular_file_past_its_length_and_the_cap_fails() {
    // A small cap stands in for a file that grows without end, like a tracefs pipe.
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("grows");
    fs::write(&path, [0u8; 64]).unwrap();
    assert_eq!(
        read_bounded(&path, 16).unwrap().len(),
        64,
        "its own length is fine"
    );
    let err = read_bounded(Path::new("/proc/self/status"), 16).unwrap_err();
    assert!(err.to_string().contains("more than 16 bytes"), "{err}");
}

#[test]
fn a_finite_device_and_a_directory_read_as_before() {
    // /dev/null reads empty, as a plain read made it: a leaf, not an error.
    assert_eq!(
        read_bounded(Path::new("/dev/null"), 0).unwrap(),
        Vec::<u8>::new()
    );
    assert_eq!(GoblinSource.read(Path::new("/dev/null")).unwrap(), None);
    let tmp = tempfile::tempdir().unwrap();
    assert!(GoblinSource.read(tmp.path()).is_err());
}

#[test]
fn a_fifo_whose_writer_starts_late_is_read_whole() {
    use std::io::Write;
    let tmp = tempfile::tempdir().unwrap();
    let fifo = tmp.path().join("liblate.so");
    mkfifo(&fifo);
    // An ELF bigger than the pipe buffer, which does not parse without its end. The test binary
    // itself can be over the read cap.
    let paths = [
        "/lib/x86_64-linux-gnu/libc.so.6",
        "/lib/aarch64-linux-gnu/libc.so.6",
        "/lib64/libc.so.6",
        "/usr/lib64/libc.so.6",
    ];
    let libc = paths.iter().find_map(|path| fs::read(path).ok());
    let exe = required!(libc, "no libc.so.6 to pipe");
    let want = parse_elf_info(&exe).unwrap();
    let writer_fifo = fifo.clone();
    // The writer opens only after the read has begun, and pauses mid-stream. If the read
    // returned first, this thread waits forever in its open, and the test still fails.
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(300));
        let mut w = fs::OpenOptions::new()
            .write(true)
            .open(&writer_fifo)
            .unwrap();
        let (head, tail) = exe.split_at(exe.len() / 2);
        let _ = w.write_all(head);
        std::thread::sleep(std::time::Duration::from_millis(100));
        let _ = w.write_all(tail);
    });
    let got = returns(move || GoblinSource.read(&fifo).map_err(|e| e.to_string()));
    assert_eq!(got, Ok(Some(want)));
}

#[test]
fn a_fifo_fed_then_closed_reads_byte_identical() {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let fifo = tmp.path().join("libfed.so");
    mkfifo(&fifo);
    // Bigger than the pipe buffer.
    let exe: Vec<u8> = (0..(1u32 << 20)).map(|i| (i % 251) as u8).collect();
    // A reader that never reads, so the writer opens at once and is mid-write (the data is
    // bigger than the pipe buffer) when the real read opens.
    let _hold = fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed())
        .open(&fifo)
        .unwrap();
    let mut w = fs::OpenOptions::new().write(true).open(&fifo).unwrap();
    let data = exe.clone();
    std::thread::spawn(move || {
        let _ = w.write_all(&data);
    });
    let got = returns(move || read_bounded(&fifo, 2 << 20).map_err(|e| e.to_string()));
    let got = got.unwrap();
    assert!(got == exe, "read {} of {} bytes", got.len(), exe.len());
}

#[test]
fn an_endless_fifo_fails_at_the_cap() {
    use std::io::Write;
    let tmp = tempfile::tempdir().unwrap();
    let fifo = tmp.path().join("libyes.so");
    mkfifo(&fifo);
    let writer_fifo = fifo.clone();
    // `yes > fifo`: the writer never closes, so only the cap ends the read.
    std::thread::spawn(move || {
        let mut w = fs::OpenOptions::new()
            .write(true)
            .open(&writer_fifo)
            .unwrap();
        while w.write_all(&[b'y'; 4096]).is_ok() {}
    });
    let err = returns(move || read_bounded(&fifo, TEST_CAP).unwrap_err().to_string());
    assert!(
        err.contains("is a device or a FIFO that yields more than 65536 bytes"),
        "{err}"
    );
}

#[test]
fn a_regular_file_is_read_whole() {
    let tmp = tempfile::tempdir().unwrap();
    // Bigger than any one read, so stopping at a chunk boundary would show.
    let big = tmp.path().join("big");
    let data: Vec<u8> = (0..3 * 1024 * 1024 + 7u32)
        .map(|i| (i % 251) as u8)
        .collect();
    fs::write(&big, &data).unwrap();
    // The device cap does not apply to a regular file.
    assert!(read_bounded(&big, 0).unwrap() == fs::read(&big).unwrap());
    let empty = tmp.path().join("empty");
    fs::write(&empty, b"").unwrap();
    assert_eq!(read_bounded(&empty, 0).unwrap(), Vec::<u8>::new());

    // A real ELF (this test binary) yields the facts a plain read yields.
    let exe = std::env::current_exe().unwrap();
    let plain = fs::read(&exe).unwrap();
    assert!(read_bounded(&exe, 0).unwrap() == plain);
    assert_eq!(
        GoblinSource.read(&exe).unwrap(),
        Some(parse_elf_info(&plain).unwrap())
    );
}

#[test]
fn a_regular_file_too_big_to_hold_fails_as_a_plain_read_does() {
    // Sparse, and bigger than any 64-bit address space maps, so the reserve always fails.
    // tmpfs holds that length, while ext4 caps a file far below it, so skip without tmpfs.
    let shm = tempfile::tempdir_in("/dev/shm").ok();
    let tmp = required!(shm, "no writable /dev/shm");
    let huge = tmp.path().join("huge");
    let held = fs::File::create(&huge).unwrap().set_len(1 << 62).ok();
    required!(held, "/dev/shm is not tmpfs");
    let err = read_bounded(&huge, 0).unwrap_err();
    assert_eq!(
        format!("{err:#}"),
        format!("reading {}: out of memory", huge.display())
    );
}

#[test]
fn a_platform_token_fails_only_where_it_has_no_value() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = root.join("app/exe");
    touch(&exe);
    // `Err` carries the error text, `Ok` a resolution that went through.
    let resolve_with_needed =
        |machine: u16, needed: &[&str], rpaths: &[&str], runpaths: &[&str]| {
            // One bare soname, so the object has a search to run. It need not resolve.
            let mut info = elf(needed, rpaths, runpaths, None);
            info.machine = machine;
            let infos = HashMap::from([(canonical(&exe), info)]);
            resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos })
                .map(|_| ())
                .map_err(|e| format!("{e:#}"))
        };
    let resolve_as = |machine: u16, rpaths: &[&str], runpaths: &[&str]| {
        resolve_with_needed(machine, &["libx.so"], rpaths, runpaths)
    };
    let clean = |r: Result<(), String>| r.is_ok();
    let riscv = goblin::elf::header::EM_RISCV;

    let e = resolve_as(riscv, &[], &["/opt/$PLATFORM/lib", "/opt/plain"]).unwrap_err();
    assert!(e.contains("`/opt/$PLATFORM/lib`"), "{e}");
    // It names the architecture, the file, the directory searched in its place, and the fix.
    assert!(
        e.contains("(RISCV)")
            && e.contains(&canonical(&exe).display().to_string())
            && e.contains("as `/opt//lib`")
            && e.contains("Write the directory name"),
        "{e}"
    );
    assert!(resolve_as(riscv, &["/opt/${PLATFORM}"], &[]).is_err());
    // A name glued to the token still names it, so the entry is refused too.
    assert!(resolve_as(riscv, &[], &["/opt/$PLATFORMx"]).is_err());

    // The entry is text from an untrusted binary. It must not reach the terminal raw.
    let e = resolve_as(riscv, &[], &["/opt/$PLATFORM\nwarning forged\x1b[2J"]).unwrap_err();
    assert!(!e.contains('\n') && !e.contains('\x1b'), "{e}");
    assert!(e.contains("\\nwarning forged\\u{1b}[2J"), "{e}");

    // No bare soname means no search: nothing is needed, or the one entry is a path.
    let tokened = ["/opt/$PLATFORM/lib"];
    assert!(clean(resolve_with_needed(riscv, &[], &[], &tokened)));
    assert!(clean(resolve_with_needed(
        riscv,
        &["/abs/libx.so"],
        &[],
        &tokened
    )));
    // RPATH differs: a child inherits it, so one path-style entry is enough to fail.
    assert!(resolve_with_needed(riscv, &["/abs/libx.so"], &tokened, &[]).is_err());
    assert!(clean(resolve_with_needed(riscv, &[], &tokened, &[])));

    // A named architecture expands the token, so there is nothing to refuse.
    let x86 = goblin::elf::header::EM_X86_64;
    assert!(clean(resolve_as(x86, &[], &["/opt/$PLATFORM/lib"])));
    // glibc ignores RPATH when RUNPATH is set, so the token in it is never searched.
    assert!(clean(resolve_as(
        riscv,
        &["/opt/$PLATFORM"],
        &["/opt/plain"]
    )));
}

#[test]
fn rpath_is_inherited_but_runpath_is_not() {
    // Graph: exe -> libmid -> libleaf. libleaf sits in a dir only reachable from
    // the exe's search path, so it resolves only when that path is transitive.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (exe, _mid, _leaf, mut infos) = chain_fixture(root);
    let sysroot = Sysroot::new(root);

    // RPATH on the exe is inherited by libmid's own lookups, so libleaf resolves.
    let source = MapSource {
        infos: infos.clone(),
    };
    let res = resolve_with(&exe, &sysroot, &[], &source).unwrap();
    assert!(res.missing.is_empty(), "rpath variant: {:?}", res.missing);
    assert!(has(&res, "libleaf.so"));
    assert!(res.interpreter.is_some(), "loader should resolve");

    // Same graph, but the exe uses RUNPATH. It applies to libmid (the exe's own
    // NEEDED) yet must NOT carry to libmid's search for libleaf.
    infos.insert(
        canonical(&exe),
        elf(
            &["libmid.so"],
            &[],
            &["$ORIGIN/libs"],
            Some("/lib64/ld-linux-x86-64.so.2"),
        ),
    );
    let res = resolve_with(&exe, &sysroot, &[], &MapSource { infos }).unwrap();
    assert!(has(&res, "libmid.so"), "runpath resolves the direct dep");
    assert!(
        res.missing.contains(&"libleaf.so".to_string()),
        "runpath must not be inherited by children"
    );
}

#[test]
fn an_rpath_beside_a_runpath_is_ignored_and_not_inherited() {
    // Graph: exe -> libmid (RUNPATH run, RPATH rp) -> libown, and -> libleaf -> libdeep.
    // glibc ignores the RPATH of an object that also has RUNPATH, for that object and
    // for everything below it. libown and libdeep are only in the RPATH directory: libmid
    // itself does not find the first, and libleaf does not inherit a path to the second.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let exe = root.join("app/exe");
    let mid = root.join("usr/lib/libmid.so");
    let leaf = root.join("usr/lib/run/libleaf.so");
    let deep = root.join("usr/lib/rp/libdeep.so");
    let own = root.join("usr/lib/rp/libown.so");
    for p in [&exe, &mid, &leaf, &deep, &own] {
        touch(p);
    }
    let infos = HashMap::from([
        (canonical(&exe), elf(&["libmid.so"], &[], &[], None)),
        (
            canonical(&mid),
            elf(
                &["libleaf.so", "libown.so"],
                &["$ORIGIN/rp"],
                &["$ORIGIN/run"],
                None,
            ),
        ),
        (canonical(&leaf), elf(&["libdeep.so"], &[], &[], None)),
        (canonical(&deep), elf(&[], &[], &[], None)),
        (canonical(&own), elf(&[], &[], &[], None)),
    ]);
    let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();

    let sonames: Vec<&str> = res.libs.iter().map(|l| l.soname.as_str()).collect();
    assert_eq!(sonames, ["libmid.so", "libleaf.so"]);
    let mut missing = res.missing.clone();
    missing.sort();
    assert_eq!(missing, ["libdeep.so", "libown.so"]);
}

// ld.so uses the last of several lists. The others come after all that it searches, also for a
// library that inherits them, and each entry that leads to a library earns a note.
#[test]
fn an_earlier_search_path_list_is_searched_last() {
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let at = |name: &str| root.join(name);
    let files = ["app/exe", "one/liba.so", "one/libb.so", "one/libc.so"];
    let last = ["two/liba.so", "lib64/libb.so", "three/libd.so"];
    for file in files.iter().chain(&last) {
        touch(&at(file));
    }
    touch(&at("lib64/ld-linux-x86-64.so.2"));
    let needed = ["liba.so", "libb.so", "libc.so"];
    let interp = Some("/lib64/ld-linux-x86-64.so.2");
    for by_runpath in [false, true] {
        // The first list of the program also names `/three`, where only `libd.so` is.
        let lists = ["/one:/three", "/two"];
        let (rpaths, runpaths): (&[&str], &[&str]) = if by_runpath {
            (&[], &lists)
        } else {
            (&lists, &[])
        };
        let mut infos = HashMap::new();
        infos.insert(at("app/exe"), elf(&needed, rpaths, runpaths, interp));
        for file in files.iter().chain(&last).skip(1) {
            infos.insert(at(file), elf(&[], &[], &[], None));
        }
        infos.insert(at("one/libc.so"), elf(&["libd.so"], &[], &[], None));
        infos.insert(at("lib64/ld-linux-x86-64.so.2"), elf(&[], &[], &[], None));
        let sysroot = Sysroot::new(&root);
        let res = resolve_with(&at("app/exe"), &sysroot, &[], &MapSource { infos }).unwrap();
        let found: Vec<_> = res.libs.iter().map(|lib| lib.path.clone()).collect();
        let mut want = vec![at("two/liba.so"), at("lib64/libb.so"), at("one/libc.so")];
        let tag = if by_runpath { "RUNPATH" } else { "RPATH" };
        let why = format!("the file has more than one {tag} list and it uses only the last");
        let note = |entry: &str, lib: &str| {
            format!(
                "{tag} entry `{entry}` of {}: ld.so does not search this entry, because {why}, so \
                 `{lib}` loads only through the image's ld.so.cache",
                at("app/exe").display()
            )
        };
        let mut notes = vec![note("/one", "libc.so")];
        // RUNPATH is not inherited.
        if by_runpath {
            assert_eq!(res.missing, ["libd.so"]);
        } else {
            assert!(res.missing.is_empty(), "{:?}", res.missing);
            want.push(at("three/libd.so"));
            notes.push(note("/three", "libd.so"));
        }
        assert_eq!(found, want);
        assert_eq!(res.notes, notes);
    }
}

#[test]
fn an_object_with_runpath_does_not_search_an_inherited_rpath() {
    // Graph: exe (RPATH app/libs) -> libmid (RUNPATH elsewhere) -> libleaf.
    // glibc skips every RPATH, the ancestors' included, for an object that has RUNPATH.
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = root.join("app/exe");
    let mid = root.join("app/libs/libmid.so");
    let rpath_leaf = root.join("app/libs/libleaf.so");
    let system_leaf = root.join("usr/lib/libleaf.so");
    for p in [&exe, &mid, &rpath_leaf] {
        touch(p);
    }
    let graph = |mid_runpaths: &[&str]| {
        HashMap::from([
            (
                canonical(&exe),
                elf(&["libmid.so"], &["$ORIGIN/libs"], &[], None),
            ),
            (
                canonical(&mid),
                elf(&["libleaf.so"], &[], mid_runpaths, None),
            ),
            // Both copies are plain parsable leaves, wherever they are found.
            (canonical(&rpath_leaf), elf(&[], &[], &[], None)),
            (root.join("usr/lib/libleaf.so"), elf(&[], &[], &[], None)),
        ])
    };
    let resolve = |infos| resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos });
    let leaf_path = |res: &Resolution| {
        res.libs
            .iter()
            .find(|l| l.soname == "libleaf.so")
            .map(|l| l.path.clone())
    };

    // Only the RPATH copy exists. The loader would not find it, so the program cannot
    // start on the host: unresolved, with no fallback to the old search.
    let res = resolve(graph(&["/opt/elsewhere"])).unwrap();
    assert_eq!(leaf_path(&res), None);
    assert_eq!(res.missing, ["libleaf.so"]);
    // The exe's own lookup still searches its RPATH.
    assert!(has(&res, "libmid.so"));
    // One hint names the cause and the fix: the dir, the object, RUNPATH.
    assert_eq!(res.hints.len(), 1, "{:?}", res.hints);
    let hint = &res.hints[0];
    let libs_dir = root.join("app/libs").display().to_string();
    assert!(
        hint.contains("`libleaf.so`")
            && hint.contains(&format!("is in {libs_dir},"))
            && hint.contains(&canonical(&mid).display().to_string())
            && hint.contains(&format!("a RUNPATH that lists {libs_dir}")),
        "{hint}"
    );
    assert!(!hint.chars().any(breaks_a_line), "{hint:?}");

    // A second copy sits in a default directory. That is the one the loader uses, so it
    // is the one to stage: the old search staged the RPATH copy, a different file than
    // the program runs with on the host. Found the faithful way, so no warning.
    touch(&system_leaf);
    let res = resolve(graph(&["/opt/elsewhere"])).unwrap();
    assert_eq!(leaf_path(&res), Some(canonical(&system_leaf)));
    assert!(res.hints.is_empty(), "{:?}", res.hints);

    // Without RUNPATH on libmid the inherited RPATH is in force and comes first, as it
    // always did, with nothing to warn about.
    let res = resolve(graph(&[])).unwrap();
    assert_eq!(leaf_path(&res), Some(canonical(&rpath_leaf)));
}

#[test]
fn a_child_of_a_runpath_object_still_inherits_the_ancestors_rpath() {
    // Graph: exe (RPATH app/libs) -> libmid (RUNPATH elsewhere) -> libchild (no tags)
    // -> libleaf, only in app/libs. RUNPATH stops RPATH for libmid's own lookups only:
    // glibc walks libchild's loader chain past libmid to the exe's RPATH.
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = root.join("app/exe");
    let mid = root.join("usr/lib/libmid.so");
    let child = root.join("usr/lib/libchild.so");
    let leaf = root.join("app/libs/libleaf.so");
    for p in [&exe, &mid, &child, &leaf] {
        touch(p);
    }
    let infos = HashMap::from([
        (
            canonical(&exe),
            elf(&["libmid.so"], &["$ORIGIN/libs"], &[], None),
        ),
        (
            canonical(&mid),
            elf(&["libchild.so"], &[], &["/opt/elsewhere"], None),
        ),
        (canonical(&child), elf(&["libleaf.so"], &[], &[], None)),
        (canonical(&leaf), elf(&[], &[], &[], None)),
    ]);
    let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
    let leaf_path = res
        .libs
        .iter()
        .find(|l| l.soname == "libleaf.so")
        .map(|l| l.path.clone());
    assert_eq!(leaf_path, Some(canonical(&leaf)));
    assert!(res.missing.is_empty(), "{:?}", res.missing);
}

// Where one direct dep of app/exe resolved to, for the colon-list tests below.
fn resolve_one(root: &Path, rpaths: &[&str], runpaths: &[&str]) -> Option<PathBuf> {
    let exe = root.join("app/exe");
    touch(&exe);
    let mut infos = HashMap::from([(canonical(&exe), elf(&["libfoo.so"], rpaths, runpaths, None))]);
    // Every copy the tests place is a parsable leaf.
    for dir in ["app", "app/a", "app/b", "app/x86_64", "app/x", "app/x:y"] {
        infos.insert(
            canonical(&root.join(dir).join("libfoo.so")),
            elf(&[], &[], &[], None),
        );
    }
    let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
    res.libs.first().map(|l| l.path.clone())
}

#[test]
fn each_colon_entry_of_rpath_and_runpath_is_searched_in_order() {
    // ld joins several -rpath flags into one string, and ld.so splits it on ':'
    // (`decompose_rpath`). A missing first entry does not hide a later one.
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let a = root.join("app/a/libfoo.so");
    touch(&a);
    for list in [
        "/opt/none:$ORIGIN/a",
        "$ORIGIN/a:/opt/none",
        "${ORIGIN}/a/:/x",
    ] {
        assert_eq!(
            resolve_one(root, &[list], &[]),
            Some(canonical(&a)),
            "RPATH {list}"
        );
        assert_eq!(
            resolve_one(root, &[], &[list]),
            Some(canonical(&a)),
            "RUNPATH {list}"
        );
    }
    // A library in two entries comes from the first, as the loader takes it.
    let b = root.join("app/b/libfoo.so");
    touch(&b);
    for (list, first) in [("$ORIGIN/a:$ORIGIN/b", &a), ("$ORIGIN/b:$ORIGIN/a", &b)] {
        assert_eq!(
            resolve_one(root, &[list], &[]),
            Some(canonical(first)),
            "{list}"
        );
        assert_eq!(
            resolve_one(root, &[], &[list]),
            Some(canonical(first)),
            "{list}"
        );
    }
    // Each entry expands its own tokens: `$PLATFORM` here, `$ORIGIN` in the next one.
    let arch = root.join("app/x86_64/libfoo.so");
    touch(&arch);
    let list = "/opt/none:$ORIGIN/$PLATFORM:$ORIGIN/a";
    assert_eq!(resolve_one(root, &[], &[list]), Some(canonical(&arch)));
}

#[test]
fn an_empty_colon_entry_is_not_searched() {
    // To ld.so an empty entry (a leading, trailing or doubled ':') is the working
    // directory the program starts in, which a build cannot know. So it is skipped, and
    // in particular it does not stand for the object's own directory.
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let beside = root.join("app/libfoo.so");
    touch(&beside);
    for list in [":/opt/none", "/opt/none:", "/opt/none::/x", ":"] {
        assert_eq!(resolve_one(root, &[list], &[]), None, "RPATH {list}");
        assert_eq!(resolve_one(root, &[], &[list]), None, "RUNPATH {list}");
    }
    // The entries around an empty one are still searched.
    let a = root.join("app/a/libfoo.so");
    touch(&a);
    for list in [":$ORIGIN/a", "$ORIGIN/a:", "/opt/none::$ORIGIN/a"] {
        assert_eq!(
            resolve_one(root, &[list], &[]),
            Some(canonical(&a)),
            "RPATH {list}"
        );
        assert_eq!(
            resolve_one(root, &[], &[list]),
            Some(canonical(&a)),
            "RUNPATH {list}"
        );
    }
}

#[test]
fn a_platform_token_is_judged_per_colon_entry() {
    // The `$PLATFORM` refusal names the one entry that holds the token, not the list.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let exe = root.join("app/exe");
    touch(&exe);
    let resolve_riscv = |rpaths: &[&str], runpaths: &[&str]| {
        let mut info = elf(&["libx.so"], rpaths, runpaths, None);
        info.machine = goblin::elf::header::EM_RISCV;
        let infos = HashMap::from([(canonical(&exe), info)]);
        resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos })
            .map(|_| ())
            .map_err(|e| format!("{e:#}"))
    };
    for (rpaths, runpaths) in [
        (&["/opt/plain:/opt/$PLATFORM/lib"][..], &[][..]),
        (&[][..], &["/opt/plain:/opt/$PLATFORM/lib:$ORIGIN"][..]),
    ] {
        let e = resolve_riscv(rpaths, runpaths).unwrap_err();
        assert!(
            e.contains("search path `/opt/$PLATFORM/lib` in") && e.contains("as `/opt//lib`"),
            "{e}"
        );
    }
    // A list with no token in any entry is not refused.
    assert!(resolve_riscv(&[], &["/opt/plain:$ORIGIN::"]).is_ok());
}

#[test]
fn an_inherited_rpath_list_is_split_too() {
    // Graph: exe (RPATH "/opt/none:$ORIGIN/libs") -> libmid -> libleaf, both in app/libs.
    // The child searches the split list it inherits. With RUNPATH on libmid it searches
    // none of it, and the hint names the one directory that holds the library.
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = root.join("app/exe");
    let mid = root.join("app/libs/libmid.so");
    let leaf = root.join("app/libs/libleaf.so");
    for p in [&exe, &mid, &leaf] {
        touch(p);
    }
    let graph = |mid_runpaths: &[&str]| {
        HashMap::from([
            (
                canonical(&exe),
                elf(&["libmid.so"], &["/opt/none:$ORIGIN/libs"], &[], None),
            ),
            (
                canonical(&mid),
                elf(&["libleaf.so"], &[], mid_runpaths, None),
            ),
            (canonical(&leaf), elf(&[], &[], &[], None)),
        ])
    };
    let resolve = |infos| resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos });

    let res = resolve(graph(&[])).unwrap();
    assert!(has(&res, "libleaf.so") && res.missing.is_empty(), "{res:?}");

    let res = resolve(graph(&["/opt/a:/opt/b"])).unwrap();
    assert_eq!(res.missing, ["libleaf.so"]);
    let libs_dir = root.join("app/libs").display().to_string();
    assert_eq!(res.hints.len(), 1, "{:?}", res.hints);
    assert!(
        res.hints[0].contains(&format!("is in {libs_dir},")),
        "{}",
        res.hints[0]
    );
}

#[test]
fn a_directory_named_with_a_colon_is_still_found_after_the_split_misses() {
    // ld.so splits `$ORIGIN/x:y` into `$ORIGIN/x` and `y`, but the image's ld.so.cache
    // lists the staged `x:y` directory, so 1.x images with it start. Keep that result.
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let colon = root.join("app/x:y/libfoo.so");
    touch(&colon);
    let list = "$ORIGIN/x:y";
    assert_eq!(
        resolve_one(root, &[list], &[]),
        Some(canonical(&colon)),
        "RPATH"
    );
    assert_eq!(
        resolve_one(root, &[], &[list]),
        Some(canonical(&colon)),
        "RUNPATH"
    );
    // A copy that a split entry reaches comes first, as the loader takes it.
    let split = root.join("app/x/libfoo.so");
    touch(&split);
    assert_eq!(resolve_one(root, &[], &[list]), Some(canonical(&split)));

    // An inherited RPATH keeps the whole-string reading for the child too.
    let exe = root.join("app/exe");
    let mid = root.join("app/x:y/libmid.so");
    let leaf = root.join("app/x:y/libleaf.so");
    for p in [&mid, &leaf] {
        touch(p);
    }
    let infos = HashMap::from([
        (canonical(&exe), elf(&["libmid.so"], &[list], &[], None)),
        (canonical(&mid), elf(&["libleaf.so"], &[], &[], None)),
        (canonical(&leaf), elf(&[], &[], &[], None)),
    ]);
    let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
    assert!(has(&res, "libleaf.so") && res.missing.is_empty(), "{res:?}");
}

// Resolve app/exe, which needs `needed` through the search path `list` (RPATH or
// RUNPATH), with the only copy at app/x:y/<needed>, whose DT_SONAME is `file_soname`.
fn resolve_in_colon_dir(
    root: &Path,
    needed: &str,
    file_soname: Option<&str>,
    rpath: bool,
) -> Resolution {
    let exe = root.join("app/exe");
    let lib = root.join("app/x:y").join(needed);
    touch(&exe);
    touch(&lib);
    let list = ["$ORIGIN/x:y"];
    let (rpaths, runpaths): (&[&str], &[&str]) = if rpath { (&list, &[]) } else { (&[], &list) };
    let mut lib_info = elf(&[], &[], &[], None);
    lib_info.soname = file_soname.map(str::to_owned);
    let infos = HashMap::from([
        (canonical(&exe), elf(&[needed], rpaths, runpaths, None)),
        (canonical(&lib), lib_info),
    ]);
    resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap()
}

#[test]
fn is_dso_is_the_names_ldconfig_caches() {
    for name in [
        "libc.so.6",
        "libx.so",
        "libfoo.sox",
        "libfoo-2.0.so",
        "ld-linux.so.2",
        "ld-2.12.so",
        "ld.so.1",
        "ld64.so.2",
    ] {
        assert!(is_dso(name.as_bytes()), "{name}");
    }
    for name in [
        "c.so.6",
        "foo.so",
        "libc.a",
        "ld-linux",
        "ld.so",
        "ld64.so",
        "notes.txt",
    ] {
        assert!(!is_dso(name.as_bytes()), "{name}");
    }
}

#[test]
fn the_whole_string_fallback_finds_only_names_that_ldconfig_caches() {
    // A library in a directory named `x:y` loads only through the image's ld.so.cache,
    // and glibc's ldconfig (`_dl_is_dso`) caches only `lib*.so*`, `ld-*.so*`, `ld.so.*`
    // and `ld64.so.*`. Measured on glibc 2.41: `foo.so` there packed and exited 127.
    for needed in [
        "libfoo.so",
        "libfoo.so.1",
        "libfoo-2.0.so",
        "libfoo.sox",
        "ld-linux-x86-64.so.2",
        "ld-2.12.so",
        "ld.so.1",
        "ld64.so.1",
    ] {
        for rpath in [true, false] {
            let tmp = tempfile::tempdir().unwrap();
            let root = &canonical(tmp.path());
            let res = resolve_in_colon_dir(root, needed, None, rpath);
            assert!(
                has(&res, needed) && res.missing.is_empty() && res.hints.is_empty(),
                "{needed} (rpath {rpath}): {res:?}"
            );
        }
    }
    for needed in [
        "foo.so",
        "foo.so.1",
        "libfoo",
        "libfoo.a",
        "ld.so",
        "ld64.so",
        "ld-linux",
        "Libfoo.so",
        "xlibfoo.so",
    ] {
        for rpath in [true, false] {
            let tmp = tempfile::tempdir().unwrap();
            let root = &canonical(tmp.path());
            let res = resolve_in_colon_dir(root, needed, None, rpath);
            assert_eq!(res.missing, [needed], "{needed} (rpath {rpath}): {res:?}");
            assert!(res.libs.is_empty(), "{needed}: {res:?}");
            let dir = root.join("app/x:y").display().to_string();
            assert_eq!(res.hints.len(), 1, "{needed}: {:?}", res.hints);
            let hint = &res.hints[0];
            assert!(
                hint.contains(&format!("`{needed}` is in {dir}, a directory"))
                    && hint.contains("ld.so splits")
                    && hint.contains("caches only names that start with `lib` or `ld-`"),
                "{hint}"
            );
            assert!(!hint.chars().any(breaks_a_line), "{hint:?}");
        }
    }
}

#[test]
fn the_whole_string_fallback_needs_the_soname_that_ldconfig_keys_on() {
    // ldconfig keys the cache by DT_SONAME, and by the file name only when there is none.
    // ld.so looks up the NEEDED name, so a file with another SONAME is not found.
    for (soname, found) in [(None, true), (Some("libfoo.so"), true)] {
        let tmp = tempfile::tempdir().unwrap();
        let res = resolve_in_colon_dir(tmp.path(), "libfoo.so", soname, false);
        assert_eq!(has(&res, "libfoo.so"), found, "{soname:?}: {res:?}");
        assert!(res.hints.is_empty(), "{:?}", res.hints);
    }
    for rpath in [true, false] {
        let tmp = tempfile::tempdir().unwrap();
        let res = resolve_in_colon_dir(tmp.path(), "libfoo.so", Some("libbar.so.1"), rpath);
        assert_eq!(res.missing, ["libfoo.so"], "{res:?}");
        assert_eq!(res.hints.len(), 1, "{:?}", res.hints);
        assert!(
            res.hints[0].contains("its SONAME `libbar.so.1`"),
            "{}",
            res.hints[0]
        );
    }
}

#[test]
fn an_inherited_whole_string_rpath_applies_the_ldconfig_rule_too() {
    // exe (RPATH `$ORIGIN/x:y`) -> libmid in x:y -> foo.so, also in x:y. libmid loads
    // from the cache, foo.so has no cache entry, so it is missing.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let exe = root.join("app/exe");
    let mid = root.join("app/x:y/libmid.so");
    let leaf = root.join("app/x:y/foo.so");
    for p in [&exe, &mid, &leaf] {
        touch(p);
    }
    let infos = HashMap::from([
        (
            canonical(&exe),
            elf(&["libmid.so"], &["$ORIGIN/x:y"], &[], None),
        ),
        (canonical(&mid), elf(&["foo.so"], &[], &[], None)),
        (canonical(&leaf), elf(&[], &[], &[], None)),
    ]);
    let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
    assert!(has(&res, "libmid.so"), "{res:?}");
    assert_eq!(res.missing, ["foo.so"], "{res:?}");
    assert_eq!(res.hints.len(), 1, "{:?}", res.hints);
}

#[test]
fn a_name_ldconfig_skips_in_a_colon_dir_comes_from_a_default_dir() {
    // The skipped copy does not hide a copy in a default directory, which ld.so finds.
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = root.join("app/exe");
    let colon = root.join("app/x:y/foo.so");
    let default = root.join("usr/lib/foo.so");
    for p in [&exe, &colon, &default] {
        touch(p);
    }
    let infos = HashMap::from([
        (
            canonical(&exe),
            elf(&["foo.so"], &[], &["$ORIGIN/x:y"], None),
        ),
        (canonical(&colon), elf(&[], &[], &[], None)),
        (canonical(&default), elf(&[], &[], &[], None)),
    ]);
    let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
    assert_eq!(
        res.libs.first().map(|l| l.path.clone()),
        Some(canonical(&default)),
        "{res:?}"
    );
    assert!(res.missing.is_empty() && res.hints.is_empty(), "{res:?}");
}

#[test]
fn an_include_in_a_colon_dir_stages_whatever_its_name_and_soname() {
    // --include is the operator's request to stage a file, which the program may open by
    // path or by its SONAME. So the ldconfig rule for DT_NEEDED names does not apply: a
    // data file, a plugin with a non-lib name and a dev name with another SONAME all
    // stage from x:y, as in 1.x, and a same-named default-dir copy does not take over.
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = root.join("app/exe");
    let conf = root.join("app/x:y/app.conf");
    let plugin = root.join("app/x:y/plugin.so");
    let default_plugin = root.join("usr/lib/plugin.so");
    let devname = root.join("app/x:y/libfoo.so");
    for p in [&exe, &conf, &plugin, &default_plugin, &devname] {
        touch(p);
    }
    let mut dev_info = elf(&[], &[], &[], None);
    dev_info.soname = Some("libfoo.so.1".into());
    // app.conf has no facts: the source reads it as a file that is not an ELF.
    let infos = HashMap::from([
        (canonical(&exe), elf(&[], &[], &["$ORIGIN/x:y"], None)),
        (canonical(&plugin), elf(&[], &[], &[], None)),
        (canonical(&default_plugin), elf(&[], &[], &[], None)),
        (canonical(&devname), dev_info),
    ]);
    let includes = ["app.conf", "plugin.so", "libfoo.so"].map(String::from);
    let res = resolve_with(&exe, &Sysroot::new(root), &includes, &MapSource { infos }).unwrap();
    assert!(res.missing.is_empty() && res.hints.is_empty(), "{res:?}");
    let staged: Vec<_> = res.libs.iter().map(|l| l.path.clone()).collect();
    assert_eq!(
        staged,
        [canonical(&conf), canonical(&plugin), canonical(&devname)],
        "{res:?}"
    );
}

#[test]
fn the_runpath_hint_does_not_advise_a_colon_dir_that_ldconfig_skips() {
    // exe (RPATH `$ORIGIN/x:y`) -> libmid (RUNPATH elsewhere) -> foo.so and libbar.so,
    // both only in x:y. A RUNPATH that lists x:y would find libbar.so through the cache,
    // but not foo.so, so only libbar.so gets that advice.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let exe = root.join("app/exe");
    let mid = root.join("app/x:y/libmid.so");
    let foo = root.join("app/x:y/foo.so");
    let bar = root.join("app/x:y/libbar.so");
    for p in [&exe, &mid, &foo, &bar] {
        touch(p);
    }
    let infos = HashMap::from([
        (
            canonical(&exe),
            elf(&["libmid.so"], &["$ORIGIN/x:y"], &[], None),
        ),
        (
            canonical(&mid),
            elf(&["foo.so", "libbar.so"], &[], &["/opt/none"], None),
        ),
        (canonical(&foo), elf(&[], &[], &[], None)),
        (canonical(&bar), elf(&[], &[], &[], None)),
    ]);
    let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
    assert_eq!(res.missing, ["foo.so", "libbar.so"], "{res:?}");
    assert_eq!(res.hints.len(), 1, "{:?}", res.hints);
    assert!(
        res.hints[0].starts_with("`libbar.so` is in ")
            && res.hints[0].contains("a RUNPATH that lists"),
        "{}",
        res.hints[0]
    );
}

// decision-019: an entry ld.so does not search resolves as before and earns one note.
// Returns the resolution, the exe's path and the library's.
fn resolve_through(
    rpaths: &[&str],
    runpaths: &[&str],
    lib_dir: &str,
) -> (Resolution, PathBuf, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let exe = root.join("a/exe");
    let lib = root.join(lib_dir).join("libfoo.so.1");
    touch(&exe);
    touch(&lib);
    let mut infos = HashMap::new();
    infos.insert(exe.clone(), elf(&["libfoo.so.1"], rpaths, runpaths, None));
    infos.insert(lib.clone(), elf(&[], &[], &[], None));
    let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
    (res, exe, lib)
}

#[test]
fn an_entry_ld_so_does_not_search_resolves_as_before_and_is_noted_once() {
    let skip = "ld.so does not search this entry, because";
    let cache = "so `libfoo.so.1` loads only through the image's ld.so.cache";
    let empty = "it ignores an empty string";
    let relative =
        "it reads a relative entry against the working directory, not the object's directory";
    let token = "it expands `$ORIGIN`, `$LIB` and `$PLATFORM` only when no letter, digit or \
                 `_` follows the name";
    let cases: [(&[&str], &[&str], &str, &str); 7] = [
        (
            &[""],
            &[],
            "a",
            "{exe} has an empty RPATH string: {skip} {empty}, {cache}",
        ),
        (
            &[],
            &[""],
            "a",
            "{exe} has an empty RUNPATH string: {skip} {empty}, {cache}",
        ),
        (
            &["lib"],
            &[],
            "a/lib",
            "RPATH entry `lib` of {exe}: {skip} {relative}, {cache}",
        ),
        (
            &[],
            &["lib"],
            "a/lib",
            "RUNPATH entry `lib` of {exe}: {skip} {relative}, {cache}",
        ),
        (
            &[],
            &["$ORIGINX"],
            "aX",
            "RUNPATH entry `$ORIGINX` of {exe}: {skip} {token}, {cache}",
        ),
        (
            &[],
            &["$ORIGIN_x"],
            "a_x",
            "RUNPATH entry `$ORIGIN_x` of {exe}: {skip} {token}, {cache}",
        ),
        (
            &[],
            &["/$LIBx"],
            "lib64x",
            "RUNPATH entry `/$LIBx` of {exe}: {skip} {token}, {cache}",
        ),
    ];
    for (rpaths, runpaths, lib_dir, note) in cases {
        let (res, exe, lib) = resolve_through(rpaths, runpaths, lib_dir);
        // The result is what it always was: the library resolves where it sits.
        assert!(
            res.missing.is_empty(),
            "{rpaths:?} {runpaths:?}: {:?}",
            res.missing
        );
        assert_eq!(res.libs.len(), 1, "{rpaths:?} {runpaths:?}");
        assert_eq!(res.libs[0].path, lib, "{rpaths:?} {runpaths:?}");
        let want = note
            .replace("{exe}", &printable(&exe))
            .replace("{skip}", skip)
            .replace("{empty}", empty)
            .replace("{relative}", relative)
            .replace("{token}", token)
            .replace("{cache}", cache);
        assert_eq!(res.notes, vec![want], "{rpaths:?} {runpaths:?}");
    }
}

#[test]
fn an_entry_ld_so_searches_gets_no_note() {
    // `${ORIGIN}x` expands in glibc too, and an absolute entry is searched as written.
    for (runpaths, lib_dir) in [(&["${ORIGIN}x"][..], "ax"), (&["$ORIGIN/lib"], "a/lib")] {
        let (res, ..) = resolve_through(&[], runpaths, lib_dir);
        assert!(
            res.missing.is_empty() && res.notes.is_empty(),
            "{runpaths:?}: {res:?}"
        );
    }
    // An empty string beside `$ORIGIN`: ld.so finds the same file through `$ORIGIN`.
    let (res, ..) = resolve_through(&["", "$ORIGIN"], &[], "a");
    assert!(res.missing.is_empty() && res.notes.is_empty(), "{res:?}");
}

#[test]
fn a_noted_library_ldconfig_does_not_cache_is_named_as_unloadable() {
    // The note promises the image's ld.so.cache, so it must hold only where ldconfig
    // caches the file under the needed name. The result is still the same.
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let exe = root.join("a/exe");
    let plugin = root.join("a/lib/foo.so");
    let other = root.join("a/lib/libbar.so.1");
    for p in [&exe, &plugin, &other] {
        touch(p);
    }
    let mut infos = HashMap::new();
    infos.insert(
        exe.clone(),
        elf(&["foo.so", "libbar.so.1"], &[], &["lib"], None),
    );
    infos.insert(plugin.clone(), elf(&[], &[], &[], None));
    let mut bar = elf(&[], &[], &[], None);
    bar.soname = Some("libbar.so.2".into());
    infos.insert(other.clone(), bar);
    let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
    assert_eq!(res.libs.len(), 2, "{res:?}");
    assert_eq!(
        res.notes,
        vec![format!(
            "RUNPATH entry `lib` of {}: ld.so does not search this entry, because it reads a \
             relative entry against the working directory, not the object's directory. The \
             image's ld.so cannot find `foo.so` through its cache either, because ldconfig does not cache \
             it under that name: it caches only names that start with `lib` or `ld-` and hold \
             `.so`, or start with `ld.so.` or `ld64.so.`. The image's ld.so cannot find \
             `libbar.so.1` through its cache either, because ldconfig does not cache it under that name: it \
             lists the file by its SONAME `libbar.so.2`",
            printable(&exe)
        )]
    );
}

#[test]
fn an_entry_that_names_a_default_directory_gets_no_note() {
    // ld.so searches the default directories after RUNPATH, on the host and in the image.
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let exe = root.join("usr/lib64/exe");
    let lib = root.join("usr/lib64/libfoo.so.1");
    touch(&exe);
    touch(&lib);
    let mut infos = HashMap::new();
    infos.insert(exe.clone(), elf(&["libfoo.so.1"], &[], &[""], None));
    infos.insert(lib.clone(), elf(&[], &[], &[], None));
    let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
    assert_eq!(res.libs.len(), 1);
    assert!(res.notes.is_empty(), "{:?}", res.notes);
}

// Resolve `a/exe`, which needs `needed`, with `files` (relative to the root) present.
fn resolve_files(
    needed: &str,
    rpaths: &[&str],
    runpaths: &[&str],
    files: &[&str],
) -> (Resolution, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let exe = root.join("a/exe");
    touch(&exe);
    let mut infos = HashMap::new();
    infos.insert(exe.clone(), elf(&[needed], rpaths, runpaths, None));
    for file in files {
        let path = root.join(file);
        touch(&path);
        infos.insert(path, elf(&[], &[], &[], None));
    }
    let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
    (res, root)
}

#[test]
fn a_missing_library_under_a_cpu_platform_name_gets_a_hint() {
    // decision-018: `$PLATFORM` stays `x86_64`, so the library is still missing, and the
    // hint names the copy that glibc would load on some Intel CPUs.
    let cases: [(&[&str], &[&str], &str, &str); 3] = [
        (
            &[],
            &["$ORIGIN/$PLATFORM"],
            "haswell",
            "RUNPATH entry `$ORIGIN/$PLATFORM`",
        ),
        (
            &["$ORIGIN/${PLATFORM}"],
            &[],
            "xeon_phi",
            "RPATH entry `$ORIGIN/${PLATFORM}`",
        ),
        (
            &[],
            &["/opt/none:$ORIGIN/$PLATFORM/lib"],
            "haswell",
            "RUNPATH entry `$ORIGIN/$PLATFORM/lib`",
        ),
    ];
    for (rpaths, runpaths, name, entry) in cases {
        let sub = if entry.ends_with("lib`") { "/lib" } else { "" };
        let (res, root) = resolve_files(
            "libfoo.so.1",
            rpaths,
            runpaths,
            &[&format!("a/{name}{sub}/libfoo.so.1")],
        );
        assert_eq!(res.missing, ["libfoo.so.1"], "{entry}");
        assert!(
            res.libs.is_empty() && res.notes.is_empty(),
            "{entry}: {res:?}"
        );
        let a = root.join("a");
        let want = format!(
            "`libfoo.so.1` is in {}, which {entry} of {} names only on an Intel CPU that \
             glibc names `{name}`. Scratchsmith reads `$PLATFORM` as `x86_64`, as glibc does \
             on every other x86_64 CPU, so it does not use that copy. Put an `x86_64` build \
             of `libfoo.so.1` in {}.",
            a.join(format!("{name}{sub}")).display(),
            a.join("exe").display(),
            a.join(format!("x86_64{sub}")).display(),
        );
        assert_eq!(res.hints, [want], "{entry}");
    }
}

#[test]
fn a_cpu_copy_under_the_old_lib_value_gets_no_cpu_hint() {
    // ld.so expands `$LIB` to glibc's value only, so on a Debian layout it names neither
    // `lib64/haswell` nor `lib64/x86_64`: a hint that points there would be wrong.
    let hints_for = |copy: &str| {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join("usr/lib")).unwrap();
        std::os::unix::fs::symlink("usr/lib", root.join("lib")).unwrap();
        touch(&root.join("usr/lib/x86_64-linux-gnu/libc.so.6"));
        let exe = root.join("opt/app/bin/exe");
        touch(&exe);
        let lib = root.join("opt/app").join(copy).join("libfoo.so.1");
        touch(&lib);
        let mut infos = HashMap::new();
        infos.insert(
            canonical(&exe),
            elf(&["libfoo.so.1"], &[], &["$ORIGIN/../$LIB/$PLATFORM"], None),
        );
        infos.insert(canonical(&lib), elf(&[], &[], &[], None));
        let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
        assert_eq!(res.missing, ["libfoo.so.1"], "{copy}: {res:?}");
        res.hints
    };
    assert_eq!(hints_for("lib64/haswell"), [] as [String; 0]);
    // The glibc value still gets its hint.
    let hints = hints_for("lib/x86_64-linux-gnu/haswell");
    assert_eq!(hints.len(), 1, "{hints:?}");
    assert!(
        hints[0].contains("lib/x86_64-linux-gnu/x86_64"),
        "{hints:?}"
    );
}

#[test]
fn a_shipped_library_notes_an_unused_cpu_platform_copy_next_to_it() {
    let (res, root) = resolve_files(
        "libfoo.so.1",
        &[],
        &["$ORIGIN/$PLATFORM"],
        &["a/x86_64/libfoo.so.1", "a/haswell/libfoo.so.1"],
    );
    let a = root.join("a");
    // Staged as before: the x86_64 copy only.
    assert_eq!(res.libs.len(), 1);
    assert_eq!(res.libs[0].path, a.join("x86_64/libfoo.so.1"));
    assert!(res.missing.is_empty() && res.hints.is_empty(), "{res:?}");
    let want = format!(
        "`libfoo.so.1` ships from {}. On an Intel CPU that glibc names `haswell`, ld.so reads \
         `$PLATFORM` in RUNPATH entry `$ORIGIN/$PLATFORM` of {} as `haswell` and loads the \
         copy in {} instead, which the image leaves out. The image loads the shipped copy on \
         every CPU",
        a.join("x86_64/libfoo.so.1").display(),
        a.join("exe").display(),
        a.join("haswell").display(),
    );
    assert_eq!(res.notes, [want]);
}

#[test]
fn an_unused_cpu_copy_of_a_name_ldconfig_does_not_cache_says_the_image_cannot_load_it() {
    let files = ["a/x86_64/foo.so", "a/xeon_phi/foo.so"];
    let (res, _) = resolve_files("foo.so", &[], &["$ORIGIN/$PLATFORM"], &files);
    assert_eq!(res.libs.len(), 1);
    assert_eq!(res.notes.len(), 1, "{:?}", res.notes);
    assert!(
        res.notes[0].contains("`xeon_phi`")
            && res.notes[0].ends_with(
                ". On such a CPU the image's ld.so cannot find `foo.so` at all, because \
                 ldconfig does not cache the shipped copy under that name: it caches only \
                 names that start with `lib` or `ld-` and hold `.so`, or start with `ld.so.` \
                 or `ld64.so.`"
            ),
        "{}",
        res.notes[0]
    );
    // An entry that names the shipped directory outright still finds it on such a CPU.
    let (res, _) = resolve_files("foo.so", &[], &["$ORIGIN/$PLATFORM:$ORIGIN/x86_64"], &files);
    assert_eq!(res.notes.len(), 1, "{:?}", res.notes);
    assert!(
        res.notes[0].ends_with(". The image loads the shipped copy on every CPU"),
        "{}",
        res.notes[0]
    );
}

#[test]
fn a_cpu_platform_copy_that_ld_so_reaches_later_is_noted_too() {
    // On `haswell`, ld.so reads every `$PLATFORM` entry so, so it can miss the entry that
    // found the shipped copy and load a copy through a later one.
    let (res, root) = resolve_files(
        "libfoo.so.1",
        &[],
        &["$ORIGIN/$PLATFORM:/opt/$PLATFORM"],
        &["a/x86_64/libfoo.so.1", "opt/haswell/libfoo.so.1"],
    );
    assert_eq!(res.libs[0].path, root.join("a/x86_64/libfoo.so.1"));
    assert_eq!(res.notes.len(), 1, "{:?}", res.notes);
    assert!(
        res.notes[0].contains(&format!(
            "in RUNPATH entry `/opt/$PLATFORM` of {} as `haswell` and loads the copy in {} \
             instead",
            root.join("a/exe").display(),
            root.join("opt/haswell").display()
        )),
        "{}",
        res.notes[0]
    );
    // A library that ships from a default directory, with a CPU copy that only a `$PLATFORM`
    // entry names. The image finds the shipped copy there on every CPU.
    let (res, root) = resolve_files(
        "libfoo.so.1",
        &[],
        &["$ORIGIN/$PLATFORM"],
        &["a/haswell/libfoo.so.1", "usr/lib64/libfoo.so.1"],
    );
    assert_eq!(res.libs[0].path, root.join("usr/lib64/libfoo.so.1"));
    assert_eq!(res.notes.len(), 1, "{:?}", res.notes);
    assert!(
        res.notes[0].starts_with(&format!(
            "`libfoo.so.1` ships from {}. On an Intel CPU that glibc names `haswell`",
            root.join("usr/lib64/libfoo.so.1").display()
        )) && res.notes[0].ends_with(". The image loads the shipped copy on every CPU"),
        "{}",
        res.notes[0]
    );
}

#[test]
fn a_shipped_library_notes_the_glibc_hwcaps_copies_next_to_it() {
    // TASK-244, decision-036: the baseline copy stages, and a note names the level copies.
    let (res, root) = resolve_files(
        "libfoo.so.1",
        &[],
        &["$ORIGIN/lib"],
        &[
            "a/lib/libfoo.so.1",
            "a/lib/glibc-hwcaps/x86-64-v4/libfoo.so.1",
            "a/lib/glibc-hwcaps/x86-64-v3/libfoo.so.1",
        ],
    );
    let lib = root.join("a/lib");
    assert_eq!(res.libs.len(), 1, "{res:?}");
    assert_eq!(res.libs[0].path, lib.join("libfoo.so.1"));
    assert!(res.missing.is_empty() && res.hints.is_empty(), "{res:?}");
    let want = format!(
        "`libfoo.so.1` ships from {}, its baseline build. On a CPU that supports `x86-64-v3` \
         and `x86-64-v4`, the host's ld.so loads the copy under {} instead. Scratchsmith \
         takes the baseline build here, which runs on every CPU of its arch, without the speedup of \
         that copy",
        lib.join("libfoo.so.1").display(),
        lib.join("glibc-hwcaps").display(),
    );
    assert_eq!(res.notes, [want]);
}

// TASK-1214. The note also holds for an image that gets a level copy by `--include`.
#[test]
fn the_glibc_hwcaps_note_is_right_with_an_included_copy() {
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let (exe, copy) = (
        root.join("a/exe"),
        "a/lib/glibc-hwcaps/x86-64-v3/libfoo.so.1",
    );
    let mut infos = HashMap::from([(
        exe.clone(),
        elf(&["libfoo.so.1"], &[], &["$ORIGIN/lib"], None),
    )]);
    for file in ["a/lib/libfoo.so.1", copy] {
        infos.insert(root.join(file), elf(&[], &[], &[], None));
    }
    for path in infos.keys() {
        touch(path);
    }
    let include = [format!("/{copy}")];
    let res = resolve_with(&exe, &Sysroot::new(&root), &include, &MapSource { infos }).unwrap();
    assert!(res.libs.iter().any(|lib| lib.path == root.join(copy)));
    let [note] = &res.notes[..] else {
        panic!("{:?}", res.notes);
    };
    assert!(
        note.ends_with(
            "Scratchsmith takes the baseline build here, which runs on every CPU of its arch, without \
             the speedup of that copy"
        ),
        "{note}"
    );
}

#[test]
fn a_glibc_hwcaps_copy_in_an_earlier_or_default_directory_is_noted() {
    // From a default directory.
    let (res, root) = resolve_files(
        "libfoo.so.1",
        &[],
        &[],
        &[
            "usr/lib64/libfoo.so.1",
            "usr/lib64/glibc-hwcaps/x86-64-v2/libfoo.so.1",
        ],
    );
    assert_eq!(res.libs[0].path, root.join("usr/lib64/libfoo.so.1"));
    assert_eq!(res.notes.len(), 1, "{:?}", res.notes);
    assert!(
        res.notes[0].contains("supports `x86-64-v2`,"),
        "{}",
        res.notes[0]
    );
    // ld.so tries the level copy in /opt/lib before the baseline copy further on.
    let (res, root) = resolve_files(
        "libfoo.so.1",
        &[],
        &["/opt/lib"],
        &[
            "opt/lib/glibc-hwcaps/x86-64-v3/libfoo.so.1",
            "usr/lib64/libfoo.so.1",
        ],
    );
    assert_eq!(res.libs[0].path, root.join("usr/lib64/libfoo.so.1"));
    assert_eq!(res.notes.len(), 1, "{:?}", res.notes);
    assert!(
        res.notes[0].contains(&format!(
            "loads the copy under {} instead",
            root.join("opt/lib/glibc-hwcaps").display()
        )),
        "{}",
        res.notes[0]
    );
    // A directory after the shipped one is never reached.
    let (res, _) = resolve_files(
        "libfoo.so.1",
        &[],
        &["$ORIGIN/lib"],
        &[
            "a/lib/libfoo.so.1",
            "usr/lib64/glibc-hwcaps/x86-64-v3/libfoo.so.1",
        ],
    );
    assert!(res.notes.is_empty(), "{:?}", res.notes);
}

#[test]
fn a_library_found_only_as_a_glibc_hwcaps_copy_is_missing_with_a_hint() {
    let (res, root) = resolve_files(
        "libfoo.so.1",
        &[],
        &["$ORIGIN/lib"],
        &["a/lib/glibc-hwcaps/x86-64-v3/libfoo.so.1"],
    );
    let lib = root.join("a/lib");
    assert_eq!(res.missing, ["libfoo.so.1"]);
    assert!(res.libs.is_empty() && res.notes.is_empty(), "{res:?}");
    let want = format!(
        "`libfoo.so.1` is in {} only as a copy built for `x86-64-v3`, which ld.so loads only \
         on a CPU that supports it. Scratchsmith stages only a baseline build, so the image \
         runs on every CPU of its arch. Put a baseline build of `libfoo.so.1` in {}.",
        lib.join("glibc-hwcaps").display(),
        lib.display(),
    );
    assert_eq!(res.hints, [want]);
}

// ld.so stops at the directory that it loads the library from. A copy in a later one is never read, also if
// the directory with the library has no `glibc-hwcaps` and is behind a link.
#[test]
fn a_glibc_hwcaps_copy_in_a_later_directory_gets_no_note() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let exe = root.join("exe");
    let shipped = root.join("usr/lib64/libfoo.so.1");
    let copy = root.join("usr/lib/glibc-hwcaps/x86-64-v3/libfoo.so.1");
    for f in [&exe, &shipped, &copy] {
        touch(f);
    }
    for (link, to) in [
        ("lib64", "usr/lib64"),
        ("lib", "usr/lib"),
        ("own", "usr/lib64"),
    ] {
        symlink(to, root.join(link)).unwrap();
    }
    let nothing = || elf(&[], &[], &[], None);
    // By a default directory, and by an own entry.
    for runpaths in [&[][..], &["/own:/lib"]] {
        let infos = HashMap::from([
            (exe.clone(), elf(&["libfoo.so.1"], &[], runpaths, None)),
            (shipped.clone(), nothing()),
            (copy.clone(), nothing()),
        ]);
        let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
        let found: Vec<_> = res.libs.iter().map(|lib| &lib.path).collect();
        assert_eq!(found, [&shipped], "{runpaths:?}");
        assert!(res.notes.is_empty(), "{:?}", res.notes);
    }
}

#[test]
fn a_glibc_hwcaps_copy_that_is_the_shipped_file_or_another_arch_gets_no_note() {
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let exe = root.join("a/exe");
    let lib = root.join("a/lib");
    let other = lib.join("glibc-hwcaps/x86-64-v3/libfoo.so.1");
    for f in [&exe, &lib.join("libfoo.so.1"), &other] {
        touch(f);
    }
    // A link back to the baseline copy is the same file.
    fs::create_dir_all(lib.join("glibc-hwcaps/x86-64-v4")).unwrap();
    std::os::unix::fs::symlink(
        "../../libfoo.so.1",
        lib.join("glibc-hwcaps/x86-64-v4/libfoo.so.1"),
    )
    .unwrap();
    let mut infos = HashMap::new();
    infos.insert(
        exe.clone(),
        elf(&["libfoo.so.1"], &[], &["$ORIGIN/lib"], None),
    );
    infos.insert(lib.join("libfoo.so.1"), elf(&[], &[], &[], None));
    // ld.so skips a level copy of another machine.
    let mut arm = elf(&[], &[], &[], None);
    arm.machine = goblin::elf::header::EM_AARCH64;
    infos.insert(other, arm);
    let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
    assert_eq!(res.libs.len(), 1, "{res:?}");
    assert!(res.notes.is_empty(), "{:?}", res.notes);
}

// A source that records every path it reads, for tests that a walk under a sysroot never
// reads a host file.
struct Recording {
    map: MapSource,
    reads: std::sync::Mutex<Vec<PathBuf>>,
}

impl Recording {
    // The paths read whose real path is under `dir`.
    fn reads_under(&self, dir: &Path) -> Vec<PathBuf> {
        let mut reads = self.reads.lock().unwrap().clone();
        reads.retain(|p| canonical(p).starts_with(dir));
        reads
    }
}

impl LinkInfoSource for Recording {
    fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
        self.reads.lock().unwrap().push(path.to_path_buf());
        self.map.read(path)
    }
}

#[test]
fn links_out_of_a_sysroot_name_and_read_no_host_file_in_hints_or_warnings() {
    // TASK-349 (F53), TASK-365 (F69), TASK-366 (F70). Each link below leads out of the
    // root to a "host" directory beside it. Before the fix, the glibc-hwcaps hint listed the
    // host directory's level names, the `$PLATFORM` hint said whether a host file exists,
    // the arch warning read a host ELF and printed its machine, and the whole-string dir
    // hint read a host ELF's SONAME. Now each walks inside the root, finds nothing, and the
    // library is just missing.
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let root = base.join("root");
    let host = base.join("host");
    let exe = root.join("a/exe");
    touch(&exe);
    for f in [
        "hw/x86-64-v3/libhw.so.1",
        "copy/libhw.so.1",
        "haswell/libcpu.so.1",
        "libarch.so.1",
        "libcolon.so.1",
    ] {
        touch(&host.join(f));
    }
    let lib = root.join("a/lib");
    fs::create_dir_all(lib.join("glibc-hwcaps/x86-64-v4")).unwrap();
    // The whole glibc-hwcaps dir of one search dir, and one level copy of another.
    fs::create_dir_all(root.join("a/hw")).unwrap();
    symlink(host.join("hw"), root.join("a/hw/glibc-hwcaps")).unwrap();
    symlink(
        host.join("copy/libhw.so.1"),
        lib.join("glibc-hwcaps/x86-64-v4/libhw.so.1"),
    )
    .unwrap();
    // A `$PLATFORM` dir, by a relative link that climbs out.
    symlink("../../host/haswell", root.join("a/haswell")).unwrap();
    // A wrong-arch copy and a whole-string dir copy, by absolute links.
    symlink(host.join("libarch.so.1"), lib.join("libarch.so.1")).unwrap();
    fs::create_dir_all(root.join("a/x:y")).unwrap();
    symlink(host.join("libcolon.so.1"), root.join("a/x:y/libcolon.so.1")).unwrap();

    let mut infos = HashMap::new();
    infos.insert(
        exe.clone(),
        elf(
            &[
                "libhw.so.1",
                "libcpu.so.1",
                "libarch.so.1",
                "libcolon.so.1",
                "libcolon2.so.1",
            ],
            &[],
            &[
                "$ORIGIN/x:y",
                "$ORIGIN/hw:$ORIGIN/lib:$ORIGIN/$PLATFORM:$ORIGIN/arch",
            ],
            None,
        ),
    );
    for f in [
        "hw/x86-64-v3/libhw.so.1",
        "copy/libhw.so.1",
        "haswell/libcpu.so.1",
    ] {
        infos.insert(host.join(f), elf(&[], &[], &[], None));
    }
    let mut arm = elf(&[], &[], &[], None);
    arm.machine = goblin::elf::header::EM_AARCH64;
    infos.insert(host.join("libarch.so.1"), arm.clone());
    // An absolute link means one place in the root and another on the host. The copy it
    // names in the root fits, so it resolves; the host's walk reached a 64-bit ARM file.
    let in_root = root.join(host.strip_prefix("/").unwrap());
    touch(&in_root.join("libarch.so.1"));
    infos.insert(in_root.join("libarch.so.1"), elf(&[], &[], &[], None));
    symlink(&host, root.join("a/arch")).unwrap();
    // A whole-string dir copy of another arch, named under the name it is needed by.
    touch(&host.join("libcolon2.so.1"));
    symlink(
        host.join("libcolon2.so.1"),
        root.join("a/x:y/libcolon2.so.1"),
    )
    .unwrap();
    infos.insert(host.join("libcolon2.so.1"), arm);
    let mut renamed = elf(&[], &[], &[], None);
    renamed.soname = Some("libsecret.so.9".into());
    infos.insert(host.join("libcolon.so.1"), renamed);
    let source = Recording {
        map: MapSource { infos },
        reads: std::sync::Mutex::default(),
    };
    let res = resolve_with(&exe, &Sysroot::new(&root), &[], &source).unwrap();

    assert_eq!(
        res.missing,
        [
            "libhw.so.1",
            "libcpu.so.1",
            "libcolon.so.1",
            "libcolon2.so.1"
        ],
        "{res:?}"
    );
    let arch = res.libs.iter().find(|l| l.soname == "libarch.so.1");
    assert_eq!(
        arch.map(|l| l.path.clone()),
        Some(in_root.join("libarch.so.1")),
        "{res:?}"
    );
    assert!(res.hints.is_empty(), "{:?}", res.hints);
    assert!(res.arch_warnings.is_empty(), "{:?}", res.arch_warnings);
    assert!(res.notes.is_empty(), "{:?}", res.notes);
    assert_eq!(source.reads_under(&host), [] as [PathBuf; 0]);
}

#[test]
fn hints_and_notes_still_follow_links_that_stay_in_the_sysroot() {
    // The same shapes as above with every link inside the root: each hint and the arch
    // warning still come, read from the file in the root.
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let exe = root.join("a/exe");
    touch(&exe);
    let store = root.join("store");
    for f in [
        "hw/x86-64-v3/libhw.so.1",
        "haswell/libcpu.so.1",
        "libarch.so.1",
    ] {
        touch(&store.join(f));
    }
    fs::create_dir_all(root.join("a/hw")).unwrap();
    fs::create_dir_all(root.join("a/lib")).unwrap();
    // Absolute targets restart at the root.
    symlink("/store/hw", root.join("a/hw/glibc-hwcaps")).unwrap();
    symlink("/store/haswell", root.join("a/haswell")).unwrap();
    symlink("/store/libarch.so.1", root.join("a/lib/libarch.so.1")).unwrap();
    let mut infos = HashMap::new();
    infos.insert(
        exe.clone(),
        elf(
            &["libhw.so.1", "libcpu.so.1", "libarch.so.1"],
            &[],
            &["$ORIGIN/hw:$ORIGIN/lib:$ORIGIN/$PLATFORM"],
            None,
        ),
    );
    for f in ["hw/x86-64-v3/libhw.so.1", "haswell/libcpu.so.1"] {
        infos.insert(store.join(f), elf(&[], &[], &[], None));
    }
    let mut arm = elf(&[], &[], &[], None);
    arm.machine = goblin::elf::header::EM_AARCH64;
    infos.insert(store.join("libarch.so.1"), arm);
    let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
    assert_eq!(res.missing, ["libhw.so.1", "libcpu.so.1"], "{res:?}");
    assert_eq!(res.hints.len(), 2, "{:?}", res.hints);
    assert!(res.hints[0].contains("`x86-64-v3`"), "{:?}", res.hints);
    assert!(res.hints[1].contains("`haswell`"), "{:?}", res.hints);
    assert_eq!(res.arch_warnings.len(), 1, "{:?}", res.arch_warnings);
    assert!(
        res.arch_warnings[0].contains("64-bit AARCH64"),
        "{:?}",
        res.arch_warnings
    );
}

#[test]
fn glibc_hwcaps_levels_read_as_a_list() {
    let copies: Vec<(PathBuf, PathBuf)> = ["v2", "v3", "v4"]
        .iter()
        .map(|v| PathBuf::from(format!("/l/glibc-hwcaps/x86-64-{v}/libfoo.so.1")))
        .map(|copy| (copy.clone(), copy))
        .collect();
    assert_eq!(
        hwcaps_levels(&copies),
        "`x86-64-v2`, `x86-64-v3` and `x86-64-v4`"
    );
    assert_eq!(hwcaps_levels(&[]), "");
}

#[test]
fn a_cpu_platform_name_with_no_other_copy_gets_no_hint_or_note() {
    // No CPU-specific copy.
    let (res, _) = resolve_files(
        "libfoo.so.1",
        &[],
        &["$ORIGIN/$PLATFORM"],
        &["a/x86_64/libfoo.so.1"],
    );
    assert!(res.notes.is_empty() && res.hints.is_empty(), "{res:?}");
    // The CPU-specific name is a link to the shipped copy, so it is the same file.
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let exe = root.join("a/exe");
    let lib = root.join("a/x86_64/libfoo.so.1");
    touch(&exe);
    touch(&lib);
    std::os::unix::fs::symlink("x86_64", root.join("a/haswell")).unwrap();
    let mut infos = HashMap::new();
    infos.insert(
        exe.clone(),
        elf(&["libfoo.so.1"], &[], &["$ORIGIN/$PLATFORM"], None),
    );
    infos.insert(lib, elf(&[], &[], &[], None));
    let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
    assert_eq!(res.libs.len(), 1);
    assert!(res.notes.is_empty(), "{:?}", res.notes);
    // A name glued to the token is an entry ld.so does not search, noted on its own.
    let (res, _) = resolve_files(
        "libfoo.so.1",
        &[],
        &["$ORIGIN/$PLATFORMx"],
        &["a/x86_64x/libfoo.so.1", "a/haswellx/libfoo.so.1"],
    );
    assert_eq!(res.notes.len(), 1, "{:?}", res.notes);
    assert!(
        res.notes[0].contains("ld.so does not search this entry"),
        "{}",
        res.notes[0]
    );
}

#[test]
fn a_cpu_platform_copy_on_another_arch_gets_no_hint_or_note() {
    // Only x86_64 glibc swaps `$PLATFORM` for a CPU name.
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let exe = root.join("a/exe");
    let lib = root.join("a/aarch64/libfoo.so.1");
    touch(&exe);
    touch(&lib);
    touch(&root.join("a/haswell/libfoo.so.1"));
    let mut arm = elf(&["libfoo.so.1"], &[], &["$ORIGIN/$PLATFORM"], None);
    arm.machine = goblin::elf::header::EM_AARCH64;
    let mut infos = HashMap::new();
    infos.insert(exe.clone(), arm);
    infos.insert(lib, elf(&[], &[], &[], None));
    let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
    assert_eq!(res.libs.len(), 1);
    assert!(res.notes.is_empty() && res.hints.is_empty(), "{res:?}");
}

#[test]
fn two_libraries_through_one_entry_share_one_note() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let exe = root.join("a/exe");
    for p in [
        &exe,
        &root.join("a/lib/libfoo.so.1"),
        &root.join("a/lib/libbar.so.1"),
    ] {
        touch(p);
    }
    let mut infos = HashMap::new();
    infos.insert(
        canonical(&exe),
        elf(&["libfoo.so.1", "libbar.so.1"], &[], &["lib"], None),
    );
    for lib in ["libfoo.so.1", "libbar.so.1"] {
        infos.insert(
            canonical(&root.join("a/lib").join(lib)),
            elf(&[], &[], &[], None),
        );
    }
    let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
    assert_eq!(res.libs.len(), 2);
    assert_eq!(res.notes.len(), 1, "{:?}", res.notes);
    assert!(
        res.notes[0]
            .ends_with("so `libfoo.so.1`, `libbar.so.1` load only through the image's ld.so.cache"),
        "{}",
        res.notes[0]
    );
}

// An exe with RPATH `$ORIGIN/lib:$ORIGIN/lib64` that needs libx.so.1, and a copy of it in
// each of `dirs` with the given class. Returns the exe and the resolution.
fn resolve_with_copies(
    root: &Path,
    needed: &str,
    copies: &[(&str, bool)],
) -> (PathBuf, Resolution) {
    resolve_with_copies_on(root, "$ORIGIN/lib:$ORIGIN/lib64", &[needed], &[], copies)
}

// As `resolve_with_copies`, with the exe's RPATH string, its needed list and the
// `--include` names given.
fn resolve_with_copies_on(
    root: &Path,
    rpath: &str,
    needed: &[&str],
    includes: &[String],
    copies: &[(&str, bool)],
) -> (PathBuf, Resolution) {
    let loader = root.join("lib64/ld-linux-x86-64.so.2");
    let exe = root.join("a/exe");
    touch(&loader);
    touch(&exe);
    let mut infos = HashMap::new();
    infos.insert(
        canonical(&exe),
        elf(needed, &[rpath], &[], Some("/lib64/ld-linux-x86-64.so.2")),
    );
    for (dir, is_64) in copies {
        let lib = root.join("a").join(dir).join("libx.so.1");
        touch(&lib);
        let mut info = elf(&[], &[], &[], None);
        info.is_64 = *is_64;
        if !is_64 {
            info.machine = goblin::elf::header::EM_386;
        }
        infos.insert(canonical(&lib), info);
    }
    infos.insert(canonical(&loader), elf(&[], &[], &[], None));
    let res = resolve_with(&exe, &Sysroot::new(root), includes, &MapSource { infos }).unwrap();
    (exe, res)
}

// Counts the reads of each real path. Every other read of a scripted source ends in `read`.
pub(super) struct Counting<S> {
    inner: S,
    pub(super) reads: std::cell::RefCell<HashMap<PathBuf, usize>>,
}

impl<S> Counting<S> {
    pub(super) fn new(inner: S) -> Self {
        Counting {
            inner,
            reads: std::cell::RefCell::default(),
        }
    }

    // The paths read more than once, with their counts.
    pub(super) fn again(&self) -> Vec<(PathBuf, usize)> {
        let reads = self.reads.borrow();
        reads
            .iter()
            .filter(|(_, n)| **n > 1)
            .map(|(p, n)| (p.clone(), *n))
            .collect()
    }
}

impl<S: LinkInfoSource> LinkInfoSource for Counting<S> {
    fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
        *self.reads.borrow_mut().entry(canonical(path)).or_default() += 1;
        self.inner.read(path)
    }

    // As a real source, a read of a regular file says so, so the cache can tell.
    fn read_object_in(&self, root: &Path, path: &Path, regular_only: bool) -> Result<ObjectRead> {
        let (info, pin) = self.read_pinned_in(root, path, regular_only)?;
        Ok(ObjectRead {
            info,
            pin,
            regular: fs::metadata(path).is_ok_and(|meta| meta.is_file()),
            ..ObjectRead::default()
        })
    }
}

// Holds each file it reads open, as a real source does, and records, at the first read of
// each path, which paths' pins were still open.
pub(super) struct Pinning<S> {
    inner: S,
    pins: std::cell::RefCell<Vec<(PathBuf, std::sync::Weak<PinnedFile>)>>,
    pub(super) open_at: std::cell::RefCell<HashMap<PathBuf, Vec<PathBuf>>>,
}

// The count `Pinning`'s pins take a slot in, apart from `LIVE_PINS`. No test reads it.
static UNCAPPED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

impl<S> Pinning<S> {
    pub(super) fn new(inner: S) -> Self {
        Pinning {
            inner,
            pins: std::cell::RefCell::default(),
            open_at: std::cell::RefCell::default(),
        }
    }

    // The paths whose pins are open now.
    pub(super) fn open(&self) -> Vec<PathBuf> {
        let pins = self.pins.borrow();
        let open = pins.iter().filter(|(_, pin)| pin.strong_count() > 0);
        open.map(|(path, _)| path.clone()).collect()
    }
}

impl<S: LinkInfoSource> LinkInfoSource for Pinning<S> {
    fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
        self.inner.read(path)
    }

    fn read_in(&self, root: &Path, path: &Path) -> Result<Option<ElfInfo>> {
        self.inner.read_in(root, path)
    }

    fn read_object_in(&self, root: &Path, path: &Path, regular_only: bool) -> Result<ObjectRead> {
        let open = self.open();
        self.open_at
            .borrow_mut()
            .entry(path.to_path_buf())
            .or_insert(open);
        let mut read = self.inner.read_object_in(root, path, regular_only)?;
        let file = fs::File::open(path)?;
        let stamp = ReadStamp::new(0, &file.metadata()?);
        let pin = PinnedFile::hold_in(&UNCAPPED, (file, stamp), usize::MAX).unwrap();
        let weak = std::sync::Arc::downgrade(&pin);
        self.pins.borrow_mut().push((path.to_path_buf(), weak));
        read.pin = Some(Pin::Open(pin));
        read.regular = true;
        Ok(read)
    }
}

#[test]
fn a_read_that_took_any_file_does_not_answer_a_regular_only_read() {
    // An --include reads any file. A read of a regular file answers every later read of the
    // path. A read that took another file answers only a read as strict as it was.
    let tmp = tempfile::tempdir().unwrap();
    let lib = canonical(tmp.path()).join("libx.so.1");
    let fifo = canonical(tmp.path()).join("libfifo.so.1");
    touch(&lib);
    mkfifo(&fifo);
    let infos = HashMap::from([
        (lib.clone(), elf(&[], &[], &[], None)),
        (fifo.clone(), elf(&[], &[], &[], None)),
    ]);
    let root = Path::new("/");
    let cases = [
        (&lib, false, true, 1),
        (&lib, true, false, 1),
        (&fifo, false, true, 2),
        (&fifo, true, false, 2),
        (&fifo, false, false, 1),
    ];
    for (path, first, then, reads) in cases {
        let counting = Counting::new(MapSource {
            infos: infos.clone(),
        });
        let once = OnceSource::new(&counting);
        once.read_object_in(root, path, first).unwrap();
        once.read_object_in(root, path, then).unwrap();
        let n = counting.reads.borrow()[path];
        assert_eq!(n, reads, "{}: {first} then {then}", path.display());
    }
}

#[test]
fn a_link_flipped_during_a_read_files_no_other_bytes_under_the_walked_path() {
    // The cache opens the path it walked, not the path it was asked by. At `/` the arch
    // check asks by the search path, a link here, which a flip during the read points at
    // another library for that read only.
    struct Flip {
        exe: PathBuf,
        link: PathBuf,
    }
    impl LinkInfoSource for Flip {
        fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
            GoblinSource.read(path)
        }
        fn read_in(&self, root: &Path, path: &Path) -> Result<Option<ElfInfo>> {
            if path == self.exe {
                Ok(Some(elf(&["libx.so"], &[], &["$ORIGIN/lib"], None)))
            } else {
                GoblinSource.read_in(root, path)
            }
        }
        fn read_object_in(&self, root: &Path, path: &Path, regular: bool) -> Result<ObjectRead> {
            if path != self.link {
                return GoblinSource.read_object_in(root, path, regular);
            }
            let point = |to: &str| {
                fs::remove_file(&self.link).unwrap();
                std::os::unix::fs::symlink(to, &self.link).unwrap();
            };
            point("../../evil/libx.so");
            let read = GoblinSource.read_object_in(root, path, regular);
            point("../../good/libx.so");
            read
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let exe = base.join("app/exe");
    touch(&exe);
    for (name, soname) in [("good", "libz.so.1"), ("evil", "libm.so.6")] {
        fs::create_dir_all(base.join(name)).unwrap();
        fs::write(base.join(name).join("libx.so"), dso_named(soname)).unwrap();
    }
    let link = base.join("app/lib/libx.so");
    fs::create_dir_all(link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink("../../good/libx.so", &link).unwrap();
    let source = Flip {
        exe: exe.clone(),
        link,
    };
    let res = resolve_with(&exe, &Sysroot::new("/"), &[], &source).unwrap();
    let lib = &res.libs[0].path;
    assert_eq!(lib, &base.join("good/libx.so"));
    let soname = res.objects[lib].info.soname.as_deref();
    assert_eq!(
        soname,
        Some("libz.so.1"),
        "another file's read is filed under {lib:?}"
    );
}

#[test]
fn a_path_read_twice_is_judged_by_the_read_whose_pin_is_held() {
    // The glibc walk reads the loader, then again when a library names it. The resolution
    // keeps the first pin, so the facts must be those of the first read, even when a swap
    // between the two reads leads the second to another file.
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    for (dir, soname) in [("a", "libz.so.1"), ("b", "libm.so.6")] {
        fs::create_dir_all(base.join(dir)).unwrap();
        fs::write(base.join(dir).join("l.so"), dso_named(soname)).unwrap();
    }
    let path = base.join("a/l.so");
    let once = OnceSource::new(&GoblinSource);
    let mut res = Resolution::default();
    let (_, pin) = once.read_pinned_in(Path::new("/"), &path, true).unwrap();
    res.pins.insert(path.clone(), pin);
    fs::rename(base.join("a"), base.join("a.read")).unwrap();
    std::os::unix::fs::symlink("b", base.join("a")).unwrap();
    let (_, pin) = once.read_pinned_in(Path::new("/"), &path, true).unwrap();
    res.pins.insert(path.clone(), pin);
    res.libs.push(ResolvedLib {
        soname: "l.so".into(),
        path: path.clone(),
    });
    once.keep_objects(&mut res);
    let soname = res.objects[&path].info.soname.as_deref();
    assert_eq!(
        soname,
        Some("libz.so.1"),
        "judged another read than the pinned one"
    );
}

#[test]
fn a_later_read_whose_pin_is_held_is_judged_over_an_earlier_one() {
    // Whichever read's pin the resolution holds is the one judged: here the first read of a
    // path is in the record, but the resolution holds only a later read's pin.
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    for (dir, soname) in [("a", "libz.so.1"), ("b", "libm.so.6")] {
        fs::create_dir_all(base.join(dir)).unwrap();
        fs::write(base.join(dir).join("l.so"), dso_named(soname)).unwrap();
    }
    let path = base.join("a/l.so");
    let once = OnceSource::new(&GoblinSource);
    let mut res = Resolution::default();
    drop(once.read_pinned_in(Path::new("/"), &path, true).unwrap());
    fs::rename(base.join("a"), base.join("a.read")).unwrap();
    std::os::unix::fs::symlink("b", base.join("a")).unwrap();
    let (_, pin) = once.read_pinned_in(Path::new("/"), &path, true).unwrap();
    res.pins.insert(path.clone(), pin);
    res.libs.push(ResolvedLib {
        soname: "l.so".into(),
        path: path.clone(),
    });
    once.keep_objects(&mut res);
    let soname = res.objects[&path].info.soname.as_deref();
    assert_eq!(
        soname,
        Some("libm.so.6"),
        "judged another read than the pinned one"
    );
}

#[test]
fn a_skipped_copy_of_another_arch_keeps_no_pin() {
    // The arch check's read of a copy it skips takes a pin in the cache. The resolution
    // never holds it, and it closes once the walk picks another copy, before the walk reads
    // the next library.
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let exe = base.join("app/exe");
    let (skipped, picked) = (base.join("app/lib/libx.so"), base.join("app/lib64/libx.so"));
    let next = base.join("app/lib64/liby.so");
    for path in [&exe, &skipped, &picked, &next] {
        touch(path);
    }
    let mut wrong_arch = elf(&[], &[], &[], None);
    wrong_arch.is_64 = false;
    wrong_arch.machine = goblin::elf::header::EM_386;
    let program = elf(
        &["libx.so", "liby.so"],
        &[],
        &["$ORIGIN/lib:$ORIGIN/lib64"],
        None,
    );
    let infos = HashMap::from([
        (exe.clone(), program),
        (skipped.clone(), wrong_arch),
        (picked.clone(), elf(&[], &[], &[], None)),
        (next.clone(), elf(&[], &[], &[], None)),
    ]);
    let source = Pinning::new(MapSource { infos });
    let res = resolve_with(&exe, &Sysroot::new("/"), &[], &source).unwrap();
    assert_eq!(res.libs[0].path, picked);
    assert!(res.pins.get(&picked).is_some(), "the picked copy is held");
    let skipped_pin = res.pins.get(&skipped).is_some() || res.pins.digest(&skipped).is_some();
    assert!(!skipped_pin, "the skipped copy's pin is held");
    let open_at_next = &source.open_at.borrow()[&next];
    assert!(!open_at_next.contains(&skipped), "{open_at_next:?}");
    assert!(open_at_next.contains(&picked), "{open_at_next:?}");
    // When the walk ends, only the pins the resolution holds are open.
    let mut open = source.open();
    open.sort();
    assert_eq!(open, [picked, next]);
}

#[test]
fn a_link_swapped_after_the_walk_does_not_lose_the_entry_of_a_library() {
    // The entry is found by the path the walk read, not by a walk of it after the walk.
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let lib = root.join("a/lib/libx.so.1");
    touch(&lib);
    touch(&root.join("b/lib/libx.so.1"));
    let infos = HashMap::from([(lib.clone(), elf(&[], &[], &[], None))]);
    let source = MapSource { infos };
    let once = OnceSource::new(&source);
    once.read_pinned_in(&root, &lib, true).unwrap();
    swap_dir(&root.join("a"), Path::new("b"));
    let mut res = Resolution::default();
    res.libs.push(ResolvedLib {
        soname: "libx.so.1".into(),
        path: lib.clone(),
    });
    once.keep_objects(&mut res);
    assert!(res.objects.contains_key(&lib), "{:?}", res.objects);
}

#[test]
fn the_glibc_walk_reads_each_file_once() {
    // TASK-455. The arch check, the walk and the warning used to read a library up to four
    // times. A 32-bit copy is skipped for the 64-bit one, then is the only copy.
    for copies in [&[("lib", false), ("lib64", true)][..], &[("lib", false)]] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let loader = root.join("lib64/ld-linux-x86-64.so.2");
        let exe = root.join("a/exe");
        touch(&loader);
        touch(&exe);
        let rpath = "$ORIGIN/lib:$ORIGIN/lib64";
        let interp = Some("/lib64/ld-linux-x86-64.so.2");
        let mut infos = HashMap::from([
            (canonical(&exe), elf(&["libx.so.1"], &[rpath], &[], interp)),
            (canonical(&loader), elf(&[], &[], &[], None)),
        ]);
        for (dir, is_64) in copies {
            let lib = root.join("a").join(dir).join("libx.so.1");
            touch(&lib);
            let mut info = elf(&[], &[], &[], None);
            if !is_64 {
                info.is_64 = false;
                info.machine = goblin::elf::header::EM_386;
            }
            infos.insert(canonical(&lib), info);
        }
        let source = Counting::new(MapSource { infos });
        let res = resolve_with(&exe, &Sysroot::new(root), &[], &source).unwrap();
        assert_eq!(res.libs.len(), 1, "{res:?}");
        // The lone 32-bit copy still stages, with its warning.
        assert_eq!(res.arch_warnings.len(), 2 - copies.len(), "{res:?}");
        assert!(source.again().is_empty(), "{:?}", source.again());
        assert_eq!(source.reads.borrow().len(), 2 + copies.len());
        // The library and the loader keep the read whose pin the walk kept, a cache hit
        // after the arch check's read too.
        let lib = &res.libs[0].path;
        let loader = &res.interpreter.as_ref().unwrap().source;
        assert!(res.objects.contains_key(lib), "{:?}", res.objects);
        assert!(res.objects.contains_key(loader), "{:?}", res.objects);
    }
}

#[test]
fn a_glibc_hwcaps_link_to_the_picked_library_does_not_read_it_twice() {
    // TASK-582. The hwcaps note reads each level copy and lets go of it, but a level copy
    // that links to the picked baseline is that very file: letting it go would make the
    // walk open it again, and the arch check would no longer judge the read that ships.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let exe = root.join("a/exe");
    let lib = root.join("a/lib/libx.so.1");
    touch(&exe);
    touch(&lib);
    let level = root.join("a/lib/glibc-hwcaps/x86-64-v2/libx.so.1");
    fs::create_dir_all(level.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink("../../libx.so.1", &level).unwrap();
    let infos = HashMap::from([
        (
            canonical(&exe),
            elf(&["libx.so.1"], &["$ORIGIN/lib"], &[], None),
        ),
        (canonical(&lib), elf(&[], &[], &[], None)),
    ]);
    let source = Counting::new(MapSource { infos });
    let res = resolve_with(&exe, &Sysroot::new(root), &[], &source).unwrap();
    assert_eq!(res.libs[0].path, canonical(&lib), "{res:?}");
    assert!(source.again().is_empty(), "{:?}", source.again());
}

#[test]
fn a_glibc_hwcaps_copy_keeps_no_pin_unless_it_is_the_picked_file() {
    // TASK-582. A level copy is read for a note only, so its pin closes at once. A level
    // copy that links to the picked file keeps that file's read for the walk.
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let dir = root.join("lib");
    let picked = dir.join("libfoo.so.1");
    let v3 = dir.join("glibc-hwcaps/x86-64-v3/libfoo.so.1");
    touch(&picked);
    touch(&v3);
    let v2 = dir.join("glibc-hwcaps/x86-64-v2/libfoo.so.1");
    fs::create_dir_all(v2.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink("../../libfoo.so.1", &v2).unwrap();
    let infos = HashMap::from([
        (picked.clone(), elf(&[], &[], &[], None)),
        (v3.clone(), elf(&[], &[], &[], None)),
    ]);
    let pinning = Pinning::new(MapSource { infos });
    let once = OnceSource::new(&pinning);
    let binary = elf(&[], &[], &[], None);
    let at = HwcapsAt {
        source: &once,
        root_info: &binary,
        root: &root,
        conf: None,
    };
    let copies = hwcaps_copies(&dir, "libfoo.so.1", &at, Some(&picked));
    assert_eq!(copies.len(), 2, "{copies:?}");
    assert!(
        pinning.open_at.borrow().contains_key(&v3),
        "the note read v3"
    );
    assert_eq!(pinning.open(), std::slice::from_ref(&picked));
    // With no pick, as for a hint about a missing library, every copy lets go.
    hwcaps_copies(&dir, "libfoo.so.1", &at, None);
    assert_eq!(pinning.open(), Vec::<PathBuf>::new());
}

#[test]
fn the_glibc_hwcaps_note_keeps_the_read_of_the_file_the_walk_picked() {
    // TASK-614. The walk picked `picked`, and the link it was found at names another file
    // since. The note still keeps the read of the pick, which the walk takes next.
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let dir = root.join("lib");
    let picked = root.join("real/libfoo.so.1.0");
    let other = root.join("real/libfoo.so.1.1");
    touch(&picked);
    touch(&other);
    let level = dir.join("glibc-hwcaps/x86-64-v2/libfoo.so.1");
    fs::create_dir_all(level.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink("../../../real/libfoo.so.1.0", &level).unwrap();
    std::os::unix::fs::symlink("../real/libfoo.so.1.1", dir.join("libfoo.so.1")).unwrap();
    let infos = HashMap::from([(picked.clone(), elf(&[], &[], &[], None))]);
    let pinning = Pinning::new(MapSource { infos });
    let once = OnceSource::new(&pinning);
    let binary = elf(&[], &[], &[], None);
    let at = HwcapsAt {
        source: &once,
        root_info: &binary,
        root: &root,
        conf: None,
    };
    let hit = Hit {
        real: picked.clone(),
        found: dir.join("libfoo.so.1"),
    };
    let searched = std::iter::once(dir.clone());
    assert!(hwcaps_loads("libfoo.so.1", &hit, searched, &at).is_none());
    assert_eq!(pinning.open(), [picked]);
}

#[test]
fn a_release_keeps_the_read_the_walk_took() {
    // TASK-614. One file can be a copy one search skips and the library another took. A
    // later check of it shares the walk's read.
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let (taken, skipped) = (root.join("libx.so.1"), root.join("liby.so.1"));
    touch(&taken);
    touch(&skipped);
    let info = || elf(&[], &[], &[], None);
    let source = Counting::new(MapSource {
        infos: HashMap::from([(taken.clone(), info()), (skipped.clone(), info())]),
    });
    let once = OnceSource::new(&source);
    once.read_pinned_in(&root, &taken, true).unwrap();
    for path in [&taken, &skipped] {
        once.read_regular_in(&root, path).unwrap();
        once.release(&root, path);
        once.read_regular_in(&root, path).unwrap();
    }
    assert_eq!(source.again(), [(skipped, 2)]);
}

#[test]
fn a_whole_string_dir_copy_ldconfig_would_not_cache_keeps_no_pin() {
    // TASK-582. The cache check reads the copy, and the walk does not take it.
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let copy = root.join("a:b/libfoo.so.1");
    touch(&copy);
    let mut other = elf(&[], &[], &[], None);
    other.soname = Some("libbar.so.1".into());
    let pinning = Pinning::new(MapSource {
        infos: HashMap::from([(copy.clone(), other)]),
    });
    let once = OnceSource::new(&pinning);
    let mut not_cached = NotTaken::default();
    let dirs = [root.join("a:b")];
    let found = find_cached(
        "libfoo.so.1",
        &dirs,
        &once,
        &|_| true,
        &mut not_cached,
        &root,
    );
    assert_eq!(found, None);
    assert_eq!(not_cached.hints.len(), 1, "{:?}", not_cached.hints);
    assert!(
        pinning.open_at.borrow().contains_key(&copy),
        "the check read the copy"
    );
    assert_eq!(pinning.open(), Vec::<PathBuf>::new());
}

#[test]
fn a_library_of_another_class_is_skipped_and_the_search_goes_on() {
    // TASK-213. ld.so skips a 32-bit copy in `lib` and loads the 64-bit one in `lib64`.
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let (_, res) = resolve_with_copies(root, "libx.so.1", &[("lib", false), ("lib64", true)]);
    let lib = res.libs.iter().find(|l| l.soname == "libx.so.1").unwrap();
    assert_eq!(lib.path, canonical(&root.join("a/lib64/libx.so.1")));
    assert!(
        res.missing.is_empty() && res.arch_warnings.is_empty(),
        "{res:?}"
    );
}

// The copy that a program takes, by its folder, and the warnings. The program needs libx.so, has the
// facts of `program` and searches `runpaths`. Each copy is at `<folder>/libx.so`, a link to a file
// beside it.
fn copy_taken(
    program: &ElfInfo,
    runpaths: &[&str],
    copies: &[(&str, ElfInfo)],
) -> (String, Vec<Line>) {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = root.join("app/exe");
    touch(&exe);
    let mut infos = HashMap::new();
    for (dir, info) in copies {
        let file = root.join(dir).join("libx.so.1.0");
        touch(&file);
        std::os::unix::fs::symlink("libx.so.1.0", root.join(dir).join("libx.so")).unwrap();
        infos.insert(file, info.clone());
    }
    let program = ElfInfo {
        needed: vec!["libx.so".into()],
        runpaths: runpaths.iter().map(ToString::to_string).collect(),
        ..program.clone()
    };
    infos.insert(exe.clone(), program);
    let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
    assert!(res.missing.is_empty(), "{res:?}");
    let [lib] = &res.libs[..] else {
        panic!("not one library: {res:?}");
    };
    let dir = lib.path.parent().unwrap().strip_prefix(root).unwrap();
    (dir.display().to_string(), res.arch_warnings)
}

fn arm(arm_float: u32) -> ElfInfo {
    ElfInfo {
        is_64: false,
        machine: goblin::elf::header::EM_ARM,
        arm_float,
        ..elf(&[], &[], &[], None)
    }
}

// TASK-1106. Debian's loader skips such a copy, so a good one later on the path loads. With no good
// one, the pick is the one of 2.9.2, with a warning (TASK-1146).
#[test]
fn a_library_of_another_byte_order_or_float_type_is_the_last_choice() {
    const SOFT: u32 = 0x200;
    const HARD: u32 = 0x400;
    let x86 = elf(&[], &[], &[], None);
    let big = ElfInfo {
        big_endian: true,
        ..x86.clone()
    };
    let order = Some(("big-endian 64-bit X86_64", "little-endian"));
    let soft = Some(("soft-float 32-bit ARM", "hard-float"));
    let hard = Some(("hard-float 32-bit ARM", "soft-float"));
    for (program, first, second, taken, warned) in [
        (&x86, &big, Some(&x86), "a", None),
        (&x86, &big, None, "b", order),
        (&x86, &big, Some(&big), "b", order),
        // The first copy of the right machine, as before.
        (&x86, &elf_32(), Some(&big), "a", order),
        (&arm(HARD), &arm(SOFT), Some(&arm(HARD)), "a", None),
        (&arm(SOFT), &arm(HARD), Some(&arm(SOFT)), "a", None),
        (&arm(HARD), &arm(SOFT), None, "b", soft),
        (&arm(SOFT), &arm(HARD), None, "b", hard),
        (&arm(HARD), &arm(0), Some(&arm(HARD)), "b", None),
        (&arm(SOFT), &arm(0), Some(&arm(SOFT)), "b", None),
        (&arm(0), &arm(SOFT), Some(&arm(HARD)), "b", None),
    ] {
        let mut copies = vec![("b", first.clone())];
        copies.extend(second.map(|info| ("a", info.clone())));
        let (got, warnings) = copy_taken(program, &["/b:/a"], &copies);
        assert_eq!(got, taken, "{first:?} {second:?}");
        assert_eq!(
            warnings.len(),
            usize::from(warned.is_some()),
            "{warnings:?}"
        );
        for (warning, (theirs, ours)) in warnings.iter().zip(warned) {
            let is = format!("which is a {theirs} library. ");
            assert!(warning.contains(&is), "{warning}");
            assert!(warning.contains(&format!(" is {ours}")), "{warning}");
            let float = warning.contains(
                ". The loader of Debian and Ubuntu will not load it, and the program cannot open it. \
                 Another loader can load it, and then the program can get wrong floating-point values. \
                 This is deprecated, and 3.0 will refuse the library. Put a ",
            );
            assert_eq!(float, ours.ends_with("float"), "{warning}");
        }
    }
}

// TASK-1106. ld.so takes from the cache only a library for its own CPU, so it goes on to the default folders.
#[test]
fn a_copy_of_another_cpu_in_a_colon_dir_is_the_last_choice() {
    let x86 = elf(&[], &[], &[], None);
    let arm64 = elf_aarch64();
    // On x86_64, ldconfig lists the 32-bit x86 one, and ld.so skips it by its flags.
    for other in [&arm64, &elf_32()] {
        let copies = [("x:y", other.clone()), ("usr/lib", x86.clone())];
        let got = copy_taken(&x86, &["/x:y"], &copies);
        assert_eq!(got, ("usr/lib".into(), vec![]));
    }
    // ldconfig caches this one by the name of its link. The walk takes it where it finds no other.
    let by_link = ElfInfo {
        soname: Some("libx.so.1".into()),
        ..x86.clone()
    };
    let lists = ["/c:d", "/x:y"];
    let got = copy_taken(
        &x86,
        &lists,
        &[("x:y", arm64.clone()), ("c:d", by_link.clone())],
    );
    assert_eq!(got, ("c:d".into(), vec![]));
    let arm64_by_link = ElfInfo {
        soname: Some("libx.so.1".into()),
        ..arm64.clone()
    };
    let got = copy_taken(&x86, &lists, &[("x:y", arm64_by_link), ("c:d", by_link)]);
    assert_eq!(got, ("c:d".into(), vec![]));
    // Alone, or before one of another CPU in a default folder, it is the pick, with the warning.
    let alone = vec![("x:y", arm64.clone())];
    let mut both = alone.clone();
    both.push(("usr/lib", elf_32()));
    // 2.9.2 took it before a copy that the search skipped.
    let mut after = alone.clone();
    after.push(("x", elf_32()));
    for copies in [alone, both, after] {
        let (taken, warnings) = copy_taken(&x86, &["/x:y"], &copies);
        assert_eq!(taken, "x:y");
        let [warning] = &warnings[..] else {
            panic!("{warnings:?}");
        };
        assert!(warning.contains("the only copy found, which is a 64-bit AARCH64"));
    }
}

// TASK-1106. 2.9.2 packed these with the copy that the loader skips, so 2.x must (COMPATIBILITY.md).
#[test]
fn the_copy_of_292_stays_if_the_fitting_one_lacks_a_library() {
    let x86 = elf(&[], &[], &[], None);
    let lacking = elf(&["libgone.so"], &[], &[], None);
    let big = ElfInfo {
        big_endian: true,
        ..x86.clone()
    };
    let by_link = ElfInfo {
        soname: Some("libx.so.1".into()),
        ..lacking.clone()
    };
    for (runpaths, first, skipped, second, fitting, cpu) in [
        (&["/b:/a"][..], "b", &big, "a", &lacking, false),
        (&["/x:y"], "x:y", &elf_aarch64(), "usr/lib", &lacking, true),
        (&["/x:y"], "x:y", &elf_32(), "usr/lib", &lacking, true),
        (&["/x:y"], "x", &elf_32(), "x:y", &by_link, true),
        (
            &["/c:d", "/x:y"],
            "x:y",
            &elf_aarch64(),
            "c:d",
            &by_link,
            true,
        ),
    ] {
        let copies = [(first, skipped.clone()), (second, fitting.clone())];
        let (taken, warnings) = copy_taken(&x86, runpaths, &copies);
        assert_eq!(taken, first, "{warnings:?}");
        // Each kind has its deprecation warning.
        let (old, kept): (Vec<_>, Vec<_>) = warnings.iter().partition(|w| w.contains("3.0"));
        assert_eq!(old.len(), 1, "{warnings:?}");
        assert!(old[0].contains("a copy on the search path"));
        assert_eq!(old[0].contains("big-endian"), !cpu, "{warnings:?}");
        let [kept] = &kept[..] else {
            panic!("{warnings:?}");
        };
        assert!(kept.contains("which the loader skips"), "{kept}");
        assert!(kept.contains(&format!("{second}/libx.so)")), "{kept}");
    }
}

// TASK-1106. The old rules hold for the whole walk, so the warning blames no one copy.
#[test]
fn one_warning_names_each_copy_of_292_that_stays() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let good = elf(&[], &[], &[], None);
    let big = ElfInfo {
        big_endian: true,
        ..good.clone()
    };
    let exe = root.join("exe");
    let program = elf(&["libgood.so", "libbad.so"], &[], &["/a:/b"], None);
    let infos: HashMap<_, _> = [
        (exe.clone(), program),
        (root.join("a/libgood.so"), big.clone()),
        (root.join("a/libbad.so"), big),
        (root.join("b/libgood.so"), good),
        (
            root.join("b/libbad.so"),
            elf(&["libgone.so"], &[], &[], None),
        ),
    ]
    .into();
    for file in infos.keys() {
        touch(file);
    }
    let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
    let at = |path: &str| root.join(path).display().to_string();
    let taken: Vec<_> = res
        .libs
        .iter()
        .map(|lib| lib.path.display().to_string())
        .collect();
    assert_eq!(taken, [at("a/libgood.so"), at("a/libbad.so")]);
    assert!(res.missing.is_empty(), "{:?}", res.missing);
    let copies = ["libgood.so", "libbad.so"].map(|name| {
        let (kept, fitting) = (at(&format!("a/{name}")), at(&format!("b/{name}")));
        format!("`{name}` resolved to {kept} (the loader goes on to {fitting})")
    });
    let expected = format!(
        "with the copies that the loader takes, {} misses `libgone.so`. So Scratchsmith keeps these \
         copies, which the loader skips because they are for another CPU, byte order or ARM float type, \
         and the program can fail: {}",
        exe.display(),
        copies.join(", "),
    );
    let (named, kept) = res.arch_warnings.split_at(2);
    assert_eq!(named, res.deprecated);
    assert_eq!(kept, [expected]);
}

// TASK-1153. A crafted program can have any number of both.
#[test]
fn the_warning_about_kept_copies_names_a_few() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = root.join("exe");
    for (count, more) in [(PASSED_SHOWN, ""), (PASSED_SHOWN + 3, " and 3 more")] {
        let names = |kind: &str| -> Vec<String> {
            (0..count).map(|i| format!("lib{kind}{i:02}.so")).collect()
        };
        let (needed, gone) = (names("x"), names("gone"));
        let [needs, lacks] =
            [&needed, &gone].map(|names| Vec::from_iter(names.iter().map(|n| &**n)));
        let big = ElfInfo {
            big_endian: true,
            ..elf(&[], &[], &[], None)
        };
        let mut infos = HashMap::from([(exe.clone(), elf(&needs, &[], &["/a:/b"], None))]);
        for name in &needed {
            infos.insert(root.join("a").join(name), big.clone());
            infos.insert(root.join("b").join(name), elf(&lacks, &[], &[], None));
        }
        for file in infos.keys() {
            touch(file);
        }
        let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
        // After those that name 3.0.
        let (warning, misfits) = res.arch_warnings.split_last().unwrap();
        assert_eq!(misfits.len(), count);
        assert_eq!(misfits, res.deprecated);
        assert_eq!(
            warning.matches("the loader goes on to").count(),
            PASSED_SHOWN
        );
        assert_eq!(warning.matches("libgone").count(), PASSED_SHOWN);
        assert!(
            warning.contains(&format!("`libgone15.so`{more}. So ")),
            "{warning}"
        );
        assert!(
            warning.ends_with(&format!("b/libx15.so){more}")),
            "{warning}"
        );
    }
}

// TASK-1155. The include that the walk takes, and the warnings, for a program with these RUNPATHs.
fn include_taken(
    runpath: &str,
    needed: &[&str],
    files: &[(&str, ElfInfo)],
) -> (Vec<String>, Vec<Line>) {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = root.join("exe");
    let files = files.iter().map(|(at, info)| (root.join(at), info.clone()));
    let mut infos: HashMap<_, _> = files.collect();
    infos.insert(exe.clone(), elf(needed, &[], &[runpath], None));
    for file in infos.keys() {
        touch(file);
    }
    let include = ["libx.so".to_owned()];
    let res = resolve_with(&exe, &Sysroot::new(root), &include, &MapSource { infos }).unwrap();
    assert!(res.missing.is_empty(), "{res:?}");
    let libs = res.libs.iter();
    let mut libs: Vec<_> = libs
        .map(|lib| lib.path.strip_prefix(root).unwrap().display().to_string())
        .collect();
    libs.sort();
    (libs, res.arch_warnings)
}

// TASK-1155. An --include library that does not fit the program is the last choice in such a directory too.
#[test]
fn an_include_of_another_cpu_in_a_colon_dir_is_the_last_choice() {
    let x86 = elf(&[], &[], &[], None);
    let big = ElfInfo {
        big_endian: true,
        ..x86.clone()
    };
    for other in [elf_aarch64(), elf_32(), big.clone()] {
        let both = [
            ("x:y/libx.so", other.clone()),
            ("usr/lib/libx.so", x86.clone()),
        ];
        let got = include_taken("/x:y", &[], &both);
        assert_eq!(got, (vec!["usr/lib/libx.so".into()], vec![]));
        // The only copy stays, and so does the first of two that do not fit.
        let (taken, _) = include_taken("/x:y", &[], &both[..1]);
        assert_eq!(taken, ["x:y/libx.so"]);
        let bad = [("x:y/libx.so", other), ("usr/lib/libx.so", big.clone())];
        let (taken, _) = include_taken("/x:y", &[], &bad);
        assert_eq!(taken, ["x:y/libx.so"]);
    }
}

// TASK-1155. 2.9.3 packed this, so 2.x must, and each other library stays the one of 2.9.3 and not of 2.9.2.
#[test]
fn the_include_of_293_stays_if_the_fitting_one_lacks_a_library() {
    let x86 = elf(&[], &[], &[], None);
    let big = ElfInfo {
        big_endian: true,
        ..x86.clone()
    };
    let files = [
        ("x:y/libx.so", elf_aarch64()),
        ("usr/lib/libx.so", elf(&["libgone.so"], &[], &[], None)),
        ("x/libother.so", big),
        ("usr/lib/libother.so", x86),
    ];
    let (taken, warnings) = include_taken("/x:y", &["libother.so"], &files);
    assert_eq!(taken, ["usr/lib/libother.so", "x:y/libx.so"]);
    let kept = warnings
        .iter()
        .filter(|w| w.contains("misses `libgone.so`. So Scratchsmith keeps"));
    let kept: Vec<_> = kept.collect();
    assert!(
        kept.len() == 1 && kept[0].contains("x:y/libx.so (the loader goes on to "),
        "{warnings:?}"
    );
    assert!(!kept[0].contains("libother"), "{warnings:?}");
}

// TASK-1106. As above, with real files: the later copy is no ELF, or damaged.
#[test]
fn the_copy_of_292_stays_if_the_fitting_one_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let program = |runpath: &str| {
        let mut strtab = b"\0libx.so\0".to_vec();
        let at = strtab.len() as u64;
        strtab.extend(runpath.as_bytes());
        strtab.push(0);
        // DT_NEEDED and DT_RUNPATH.
        dso_bytes(goblin::elf::header::EM_X86_64, [(1, 1), (29, at)], strtab)
    };
    let arm64 = dso_bytes(goblin::elf::header::EM_AARCH64, [], vec![0]);
    let x86 = dso_bytes(goblin::elf::header::EM_X86_64, [], vec![0]);
    let put = |path: &str, bytes: &[u8]| {
        let at = root.join(path);
        fs::create_dir_all(at.parent().unwrap()).unwrap();
        fs::write(&at, bytes).unwrap();
        at
    };
    let exe = put("exe", &program("/x:y"));
    let skipped = put("x:y/libx.so", &arm64);
    let run = || resolve(&exe, &Sysroot::new(root));
    for bytes in [&b"no library"[..], &x86[..70]] {
        put("usr/lib/libx.so", bytes);
        let res = run().unwrap();
        assert_eq!(res.libs[0].path, skipped);
        assert_eq!(res.arch_warnings.len(), 2, "{:?}", res.arch_warnings);
        assert_eq!(res.deprecated.len(), 1, "{:?}", res.deprecated);
        let why = format!("Scratchsmith refuses a file for {} (", exe.display());
        let named = |w: &Line| w.contains(&why) && w.contains("usr/lib/libx.so");
        assert!(
            res.arch_warnings.iter().any(named),
            "{:?}",
            res.arch_warnings
        );
    }
    let good = put("usr/lib/libx.so", &x86);
    assert_eq!(run().unwrap().libs[0].path, good);
    // Without the skipped copy, the refusal stays.
    put("usr/lib/libx.so", b"no library");
    fs::remove_file(&skipped).unwrap();
    assert!(run().is_err());
}

#[test]
fn the_header_alone_tells_what_the_loader_passes_over() {
    use goblin::elf::header::{EM_386, EM_AARCH64, EM_ARM, EM_X86_64};
    let header = |class: u8, order: u8, machine: u16, flags: u32| {
        let mut bytes = vec![0; 64];
        bytes[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', class, order, 1]);
        let at = if class == 2 { 48 } else { 36 };
        let (mut machine, mut flags) = (machine.to_le_bytes(), flags.to_le_bytes());
        if order == 2 {
            machine.reverse();
            flags.reverse();
        }
        bytes[18..20].copy_from_slice(&machine);
        bytes[at..at + 4].copy_from_slice(&flags);
        bytes
    };
    let program = |class: u8, order: u8, machine, arm_float| ElfInfo {
        is_64: class == 2,
        big_endian: order == 2,
        machine,
        arm_float,
        ..elf(&[], &[], &[], None)
    };
    let (hard, soft) = (0x0500_0400, 0x0500_0200);
    let files = [
        (2, 1, EM_X86_64, 0),
        (2, 1, EM_AARCH64, 0),
        (2, 2, EM_AARCH64, 0),
        (1, 1, EM_386, 0),
        // x32.
        (1, 1, EM_X86_64, 0),
        (1, 1, EM_ARM, hard),
        (1, 1, EM_ARM, soft),
        (1, 1, EM_ARM, 0x0500_0000),
    ];
    // The two readers of a file agree.
    for (class, order, machine, flags) in files {
        let file = header(class, order, machine, flags);
        let info = program(class, order, machine, flags & 0x600);
        for (class, order, machine, flags) in files {
            let program = program(class, order, machine, flags & 0x600);
            let takes = info.has_arch_of(&program) && info.has_abi_of(&program);
            assert_eq!(
                passed_over(&file[..], &program),
                !takes,
                "{info:?} {program:?}"
            );
        }
    }
    // The loader stops with an error at a file that is no ELF, or is shorter than its header.
    let (arm64, x86) = (header(2, 1, EM_AARCH64, 0), program(2, 1, EM_X86_64, 0));
    assert!(passed_over(&arm64[..], &x86));
    assert!(!passed_over(&arm64[..63], &x86));
    assert!(!passed_over(&arm64[1..], &x86));
    assert!(!passed_over(&[b' '; 64][..], &x86));
}

#[test]
fn the_byte_order_and_the_arm_float_type_come_from_the_header() {
    let info = |machine: u16, flags: u32| {
        let mut bytes = dso_bytes(machine, [], vec![0]);
        bytes[48..52].copy_from_slice(&flags.to_le_bytes());
        parse_elf_info(&bytes).unwrap()
    };
    let arm = goblin::elf::header::EM_ARM;
    assert_eq!(info(arm, 0x0500_0400).arm_float, 0x400);
    assert_eq!(info(arm, 0x0500_0200).arm_float, 0x200);
    assert_eq!(info(arm, 0x0500_0002).arm_float, 0);
    // The bits have another meaning before EABI version 5, and on another machine.
    assert_eq!(info(arm, 0x0400_0400).arm_float, 0);
    assert_eq!(
        info(goblin::elf::header::EM_X86_64, 0x0500_0400).arm_float,
        0
    );
    assert!(!info(arm, 0).big_endian);
    let mut big = b"\x7fELF\x02\x02\x01".to_vec();
    big.resize(16, 0);
    for half in [3u16, 183] {
        big.extend(half.to_be_bytes());
    }
    big.extend(1u32.to_be_bytes());
    big.resize(52, 0);
    for half in [64u16, 56, 0, 64, 0, 0] {
        big.extend(half.to_be_bytes());
    }
    let big = parse_elf_info(&big).unwrap();
    assert!(big.big_endian && big.machine == 183, "{big:?}");
}

// The names that end in a slash, with the loader of `interp`.
fn warnings_for_slashes(interp: &str, needed: &[&str]) -> Resolution {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let (exe, loader) = (root.join("app/exe"), root.join("lib/ld.so"));
    let musl = root.join("lib/ld-musl-x86_64.so.1");
    let lib = root.join("opt/libx.so");
    for path in [&exe, &loader, &musl, &lib] {
        touch(path);
    }
    let leaf = || elf(&[], &[], &[], None);
    let infos = HashMap::from([
        (exe.clone(), elf(needed, &[], &[], Some(interp))),
        (loader, leaf()),
        (musl, leaf()),
        (lib, leaf()),
    ]);
    resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap()
}

// TASK-1106. No loader opens such a name, and the walk in a root finds the file.
#[test]
fn a_name_that_ends_in_a_slash_warns_in_a_root() {
    let musl = "/lib/ld-musl-x86_64.so.1";
    for (interp, name, loader_warns) in [
        ("/lib/ld.so", "/opt/libx.so/", false),
        ("/lib/ld.so", "/opt/libx.so/.", false),
        (musl, "/opt/libx.so/", false),
        ("/lib/ld.so/", "/opt/libx.so", true),
    ] {
        let res = warnings_for_slashes(interp, &[name]);
        assert!(res.missing.is_empty() && res.libs.len() == 1, "{res:?}");
        let [warning] = &res.arch_warnings[..] else {
            panic!("{interp} {name}: {res:?}");
        };
        let effect = if loader_warns {
            "/app/exe has the loader path `/lib/ld.so/`, which ends in `/`, so the kernel cannot open it \
             and cannot start the file. This is deprecated, and 3.0 will refuse such a program. Link it with"
        } else {
            "after a file, so the loader cannot open the library. This is deprecated, and 3.0 will \
             refuse such a name. Link it with"
        };
        assert!(warning.contains(effect), "{warning}");
        assert_eq!(res.deprecated, res.arch_warnings);
    }
    for interp in ["/lib/ld.so", musl] {
        let res = warnings_for_slashes(interp, &["/opt/libx.so"]);
        assert!(res.arch_warnings.is_empty(), "{res:?}");
    }
}

#[test]
fn a_library_of_another_class_that_is_the_only_copy_stages_with_a_warning() {
    // TASK-213, decision: no refusal. The pick is the one copy, as before, and a warning
    // names it and says the image cannot load it.
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let (exe, res) = resolve_with_copies(root, "libx.so.1", &[("lib", false)]);
    let lib = res.libs.iter().find(|l| l.soname == "libx.so.1").unwrap();
    assert_eq!(lib.path, canonical(&root.join("a/lib/libx.so.1")));
    assert!(res.missing.is_empty(), "{res:?}");
    let [warning] = &res.arch_warnings[..] else {
        panic!("one warning: {:?}", res.arch_warnings);
    };
    for part in [
        "`libx.so.1` resolved to",
        "a/lib/libx.so.1, the only copy found, which is a 32-bit 386 library",
        &format!("{} is 64-bit X86_64", canonical(&exe).display()),
        "Put a 64-bit X86_64 copy on the search path",
    ] {
        assert!(warning.contains(part), "{part:?} in {warning}");
    }
}

#[test]
fn a_wrong_arch_copy_skipped_in_a_gap_entry_raises_no_gap_note() {
    // Review nit on PR 551. `lib` is relative, a gap entry. Its 32-bit copy is skipped, so
    // the pick is the 64-bit one in `$ORIGIN/lib64`, which ld.so searches: no note.
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let (_, res) = resolve_with_copies_on(
        root,
        "lib:$ORIGIN/lib64",
        &["libx.so.1"],
        &[],
        &[("lib", false), ("lib64", true)],
    );
    let lib = res.libs.iter().find(|l| l.soname == "libx.so.1").unwrap();
    assert_eq!(lib.path, canonical(&root.join("a/lib64/libx.so.1")));
    assert!(res.notes.is_empty(), "{:?}", res.notes);
    // With only the 32-bit copy, the pick is in the gap entry, so the note stays.
    let tmp = tempfile::tempdir().unwrap();
    let (_, res) = resolve_with_copies_on(
        tmp.path(),
        "lib:$ORIGIN/lib64",
        &["libx.so.1"],
        &[],
        &[("lib", false)],
    );
    assert!(
        res.notes.iter().any(|n| n.contains("RPATH entry `lib`")),
        "{:?}",
        res.notes
    );
}

#[test]
fn a_wrong_arch_include_warns_that_the_program_cannot_open_it() {
    // Review nit on PR 551. An --include loads later through dlopen, so the image starts.
    let tmp = tempfile::tempdir().unwrap();
    let (_, res) = resolve_with_copies_on(
        tmp.path(),
        "$ORIGIN/lib",
        &[],
        &["libx.so.1".to_string()],
        &[("lib", false)],
    );
    let [warning] = &res.arch_warnings[..] else {
        panic!("one warning: {:?}", res.arch_warnings);
    };
    assert!(
        warning.contains("will not load it and the program cannot open it"),
        "{warning}"
    );
}

type Needs = &'static [(&'static str, &'static [&'static str])];
const DEP_PATH: &str = "/lib/libdep.so";
const GLIBC_LOADER: &str = "/lib64/ld-linux-x86-64.so.2";
const PLUGIN: &str = "/lib/plugin.so";

struct WrongArchCase {
    who: &'static str,
    // Whether `exe` is a program. An `--add-binary` library names no loader.
    program: bool,
    needs: Needs,
    include: Option<&'static str>,
    // The name that the walk takes the library by.
    name: &'static str,
    effect: &'static str,
}

const fn wrong_arch_case(
    who: &'static str,
    needs: Needs,
    include: Option<&'static str>,
    name: &'static str,
    effect: &'static str,
) -> WrongArchCase {
    WrongArchCase {
        who,
        program: true,
        needs,
        include,
        name,
        effect,
    }
}

const WRONG_ARCH_CASES: [WrongArchCase; 9] = [
    wrong_arch_case(
        "the program",
        &[("exe", &["libdep.so"])],
        None,
        "libdep.so",
        "cannot start",
    ),
    wrong_arch_case(
        "the program, by path",
        &[("exe", &[DEP_PATH])],
        None,
        DEP_PATH,
        "cannot start",
    ),
    wrong_arch_case(
        "a plugin",
        &[("exe", &[]), ("plugin.so", &["libdep.so"])],
        Some(PLUGIN),
        "libdep.so",
        "cannot open it",
    ),
    wrong_arch_case(
        "a plugin, by path",
        &[("exe", &[]), ("plugin.so", &[DEP_PATH])],
        Some(PLUGIN),
        DEP_PATH,
        "cannot open it",
    ),
    wrong_arch_case(
        "the include itself",
        &[("exe", &[])],
        Some(DEP_PATH),
        DEP_PATH,
        "cannot open it",
    ),
    wrong_arch_case(
        "both, and the plugin is nearer to it",
        &[
            ("exe", &["liba.so"]),
            ("liba.so", &["libb.so"]),
            ("libb.so", &["libdep.so"]),
            ("plugin.so", &["libdep.so"]),
        ],
        Some(PLUGIN),
        "libdep.so",
        "cannot start",
    ),
    wrong_arch_case(
        "a library of both, and the plugin is nearer to it",
        &[
            ("exe", &["liba.so"]),
            ("liba.so", &["libb.so"]),
            ("libb.so", &["libmid.so"]),
            ("plugin.so", &["libmid.so"]),
            ("libmid.so", &["libdep.so"]),
        ],
        Some(PLUGIN),
        "libdep.so",
        "cannot start",
    ),
    WrongArchCase {
        program: false,
        ..wrong_arch_case(
            "an added library",
            &[("exe", &["libmid.so"]), ("libmid.so", &["libdep.so"])],
            None,
            "libdep.so",
            "cannot open it",
        )
    },
    WrongArchCase {
        program: false,
        ..wrong_arch_case(
            "an added library, by path",
            &[("exe", &[DEP_PATH])],
            None,
            DEP_PATH,
            "cannot open it",
        )
    },
];

// TASK-784. What a library of another arch costs depends on what needs it, whichever object led the
// walk to it first. For a name with a slash, only a copy at that path helps.
#[test]
fn a_wrong_arch_library_warns_by_who_needs_it_and_how_it_is_named() {
    for case in WRONG_ARCH_CASES {
        let big = ElfInfo {
            big_endian: true,
            ..elf(&[], &[], &[], None)
        };
        let ours = "64-bit X86_64";
        let little = "little-endian 64-bit X86_64";
        for (info, arch, ours, fitting) in [
            (elf_32(), "32-bit 386", ours, ours),
            (elf_aarch64(), "64-bit AARCH64", ours, ours),
            (big, "big-endian 64-bit X86_64", "little-endian", little),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let root = &canonical(tmp.path());
            let at = |path: &str| root.join(path.trim_start_matches('/'));
            let (exe, dep, loader) = (at("app/exe"), at(DEP_PATH), at(GLIBC_LOADER));
            for file in [&exe, &dep, &loader] {
                touch(file);
            }
            let mut infos =
                HashMap::from([(dep.clone(), info), (loader, elf(&[], &[], &[], None))]);
            for (object, needed) in case.needs {
                if *object == "exe" {
                    let interp = case.program.then_some(GLIBC_LOADER);
                    infos.insert(exe.clone(), elf(needed, &[], &[], interp));
                } else {
                    let file = root.join("lib").join(object);
                    touch(&file);
                    infos.insert(file, elf(needed, &[], &[], None));
                }
            }
            let includes: Vec<_> = case.include.iter().map(ToString::to_string).collect();
            let source = MapSource { infos };
            let res = resolve_with(&exe, &Sysroot::new(root), &includes, &source).unwrap();
            let (how, place) = if case.name == DEP_PATH {
                ("named by path", "at that path")
            } else {
                ("the only copy found", "on the search path")
            };
            let want = format!(
                "`{}` resolved to {}, {how}, which is a {arch} library. {} is {ours}, so \
                 the loader will not load it and the program {}. This is deprecated, and 3.0 will \
                 refuse the library. Put a {fitting} copy {place}.",
                case.name,
                dep.display(),
                exe.display(),
                case.effect
            );
            assert_eq!(res.arch_warnings, [want], "{}", case.who);
            assert_eq!(res.deprecated, res.arch_warnings, "{}", case.who);
        }
    }
}

#[test]
fn a_library_of_another_class_named_by_path_stages_with_a_warning() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let path = root.join("a/lib/libx.so.1");
    let (_, res) = resolve_with_copies(
        root,
        path.to_str().unwrap(),
        &[("lib", false), ("lib64", true)],
    );
    assert!(
        res.libs.iter().any(|l| l.path == canonical(&path)),
        "{res:?}"
    );
    assert!(
        res.arch_warnings.len() == 1 && res.arch_warnings[0].contains("named by path"),
        "{:?}",
        res.arch_warnings
    );
}

// Each file of an image, with what it needs and its DT_RPATH, which children inherit on musl too.
// A file with no list of needs is no ELF.
type TreeFile<'a> = (&'a str, Option<&'a [&'a str]>, &'a [&'a str]);
type Tree<'a> = &'a [TreeFile<'a>];

// Resolve `/app/exe` of `tree` with `includes`, for the libc whose loader `interp` is. Gives the
// staged files, as paths in the root.
fn staged_from(interp: &str, tree: Tree, includes: &[&str]) -> Result<(Vec<String>, Resolution)> {
    let tmp = tempfile::tempdir().unwrap();
    staged_in(&canonical(tmp.path()), interp, tree, includes)
}

fn staged_in(
    root: &Path,
    interp: &str,
    tree: Tree,
    includes: &[&str],
) -> Result<(Vec<String>, Resolution)> {
    let at = |path: &str| root.join(path.trim_start_matches('/'));
    touch(&at(interp));
    let mut infos = HashMap::from([(at(interp), elf(&[], &[], &[], None))]);
    for (path, needed, rpaths) in tree {
        touch(&at(path));
        if let Some(needed) = needed {
            let interp = (*path == "/app/exe").then_some(interp);
            infos.insert(at(path), elf(needed, rpaths, &[], interp));
        }
    }
    let includes: Vec<_> = includes.iter().map(ToString::to_string).collect();
    let sysroot = Sysroot::new(root);
    let res = resolve_with(&at("/app/exe"), &sysroot, &includes, &MapSource { infos })?;
    let staged = res.libs.iter().map(|lib| res.image_path(&lib.path));
    let mut staged: Vec<_> = staged.map(|path| path.display().to_string()).collect();
    staged.sort();
    Ok((staged, res))
}

const BOTH_LOADERS: [&str; 2] = [GLIBC_LOADER, "/lib/ld-musl-x86_64.so.1"];

// TASK-785. 2.7.0 packed a program whose own chain has no `libx.so`, or a file that is no library,
// when a plugin led the walk to its needer first. Such a pack must pass until 3.0.
#[test]
fn a_library_that_only_a_plugins_chain_finds_still_stages() {
    let tree = |own_x: &'static [&'static str]| {
        let mut tree: Vec<TreeFile> = vec![
            ("/app/exe", Some(&["liba.so"]), &["/own"]),
            ("/own/liba.so", Some(&["libb.so"]), &[]),
            ("/own/libb.so", Some(&["libdep.so"]), &[]),
            ("/own/libdep.so", Some(&["libx.so"]), &[]),
            ("/plug/plugin.so", Some(&["libdep.so"]), &["/plug:/own"]),
            ("/plug/libx.so", Some(&[]), &[]),
        ];
        tree.extend(own_x.iter().map(|path| (*path, None, &[][..])));
        tree
    };
    let want = [
        "/own/liba.so",
        "/own/libb.so",
        "/own/libdep.so",
        "/plug/libx.so",
        "/plug/plugin.so",
    ];
    for interp in BOTH_LOADERS {
        for own_x in [&[][..], &["/own/libx.so"]] {
            let (staged, res) = staged_from(interp, &tree(own_x), &["/plug/plugin.so"]).unwrap();
            assert_eq!(staged, want, "{interp} {own_x:?}");
            assert!(res.missing.is_empty() && res.hints.is_empty(), "{res:?}");
            assert!(res.edges.iter().all(|e| e.to.is_some()), "{res:?}");
            let unique: HashSet<_> = res.edges.iter().collect();
            assert_eq!(unique.len(), res.edges.len(), "{res:?}");
        }
        // With no plugin that finds it, it is missing, as before.
        let alone = staged_from(interp, &tree(&[]), &[]).unwrap().1;
        assert_eq!(alone.missing, ["libx.so"], "{interp}");
        assert!(staged_from(interp, &tree(&["/own/libx.so"]), &[]).is_err());
    }
}

// TASK-785. Exit 0 stays until 3.0, so the warning is all that tells the user of such a library.
#[test]
fn a_library_that_only_a_plugins_chain_finds_warns_of_what_the_image_loads() {
    // ldconfig caches no file named `x.so`.
    let tree = |x: &'static str, start: &'static [&'static str]| -> Vec<TreeFile<'static>> {
        let (needs, own, plug): (&[&str], _, _) = if x == "x.so" {
            (&["x.so"], "/own/x.so", "/one/x.so")
        } else {
            (&["libx.so"], "/own/libx.so", "/one/libx.so")
        };
        vec![
            ("/app/exe", Some(start), &["/own"]),
            ("/own/liba.so", Some(&["libb.so"]), &[]),
            ("/own/libb.so", Some(&["libdep.so"]), &[]),
            ("/own/libdep.so", Some(needs), &[]),
            ("/one/plugin.so", Some(&["libdep.so"]), &["/one:/own"]),
            ("/two/plugin.so", Some(&["libdep.so"]), &["/own"]),
            (plug, Some(&[]), &[]),
            (own, Some(&[]), &[]),
        ]
    };
    let plugins = ["/one/plugin.so", "/two/plugin.so"];
    let from_cache = "The loader finds a copy only through the image's /etc/ld.so.cache";
    let no_start = "If nothing else supplies that library, such as --add-file or LD_LIBRARY_PATH, the program cannot start. This is deprecated, and 3.0 will refuse such a pack";
    for interp in BOTH_LOADERS {
        let warnings = |tree: Tree| {
            let (_, res) = staged_from(interp, tree, &plugins).unwrap();
            // The root is a temporary directory, so the paths are shown without it.
            let root = res.root().display().to_string();
            let shown = res.arch_warnings.iter().map(|w| w.replace(&root, ""));
            // Only a warning that names 3.0 is a deprecation.
            let named = res.arch_warnings.iter().filter(|w| w.contains("3.0"));
            assert!(named.eq(&res.deprecated), "{res:?}");
            shown.collect::<Vec<_>>()
        };
        for x in ["libx.so", "x.so"] {
            for start in [&["liba.so"][..], &[]] {
                let tree = tree(x, start);
                // With its own copy there is nothing to say.
                assert!(warnings(&tree).is_empty(), "{interp} {x} {start:?}");
                let effect = if interp == GLIBC_LOADER && x == "libx.so" {
                    from_cache
                } else if start.is_empty() {
                    "If nothing else supplies that library, such as --add-file or LD_LIBRARY_PATH, the program cannot open an \
                     --include library that loads /own/libdep.so, \
                     unless another one has loaded /own/libdep.so before"
                } else {
                    no_start
                };
                let want = format!(
                    "/own/libdep.so needs `{x}`, which only an --include library leads to. {effect}. \
                     Put a copy in a directory that the loader searches for what /own/libdep.so needs"
                );
                assert_eq!(
                    warnings(&tree[..tree.len() - 1]),
                    [want],
                    "{interp} {start:?}"
                );
            }
        }
        // A file that is no ELF, where the loader finds it first.
        let mut tree = tree("libx.so", &["liba.so"]);
        tree.last_mut().unwrap().1 = None;
        let refused = warnings(&tree);
        assert_eq!(refused.len(), 1, "{refused:?}");
        for part in [
            "only a search for the program and all --include libraries together leads past a file that Scratchsmith refuses: ",
            "/own/libx.so",
            "a real library. The program can load another copy of a library",
            "or fail to start or to open",
            "A pack of a program that cannot start for this reason is deprecated, and 3.0 will refuse it",
        ] {
            assert!(refused[0].contains(part), "{interp} {part}: {refused:?}");
        }
    }
}

// A file of an image cannot be replaced there, but one beside the program can.
#[test]
fn a_file_refused_in_an_image_says_to_unpack_it_once() {
    let tree: Tree = &[
        ("/app/exe", Some(&["liba.so"]), &["/own"]),
        ("/own/liba.so", Some(&["libb.so"]), &[]),
        ("/own/libb.so", Some(&["libdep.so"]), &[]),
        ("/own/libdep.so", Some(&["libx.so"]), &[]),
        ("/own/libx.so", None, &[]),
        ("/one/plugin.so", Some(&["libdep.so"]), &["/one:/own"]),
        ("/one/libx.so", Some(&[]), &[]),
    ];
    for interp in BOTH_LOADERS {
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let warning = || {
            let (_, res) = staged_in(root, interp, tree, &["/one/plugin.so"]).unwrap();
            assert_eq!(res.arch_warnings.len(), 1, "{res:?}");
            res.arch_warnings[0].to_string()
        };
        let plain = warning();
        assert!(plain.ends_with("Replace or remove that file"), "{plain}");
        let _held = hold_root(root, Some("img@sha256:0"));
        let held = warning();
        let end = format!("Replace or remove that file. {UNPACK_ONCE}");
        assert!(held.ends_with(&end), "{held}");

        let cut = |path: &Path| UnparsableElf(path.into(), "cut".into()).into();
        for (path, times) in [(root.join("x.so"), 1), ("/host/x.so".into(), 0)] {
            let said = refused_in_order(root, &cut(&path));
            assert_eq!(said.matches(UNPACK_ONCE).count(), times, "{said}");
        }
    }
}

// TASK-785. If one library is found only as 2.7.0 searched, the image is that of 2.7.0. The program's
// own copy of another library stays out, and the warning says so.
#[test]
fn a_library_found_the_old_way_keeps_the_old_image() {
    let tree: Tree = &[
        ("/app/exe", Some(&["liba.so"]), &["/own"]),
        ("/own/liba.so", Some(&["libb.so"]), &[]),
        ("/own/libb.so", Some(&["libdep.so"]), &[]),
        ("/own/libdep.so", Some(&["libx.so", "libonly.so"]), &[]),
        ("/own/libx.so", Some(&[]), &[]),
        ("/plug/plugin.so", Some(&["libdep.so"]), &["/plug:/own"]),
        ("/plug/libx.so", Some(&[]), &[]),
        ("/plug/libonly.so", Some(&[]), &[]),
    ];
    for interp in BOTH_LOADERS {
        let (staged, res) = staged_from(interp, tree, &["/plug/plugin.so"]).unwrap();
        assert!(res.missing.is_empty(), "{res:?}");
        let old = [
            "/own/liba.so",
            "/own/libb.so",
            "/own/libdep.so",
            "/plug/libonly.so",
            "/plug/libx.so",
            "/plug/plugin.so",
        ];
        assert_eq!(staged, old, "{interp}");
        assert_eq!(res.arch_warnings.len(), 1, "{res:?}");
        for part in [
            "`libonly.so`",
            "can load another copy of a library",
            "A pack of a program that cannot start for this reason is deprecated, and 3.0 will refuse it",
        ] {
            assert!(res.arch_warnings[0].contains(part), "{res:?}");
        }
        assert_eq!(res.deprecated, res.arch_warnings);
    }
}

// TASK-785. An image of 2.7.0 can start because it lacks a file of the program's own path that needs
// a library which the loader does not find. Then only what 2.7.0 staged ships.
#[test]
fn a_copy_that_lacks_a_library_does_not_join_an_image_that_ran_without_it() {
    // No search finds the first `libgone.so`. The plugin's path finds `y.so` for `libc2.so`, which
    // the image of 2.7.0 held for the plugin alone.
    let gone: Tree = &[
        ("/own/libx.so", Some(&["libgone.so"]), &[]),
        ("/plug/plugin.so", Some(&["libdep.so"]), &["/plug:/own"]),
    ];
    let deep: Tree = &[
        ("/own/libx.so", Some(&["libc2.so"]), &[]),
        ("/own/libc2.so", Some(&["y.so"]), &[]),
        ("/plug/y.so", Some(&[]), &[]),
        (
            "/plug/plugin.so",
            Some(&["libdep.so", "libc2.so"]),
            &["/plug:/own"],
        ),
    ];
    let program: Tree = &[
        ("/app/exe", Some(&["liba.so"]), &["/own"]),
        ("/own/liba.so", Some(&["libb.so"]), &[]),
        ("/own/libb.so", Some(&["libdep.so"]), &[]),
        ("/own/libdep.so", Some(&["libx.so"]), &[]),
        ("/plug/libx.so", Some(&[]), &[]),
    ];
    for interp in BOTH_LOADERS {
        for (files, from, name, more) in [
            (gone, "/own/libx.so", "libgone.so", &[][..]),
            (
                deep,
                "/own/libc2.so",
                "y.so",
                &["/own/libc2.so", "/plug/y.so"],
            ),
        ] {
            let tree = [program, files].concat();
            let (staged, res) = staged_from(interp, &tree, &["/plug/plugin.so"]).unwrap();
            let old = [
                "/own/liba.so",
                "/own/libb.so",
                "/own/libdep.so",
                "/plug/libx.so",
                "/plug/plugin.so",
            ];
            let mut want = [&old[..], more].concat();
            want.sort_unstable();
            assert_eq!(staged, want, "{interp} {name}");
            assert_eq!(res.arch_warnings.len(), 1, "{res:?}");
            let start =
                format!("{from} needs `{name}`, which the loader's search can fail to find");
            assert!(res.arch_warnings[0].contains(&start), "{res:?}");

            // With a copy on the program's path, the image gets the program's own files.
            let own = format!("/own/{name}");
            let tree = [&tree[..], &[(own.as_str(), Some(&[]), &[])]].concat();
            let (staged, res) = staged_from(interp, &tree, &["/plug/plugin.so"]).unwrap();
            assert!(staged.contains(&"/own/libx.so".to_string()), "{staged:?}");
            assert!(res.arch_warnings.is_empty(), "{res:?}");
        }
    }
}

// TASK-785. A plugin's libraries load in one go, so a name that one of them loaded answers the
// next. The names of one plugin do not answer another, which the program can open alone.
#[test]
fn a_name_that_a_plugin_loads_answers_only_within_that_plugin() {
    let tree: Tree = &[
        ("/app/exe", Some(&[]), &[]),
        ("/one/plugin.so", Some(&["liba.so", "libb.so"]), &["/one"]),
        ("/one/liba.so", Some(&[]), &[]),
        ("/one/libb.so", Some(&["liba.so"]), &["/other"]),
        ("/other/liba.so", Some(&[]), &[]),
        ("/two/plugin.so", Some(&["libb.so"]), &["/one"]),
    ];
    for interp in BOTH_LOADERS {
        let one = ["/one/liba.so", "/one/libb.so", "/one/plugin.so"];
        let (staged, _) = staged_from(interp, tree, &["/one/plugin.so"]).unwrap();
        assert_eq!(staged, one, "{interp}");
        let plugins = ["/one/plugin.so", "/two/plugin.so"];
        let (staged, res) = staged_from(interp, tree, &plugins).unwrap();
        let both = [&one[..], &["/other/liba.so", "/two/plugin.so"]].concat();
        assert_eq!(staged, both, "{interp}");
        let unique: HashSet<_> = res.edges.iter().collect();
        assert_eq!(unique.len(), res.edges.len(), "{res:?}");
    }
}

#[test]
fn origin_expands_relative_to_the_owning_object() {
    // libmid's $ORIGIN must be libmid's own dir (a/lib), not the exe's (a).
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let loader = root.join("lib64/ld-linux-x86-64.so.2");
    let exe = root.join("a/exe");
    let mid = root.join("a/lib/libmid.so");
    let leaf = root.join("a/lib/deep/libleaf.so");
    for p in [&loader, &exe, &mid, &leaf] {
        touch(p);
    }
    let mut infos = HashMap::new();
    infos.insert(
        canonical(&exe),
        elf(
            &["libmid.so"],
            &["$ORIGIN/lib"],
            &[],
            Some("/lib64/ld-linux-x86-64.so.2"),
        ),
    );
    infos.insert(
        canonical(&mid),
        elf(&["libleaf.so"], &["$ORIGIN/deep"], &[], None),
    );
    infos.insert(canonical(&leaf), elf(&[], &[], &[], None));
    infos.insert(canonical(&loader), elf(&[], &[], &[], None));
    let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
    assert!(
        res.missing.is_empty(),
        "origin should be object-local: {:?}",
        res.missing
    );
    assert!(has(&res, "libleaf.so"));
}

#[test]
fn ld_library_path_is_ignored() {
    // The lib exists only in a dir named by LD_LIBRARY_PATH; resolution must miss
    // it, proving the host environment never influences the result. The variable is
    // set only on a child run of this test: set here, it would leak to the tests (and
    // their children) that run alongside in this process.
    const ROOT: &str = "SCRATCHSMITH_LD_LIBRARY_PATH_ROOT";
    let Some(root) = std::env::var_os(ROOT) else {
        let tmp = tempfile::tempdir().unwrap();
        crate::test_support::rerun(
            "resolver::tests::ld_library_path_is_ignored",
            [
                (ROOT, tmp.path().to_path_buf()),
                ("LD_LIBRARY_PATH", tmp.path().join("elsewhere")),
            ],
        )
        .unwrap();
        return;
    };
    let root = std::path::Path::new(&root);
    let loader = root.join("lib64/ld-linux-x86-64.so.2");
    let exe = root.join("bin/exe");
    let stray_dir = root.join("elsewhere");
    let stray = stray_dir.join("libonlyhere.so");
    assert_eq!(
        std::env::var_os("LD_LIBRARY_PATH").as_deref(),
        Some(stray_dir.as_os_str())
    );
    for p in [&loader, &exe, &stray] {
        touch(p);
    }
    let mut infos = HashMap::new();
    infos.insert(
        canonical(&exe),
        elf(
            &["libonlyhere.so"],
            &[],
            &[],
            Some("/lib64/ld-linux-x86-64.so.2"),
        ),
    );
    infos.insert(canonical(&stray), elf(&[], &[], &[], None));
    infos.insert(canonical(&loader), elf(&[], &[], &[], None));

    let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
    assert!(
        res.missing.contains(&"libonlyhere.so".to_string()),
        "LD_LIBRARY_PATH must be ignored"
    );
}

#[test]
fn diamond_dependencies_resolve_shared_lib_once() {
    // exe -> {a, b}; a -> c; b -> c. c is a single real file, so the closed set
    // must contain it exactly once (dedup by real path).
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let dir = root.join("usr/lib/x86_64-linux-gnu");
    let loader = root.join("lib64/ld-linux-x86-64.so.2");
    let (exe, a, b, c) = (
        root.join("bin/exe"),
        dir.join("liba.so"),
        dir.join("libb.so"),
        dir.join("libc_shared.so"),
    );
    for p in [&loader, &exe, &a, &b, &c] {
        touch(p);
    }
    let mut infos = HashMap::new();
    infos.insert(
        canonical(&exe),
        elf(
            &["liba.so", "libb.so"],
            &[],
            &[],
            Some("/lib64/ld-linux-x86-64.so.2"),
        ),
    );
    infos.insert(canonical(&a), elf(&["libc_shared.so"], &[], &[], None));
    infos.insert(canonical(&b), elf(&["libc_shared.so"], &[], &[], None));
    infos.insert(canonical(&c), elf(&[], &[], &[], None));
    infos.insert(canonical(&loader), elf(&[], &[], &[], None));
    let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
    assert!(res.missing.is_empty(), "{:?}", res.missing);
    let count = res
        .libs
        .iter()
        .filter(|l| l.soname == "libc_shared.so")
        .count();
    assert_eq!(count, 1, "shared dep must appear once, got {count}");
    // ...but the graph edges keep BOTH parents' edge to it, so a diamond can be
    // reconstructed even though the file is staged once.
    let edges_to_c = res
        .edges
        .iter()
        .filter(|e| e.to.as_deref() == Some(canonical(&c).as_path()))
        .count();
    assert_eq!(
        edges_to_c, 2,
        "both a and b must keep an edge to c, got {edges_to_c}"
    );
}

// A sysroot whose glibc sits in `libc_dir` (with `lib` and `lib64` as the usual symlinks),
// and an app with RUNPATH `$ORIGIN/../$LIB` and a copy of libfoo.so.1 under each of
// `copies`, relative to the app. Returns where libfoo.so.1 resolved, or None if missing.
fn lib_token_case(libc_dir: Option<&str>, copies: &[&str]) -> Option<PathBuf> {
    lib_token_notes(libc_dir, copies).0
}

// `lib_token_case`, with the resolution's notes, and the app's path to name them by.
fn lib_token_notes(
    libc_dir: Option<&str>,
    copies: &[&str],
) -> (Option<PathBuf>, Vec<String>, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    fs::create_dir_all(root.join("usr/lib")).unwrap();
    std::os::unix::fs::symlink("usr/lib", root.join("lib")).unwrap();
    if let Some(dir) = libc_dir {
        touch(&root.join(dir).join("libc.so.6"));
        if dir == "usr/lib64" {
            std::os::unix::fs::symlink("usr/lib64", root.join("lib64")).unwrap();
        }
    }
    let exe = root.join("opt/app/bin/exe");
    touch(&exe);
    let mut infos = HashMap::new();
    infos.insert(
        canonical(&exe),
        elf(&["libfoo.so.1"], &[], &["$ORIGIN/../$LIB"], None),
    );
    for copy in copies {
        let lib = root.join("opt/app").join(copy).join("libfoo.so.1");
        touch(&lib);
        infos.insert(canonical(&lib), elf(&[], &[], &[], None));
    }
    let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
    let found = res
        .libs
        .iter()
        .find(|l| l.soname == "libfoo.so.1")
        .map(|found| found.path.strip_prefix(root).unwrap().to_path_buf());
    let notes = res.notes.into_iter().map(String::from).collect();
    (found, notes, canonical(&exe))
}

#[test]
fn lib_token_follows_a_debian_layout() {
    let found = lib_token_case(Some("usr/lib/x86_64-linux-gnu"), &["lib/x86_64-linux-gnu"]);
    assert_eq!(
        found.as_deref(),
        Some(Path::new("opt/app/lib/x86_64-linux-gnu/libfoo.so.1"))
    );
}

#[test]
fn lib_token_follows_a_fedora_layout() {
    let found = lib_token_case(Some("usr/lib64"), &["lib64"]);
    assert_eq!(
        found.as_deref(),
        Some(Path::new("opt/app/lib64/libfoo.so.1"))
    );
}

#[test]
fn lib_token_follows_an_arch_layout() {
    // Arch keeps libc in usr/lib, so glibc's `$LIB` is `lib`.
    let found = lib_token_case(Some("usr/lib"), &["lib"]);
    assert_eq!(found.as_deref(), Some(Path::new("opt/app/lib/libfoo.so.1")));
}

#[test]
fn lib_token_falls_back_without_a_libc() {
    let found = lib_token_case(None, &["lib64"]);
    assert_eq!(
        found.as_deref(),
        Some(Path::new("opt/app/lib64/libfoo.so.1"))
    );
}

#[test]
fn a_library_found_only_through_the_old_lib_value_gets_a_note() {
    // TASK-257. On a Debian layout ld.so expands `$LIB` to `lib/x86_64-linux-gnu` only, so
    // the copy under lib64 loads only through the image's ld.so.cache.
    let (found, notes, exe) = lib_token_notes(Some("usr/lib/x86_64-linux-gnu"), &["lib64"]);
    assert_eq!(
        found.as_deref(),
        Some(Path::new("opt/app/lib64/libfoo.so.1"))
    );
    assert_eq!(
        notes,
        [format!(
            "RUNPATH entry `$ORIGIN/../$LIB` of {}, with `$LIB` as `lib64`: ld.so does not \
             search this entry, because it expands `$LIB` to `lib/x86_64-linux-gnu`, the \
             directory of the host glibc, so `libfoo.so.1` loads only through the image's \
             ld.so.cache",
            exe.display()
        )]
    );
    // Found through glibc's own `$LIB` directory, or with no glibc to take it from: the
    // search is the one ld.so makes, so nothing is said.
    for (libc_dir, copies) in [
        (
            Some("usr/lib/x86_64-linux-gnu"),
            &["lib/x86_64-linux-gnu"][..],
        ),
        (
            Some("usr/lib/x86_64-linux-gnu"),
            &["lib64", "lib/x86_64-linux-gnu"][..],
        ),
        (Some("usr/lib64"), &["lib64"][..]),
        (None, &["lib64"][..]),
    ] {
        let (found, notes, _) = lib_token_notes(libc_dir, copies);
        assert!(
            found.is_some() && notes.is_empty(),
            "{libc_dir:?} {copies:?}: {notes:?}"
        );
    }
}

#[test]
fn lib_token_keeps_the_old_value_as_a_second_directory() {
    // Option B (decision-036): a copy only under lib64 still resolves on a Debian layout,
    // because the image's ld.so.cache finds it there.
    let found = lib_token_case(Some("usr/lib/x86_64-linux-gnu"), &["lib64"]);
    assert_eq!(
        found.as_deref(),
        Some(Path::new("opt/app/lib64/libfoo.so.1"))
    );
}

#[test]
fn lib_token_prefers_the_copy_the_loader_uses() {
    let found = lib_token_case(
        Some("usr/lib/x86_64-linux-gnu"),
        &["lib64", "lib/x86_64-linux-gnu"],
    );
    assert_eq!(
        found.as_deref(),
        Some(Path::new("opt/app/lib/x86_64-linux-gnu/libfoo.so.1"))
    );
}

// Which copy of libfoo.so.1 a program takes in a root with its libc in `libc_dir` and a copy in each
// of `copies`, and the value of `$LIB` there.
fn default_dir_case(libc_dir: &str, copies: &[&str], merged: bool) -> (PathBuf, String) {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    if merged {
        for dir in ["lib", "lib64"] {
            fs::create_dir_all(root.join("usr").join(dir)).unwrap();
            std::os::unix::fs::symlink(format!("usr/{dir}"), root.join(dir)).unwrap();
        }
    }
    touch(&root.join(libc_dir).join("libc.so.6"));
    let exe = root.join("opt/exe");
    touch(&exe);
    let mut infos = HashMap::from([(exe.clone(), elf(&["libfoo.so.1"], &[], &[], None))]);
    for copy in copies {
        let lib = root.join(copy).join("libfoo.so.1");
        touch(&lib);
        infos.insert(canonical(&lib), elf(&[], &[], &[], None));
    }
    let sysroot = Sysroot::new(root);
    let source = MapSource { infos };
    let res = resolve_with(&exe, &sysroot, &[], &source).unwrap();
    assert_eq!(res.libs.len(), 1, "{:?}", res.missing);
    let found = res.libs[0].path.parent().unwrap().strip_prefix(root);
    let lib = lib_values(&sysroot, &elf(&[], &[], &[], None), &source, false).swap_remove(0);
    (found.unwrap().to_path_buf(), lib)
}

// TASK-1087. The place of libc tells a Debian root from the others.
#[test]
fn a_debian_root_searches_the_multiarch_dirs_first() {
    let (x86, arm) = ("usr/lib/x86_64-linux-gnu", "usr/lib/aarch64-linux-gnu");
    for (libc, copies, merged, taken, lib) in [
        // Debian and Ubuntu.
        (
            x86,
            &["usr/lib", x86][..],
            true,
            x86,
            "lib/x86_64-linux-gnu",
        ),
        (x86, &["usr/lib64", x86], true, x86, "lib/x86_64-linux-gnu"),
        (
            x86,
            &["usr/lib64", "usr/lib"],
            true,
            "usr/lib",
            "lib/x86_64-linux-gnu",
        ),
        (arm, &["usr/lib", arm], true, arm, "lib/aarch64-linux-gnu"),
        // One without merged directories.
        (
            "lib/x86_64-linux-gnu",
            &["lib", "usr/lib", x86],
            false,
            x86,
            "lib/x86_64-linux-gnu",
        ),
        // A single copy is found wherever it is.
        (x86, &["usr/lib"], true, "usr/lib", "lib/x86_64-linux-gnu"),
        (
            x86,
            &["usr/lib64"],
            true,
            "usr/lib64",
            "lib/x86_64-linux-gnu",
        ),
        ("usr/lib64", &[x86], true, x86, "lib64"),
        // Fedora, with a multiarch directory of another origin too.
        (
            "usr/lib64",
            &["usr/lib64", "usr/lib"],
            true,
            "usr/lib64",
            "lib64",
        ),
        ("usr/lib64", &["usr/lib64", x86], true, "usr/lib64", "lib64"),
        // libc in `lib`, as on Arch. The order is not that loader's, which searches no `lib64`: there
        // it is a link to `lib`.
        ("usr/lib", &["usr/lib", x86], true, "usr/lib", "lib"),
        (
            "usr/lib",
            &["usr/lib64", "usr/lib"],
            true,
            "usr/lib64",
            "lib",
        ),
    ] {
        assert_eq!(
            default_dir_case(libc, copies, merged),
            (PathBuf::from(taken), lib.to_owned()),
            "libc in {libc}, copies in {copies:?}"
        );
    }
}

#[test]
fn lib_token_skips_a_libc_of_another_architecture() {
    // An aarch64 libc in usr/lib64 comes first in the default dirs, but cannot be the
    // x86_64 binary's glibc.
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let foreign = root.join("usr/lib64/libc.so.6");
    let native = root.join("usr/lib/x86_64-linux-gnu/libc.so.6");
    let exe = root.join("opt/app/bin/exe");
    let lib = root.join("opt/app/usr/lib/x86_64-linux-gnu/libfoo.so.1");
    for p in [&foreign, &native, &exe, &lib] {
        touch(p);
    }
    let mut infos = HashMap::new();
    infos.insert(
        canonical(&exe),
        elf(&["libfoo.so.1"], &[], &["$ORIGIN/../usr/$LIB"], None),
    );
    infos.insert(
        canonical(&foreign),
        ElfInfo {
            machine: goblin::elf::header::EM_AARCH64,
            ..elf(&[], &[], &[], None)
        },
    );
    infos.insert(canonical(&lib), elf(&[], &[], &[], None));
    let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
    assert!(res.missing.is_empty(), "{:?}", res.missing);
    assert!(res.libs.iter().any(|l| l.path == canonical(&lib)));
}

// exe (RUNPATH $ORIGIN/../lib) -> {libbar, libfoo}; libbar -> libfoo, with no search path.
fn app_layout(root: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let exe = root.join("app/bin/exe");
    let bar = root.join("app/lib/libbar.so.1");
    let foo = root.join("app/lib/libfoo.so.1");
    for p in [&exe, &bar, &foo, &root.join("lib64/ld-linux-x86-64.so.2")] {
        touch(p);
    }
    (exe, bar, foo)
}

#[test]
fn a_soname_already_loaded_resolves_without_a_search() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let (exe, bar, foo) = app_layout(root);
    let mut infos = HashMap::new();
    infos.insert(
        canonical(&exe),
        elf(
            &["libbar.so.1", "libfoo.so.1"],
            &[],
            &["$ORIGIN/../lib"],
            Some("/lib64/ld-linux-x86-64.so.2"),
        ),
    );
    infos.insert(canonical(&bar), elf(&["libfoo.so.1"], &[], &[], None));
    infos.insert(canonical(&foo), elf(&[], &[], &[], None));
    infos.insert(
        canonical(&root.join("lib64/ld-linux-x86-64.so.2")),
        elf(&[], &[], &[], None),
    );
    let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
    assert!(res.missing.is_empty(), "{:?}", res.missing);
    let count = res
        .libs
        .iter()
        .filter(|l| l.soname == "libfoo.so.1")
        .count();
    assert_eq!(count, 1, "{:?}", res.libs);
    let to_foo = res
        .edges
        .iter()
        .filter(|e| e.to.as_deref() == Some(canonical(&foo).as_path()))
        .count();
    assert_eq!(to_foo, 2, "{:?}", res.edges);
}

#[test]
fn an_edge_to_a_loaded_object_gets_no_search_note() {
    // libbar's empty RUNPATH entry would be a gap note if ld.so searched for libfoo.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (exe, bar, foo) = app_layout(root);
    let mut infos = HashMap::new();
    infos.insert(
        canonical(&exe),
        elf(
            &["libbar.so.1", "libfoo.so.1"],
            &[],
            &["$ORIGIN/../lib"],
            Some("/lib64/ld-linux-x86-64.so.2"),
        ),
    );
    infos.insert(canonical(&bar), elf(&["libfoo.so.1"], &[], &[""], None));
    infos.insert(canonical(&foo), elf(&[], &[], &[], None));
    infos.insert(
        canonical(&root.join("lib64/ld-linux-x86-64.so.2")),
        elf(&[], &[], &[], None),
    );
    let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
    assert!(res.missing.is_empty(), "{:?}", res.missing);
    assert!(res.notes.is_empty(), "{:?}", res.notes);
}

#[test]
fn a_loaded_object_matches_by_its_dt_soname() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = root.join("app/bin/exe");
    let bar = root.join("app/lib/libbar.so.1");
    let foo = root.join("app/lib/libfoo.so");
    for p in [&exe, &bar, &foo] {
        touch(p);
    }
    let mut infos = HashMap::new();
    infos.insert(
        canonical(&exe),
        elf(
            &["libfoo.so", "libbar.so.1"],
            &[],
            &["$ORIGIN/../lib"],
            None,
        ),
    );
    infos.insert(canonical(&bar), elf(&["libfoo.so.1"], &[], &[], None));
    infos.insert(
        canonical(&foo),
        ElfInfo {
            soname: Some("libfoo.so.1".into()),
            ..elf(&[], &[], &[], None)
        },
    );
    let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
    assert!(res.missing.is_empty(), "{:?}", res.missing);
    let edge = res
        .edges
        .iter()
        .find(|e| e.from == canonical(&bar) && e.soname == "libfoo.so.1")
        .unwrap();
    assert_eq!(edge.to.as_deref(), Some(canonical(&foo).as_path()));
}

#[test]
fn the_loader_matches_by_its_soname_and_no_host_copy_is_staged() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = root.join("app/bin/exe");
    let loader = root.join("opt/glibc/lib/ld-linux-x86-64.so.2");
    let libdir = root.join("usr/lib/x86_64-linux-gnu");
    let (libc, host_loader) = (
        libdir.join("libc.so.6"),
        libdir.join("ld-linux-x86-64.so.2"),
    );
    for p in [&exe, &loader, &libc, &host_loader] {
        touch(p);
    }
    let mut infos = HashMap::new();
    infos.insert(
        canonical(&exe),
        elf(
            &["libc.so.6"],
            &[],
            &[],
            Some("/opt/glibc/lib/ld-linux-x86-64.so.2"),
        ),
    );
    infos.insert(
        canonical(&loader),
        ElfInfo {
            soname: Some("ld-linux-x86-64.so.2".into()),
            ..elf(&[], &[], &[], None)
        },
    );
    infos.insert(
        canonical(&libc),
        elf(&["ld-linux-x86-64.so.2"], &[], &[], None),
    );
    let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
    assert!(res.missing.is_empty(), "{:?}", res.missing);
    let edge = res
        .edges
        .iter()
        .find(|e| e.from == canonical(&libc))
        .unwrap();
    assert_eq!(edge.to.as_deref(), Some(canonical(&loader).as_path()));
    assert!(
        !res.libs.iter().any(|l| l.path == canonical(&host_loader)),
        "{:?}",
        res.libs
    );
}

#[test]
fn an_include_does_not_count_as_loaded() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let exe = root.join("app/bin/exe");
    let bar = root.join("app/lib/libbar.so.1");
    let plug = root.join("app/lib/libplug.so");
    for p in [&exe, &bar, &plug] {
        touch(p);
    }
    let mut infos = HashMap::new();
    infos.insert(
        canonical(&exe),
        elf(&["libbar.so.1"], &[], &["$ORIGIN/../lib"], None),
    );
    infos.insert(canonical(&bar), elf(&["libplug.so"], &[], &[], None));
    let includes = ["libplug.so".to_string()];
    let res = resolve_with(&exe, &Sysroot::new(root), &includes, &MapSource { infos }).unwrap();
    assert!(res.missing.contains(&"libplug.so".to_string()), "{res:?}");
}

#[test]
fn missing_dependency_is_reported_not_fatal() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let exe = root.join("bin/exe");
    touch(&exe);
    let mut infos = HashMap::new();
    infos.insert(canonical(&exe), elf(&["libghost.so"], &[], &[], None));
    let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
    assert_eq!(res.missing, vec!["libghost.so".to_string()]);
}

#[test]
fn missing_sonames_are_escaped_for_display_and_stay_raw_in_the_list() {
    // A DT_NEEDED entry that does not resolve, holding a newline and a terminal escape.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let exe = root.join("app/exe");
    touch(&exe);
    let evil = "libx.so\nerror: forged\x1b[2J";
    let infos = HashMap::from([(canonical(&exe), elf(&[evil, "libok.so"], &[], &[], None))]);
    let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
    // The list keeps the real soname: `--require` and `--deny` match on it.
    assert_eq!(res.missing, [evil, "libok.so"]);
    let shown = res.missing_for_display();
    assert!(
        !shown.contains('\n') && !shown.contains('\x1b'),
        "{shown:?}"
    );
    assert_eq!(shown, r#""libx.so\nerror: forged\u{1b}[2J", "libok.so""#);
    // A comma inside one name stays inside its quotes: one library, not two.
    let two = Resolution {
        missing: vec!["liba.so, libb.so".to_string()],
        ..Resolution::default()
    };
    assert_eq!(two.missing_for_display(), r#""liba.so, libb.so""#);
}

#[test]
fn a_missing_path_shows_where_it_was_read() {
    let app = Path::new("/srv/root/app/exe");
    let lib = Path::new("/srv/root/lib/liba.so");
    let outside = Path::new("/work/exe");
    let shown = |needs: &[(&Path, &str)], root: &str| {
        let mut res = Resolution {
            sysroot: Root::new(root),
            ..Resolution::default()
        };
        for (from, name) in needs {
            push_unique(&mut res.missing, name.to_string());
            res.edges.push(DepEdge {
                from: from.to_path_buf(),
                soname: name.to_string(),
                ..DepEdge::default()
            });
        }
        res.missing_for_display()
    };
    // On the host, mixed with names that say it all. An object that lists a name twice shows
    // once.
    assert_eq!(
        shown(
            &[
                (app, "libbare.so"),
                (app, "../x.so"),
                (lib, "../x.so"),
                (lib, "../x.so"),
                (app, "/opt/y.so"),
            ],
            "/"
        ),
        r#""libbare.so", "../x.so" (read as "/srv/root/app/../x.so", from the directory of "/srv/root/app/exe"; read as "/srv/root/lib/../x.so", from the directory of "/srv/root/lib/liba.so"), "/opt/y.so""#
    );
    // Under a sysroot, `..` stops at the root, so the host's spelling would name another file.
    let in_root = r#"in the --sysroot root "/srv/root""#;
    for (from, name, want) in [
        (app, "libbare.so", String::new()),
        (
            app,
            "../../x.so",
            format!(
                r#" (read as "/app/../../x.so" {in_root}, from the directory of "/srv/root/app/exe")"#
            ),
        ),
        (
            app,
            "/opt/y.so",
            format!(r#" (read as "/opt/y.so" {in_root})"#),
        ),
        (
            app,
            "/srv/root/opt/y.so",
            format!(r#" (read as "/opt/y.so" {in_root})"#),
        ),
        (
            outside,
            "sub/x.so",
            r#" (read as "/work/sub/x.so", from the directory of "/work/exe")"#.to_string(),
        ),
    ] {
        assert_eq!(
            shown(&[(from, name)], "/srv/root"),
            format!("\"{name}\"{want}")
        );
    }
    // A crafted path forges no line and no second library.
    assert_eq!(
        shown(&[(outside, "d/a\n\"), \"b.so")], "/"),
        r#""d/a\n\"), \"b.so" (read as "/work/d/a\n\"), \"b.so", from the directory of "/work/exe")"#
    );
}

#[test]
fn platform_maps_the_machine() {
    let mut e = elf(&[], &[], &[], None);
    e.machine = goblin::elf::header::EM_AARCH64;
    assert_eq!(e.platform(), "aarch64");
    e.machine = goblin::elf::header::EM_X86_64;
    assert_eq!(e.platform(), "x86_64");
    e.machine = 0xffff; // anything else → empty, rather than guessing wrong
    assert_eq!(e.platform(), "");
}

#[test]
fn a_read_error_quotes_the_path_escaped() {
    // TASK-345 (F26). A library path comes out of the packed ELF or a --sysroot root.
    let tmp = tempfile::tempdir().unwrap();
    let gone = tmp.path().join("lib\nerror: forged\x1b[2J.so");
    let err = format!("{:#}", read_bounded(&gone, 0).unwrap_err());
    assert!(err.contains("lib\\nerror: forged\\u{1b}[2J.so"), "{err}");
    assert!(!err.chars().any(char::is_control), "{err}");
}

// TASK-051: a sysroot is walked as a chroot sees it. An absolute link restarts at the
// root, `..` stops at it, and a loop or a missing part gives the path back unchanged.
#[test]
fn canonical_in_walks_links_inside_the_root() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap().join("root");
    let lib = root.join("usr/lib/aarch64-linux-gnu");
    std::fs::create_dir_all(&lib).unwrap();
    touch(&lib.join("libz.so.1.3"));
    symlink("usr/lib", root.join("lib")).unwrap();
    // Absolute, as Debian writes some: on the host it would name /usr/lib/....
    symlink(
        "/usr/lib/aarch64-linux-gnu/libz.so.1.3",
        lib.join("libz.so.1"),
    )
    .unwrap();
    // Enough `..` parts to reach the host's `/`, however deep the temporary directory is.
    let up = "../".repeat(lib.components().count());
    symlink(format!("{up}etc/passwd"), lib.join("escape")).unwrap();
    symlink("loop2", lib.join("loop1")).unwrap();
    symlink("loop1", lib.join("loop2")).unwrap();
    let real = lib.join("libz.so.1.3");
    for given in [
        "lib/aarch64-linux-gnu/libz.so.1",
        "usr/lib/aarch64-linux-gnu/libz.so.1",
        "lib/../lib/aarch64-linux-gnu/./libz.so.1.3",
        // The kernel refuses a `..` after a file. The doc comment says why the walk does not.
        "usr/lib/aarch64-linux-gnu/libz.so.1.3/../libz.so.1",
    ] {
        assert_eq!(
            canonical_in(&root, &root.join(given)),
            Some(real.clone()),
            "{given}"
        );
    }
    // `..` past the root stays at the root, so the escape names <root>/etc/passwd, which
    // is not there yet. An absolute link to a file the host has, but the root lacks, is
    // missing too: the host's `exists` would follow either one out of the root.
    let escape = lib.join("escape");
    symlink("/etc/passwd", lib.join("host")).unwrap();
    for dangling in [&escape, &lib.join("host")] {
        assert!(dangling.exists(), "{}", dangling.display());
        assert_eq!(
            canonical_in(&root, dangling),
            None,
            "{}",
            dangling.display()
        );
        assert!(!exists_in(&root, dangling), "{}", dangling.display());
    }
    std::fs::create_dir_all(root.join("etc")).unwrap();
    touch(&root.join("etc/passwd"));
    assert_eq!(canonical_in(&root, &escape), Some(root.join("etc/passwd")));
    assert!(exists_in(&root, &lib.join("host")));
    assert_eq!(canonical_in(&root, &lib.join("loop1")), None);
    // At `/`, or outside the root with no link of the root on the way, it is the host's own canonical path.
    assert_eq!(
        canonical_in(Path::new("/"), &lib.join("libz.so.1.3")),
        Some(real)
    );
    assert_eq!(
        canonical_in(&lib, &root.join("lib")),
        Some(root.join("usr/lib"))
    );
}

#[test]
fn reroot_handles_sysroot_and_relative_paths() {
    // Root "/" leaves the path unchanged.
    assert_eq!(
        reroot(Path::new("/"), Path::new("/usr/lib/x")),
        PathBuf::from("/usr/lib/x")
    );
    // A path already under the sysroot is not double-rooted.
    assert_eq!(
        reroot(Path::new("/sr"), Path::new("/sr/lib/x")),
        PathBuf::from("/sr/lib/x")
    );
    // A normal absolute path is joined under the sysroot.
    assert_eq!(
        reroot(Path::new("/sr"), Path::new("/lib/x")),
        PathBuf::from("/sr/lib/x")
    );
    // A relative path (no leading "/") is returned as-is (the strip_prefix Err arm).
    assert_eq!(
        reroot(Path::new("/sr"), Path::new("rel/x")),
        PathBuf::from("rel/x")
    );
}

#[test]
fn is_bare_takes_a_name_with_a_slash_as_a_path() {
    // ld.so searches only a name with no `/`. An empty name has none, so it counts as bare.
    assert!(is_bare(""));
    assert!(is_bare("libc.so.6"));
    assert!(!is_bare("./x"));
    assert!(!is_bare("a/b"));
}

#[test]
fn find_fitting_skips_a_copy_that_does_not_fit_and_keeps_searching() {
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let (wrong, right) = (root.join("lib32/libx.so"), root.join("lib64/libx.so"));
    touch(&wrong);
    touch(&right);
    // A link out of the root walks to a file the root does not hold, so it is no candidate.
    std::fs::create_dir_all(root.join("out")).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", root.join("out/libx.so")).unwrap();
    // A directory without the name holds no candidate either.
    let search = [
        root.join("out"),
        root.join("empty"),
        root.join("lib32"),
        root.join("lib64"),
    ];
    let lib32 = root.join("lib32");
    let fits = |path: &Path| !path.starts_with(&lib32);
    // The wrong copy is skipped and the search goes on to the right one.
    let mut skipped = Vec::new();
    let found = find_fitting("libx.so", &search, &root, &fits, &mut skipped);
    assert_eq!(found, Some(right.clone()));
    assert_eq!(skipped, std::slice::from_ref(&wrong));
    // No copy fits: every copy found is skipped, in search order.
    let mut skipped = Vec::new();
    let none = |_: &Path| false;
    assert_eq!(
        find_fitting("libx.so", &search, &root, &none, &mut skipped),
        None
    );
    assert_eq!(skipped, [wrong.clone(), right.clone()]);
    // A candidate that is a link: `fits` reads the file it walks to, and the pick is the
    // link path, which the caller walks again to stage.
    std::fs::create_dir_all(root.join("link")).unwrap();
    std::os::unix::fs::symlink("../lib64/libx.so", root.join("link/libx.so")).unwrap();
    let seen = std::cell::RefCell::new(Vec::new());
    let record = |path: &Path| {
        seen.borrow_mut().push(path.to_path_buf());
        true
    };
    let mut skipped = Vec::new();
    assert_eq!(
        find_fitting(
            "libx.so",
            &[root.join("link")],
            &root,
            &record,
            &mut skipped
        ),
        Some(root.join("link/libx.so"))
    );
    assert_eq!(*seen.borrow(), std::slice::from_ref(&right));
    // At `/` the host's own walk runs, and the candidate is the path as given.
    let mut skipped = Vec::new();
    let host = [root.join("empty"), root.join("lib32"), root.join("lib64")];
    assert_eq!(
        find_fitting("libx.so", &host, Path::new("/"), &fits, &mut skipped),
        Some(right)
    );
    assert_eq!(skipped, [wrong]);
}

#[test]
fn find_lib_resolves_slash_sonames_and_search_dirs() {
    let tmp = tempfile::tempdir().unwrap();
    let libdir = tmp.path().join("lib");
    std::fs::create_dir_all(&libdir).unwrap();
    let lib = libdir.join("libx.so.1");
    touch(&lib);

    // Bare soname found by scanning the search dirs.
    assert_eq!(
        find_lib(
            "libx.so.1",
            std::slice::from_ref(&libdir),
            Path::new("/"),
            Path::new("/"),
            &RefCell::default()
        ),
        Some(lib.clone())
    );
    // A missing bare soname is None.
    assert_eq!(
        find_lib(
            "libmissing.so",
            std::slice::from_ref(&libdir),
            Path::new("/"),
            Path::new("/"),
            &RefCell::default()
        ),
        None
    );
    // A slash-soname with an absolute path is rerooted (root "/" → unchanged).
    assert_eq!(
        find_lib(
            lib.to_str().unwrap(),
            &[],
            Path::new("/"),
            Path::new("/"),
            &RefCell::default()
        ),
        Some(lib.clone())
    );
    // A slash-soname with a relative path resolves against origin_dir.
    assert_eq!(
        find_lib(
            "./libx.so.1",
            &[],
            &libdir,
            Path::new("/"),
            &RefCell::default()
        ),
        Some(libdir.join("./libx.so.1"))
    );
}

#[test]
fn a_relative_include_leaves_the_build_and_keeps_the_rest_as_written() {
    for (name, at) in [
        ("./tool", "/t/x/bin/tool"),
        ("../bin/../bin/tool", "/t/x/bin/../bin/tool"),
        (".././/../link/../a.so", "/t/link/../a.so"),
        ("../../../r/a.so", "/t/../r/a.so"),
        ("../../a.so/", "/t/a.so/"),
    ] {
        // As text, because `Path` takes `a.so/` and `a.so` as equal.
        let path = from_program(Path::new("/t/x/bin/tool"), name);
        assert_eq!(path.to_str().unwrap(), at, "{name}");
    }
}

// TASK-831. A name in an ELF can lead to any host file, so a large one that is no ELF is refused
// after its first bytes. An `--include` data file ships, so that read is still whole.
#[test]
fn a_large_file_that_is_no_elf_is_refused_after_its_first_bytes() {
    use std::io::Seek;
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(tmp.path());
    let big = root.join("libbig.so");
    fs::File::create(&big).unwrap().set_len(3 << 30).unwrap();
    let host = Path::new("/");
    let (bytes, held) = read_bounded_open(host, &big, &big, true, TEST_CAP, true).unwrap();
    assert_eq!(
        (bytes.len(), held.unwrap().0.stream_position().unwrap()),
        (16, 16)
    );
    assert_eq!(read_elf(&big).unwrap().len(), 16);

    let exe = root.join("app");
    fs::write(&exe, elf_with_entries(1, 1, "libbig.so")).unwrap();
    let sysroot = Sysroot {
        root: Root::host(),
        default_dirs: vec![root.clone()],
        ld_conf: OnceCell::new(),
        in_ld_conf: false,
    };
    let err = format!("{:#}", resolve(&exe, &sysroot).unwrap_err());
    assert!(
        err.contains("that file is not an ELF. Refusing it"),
        "{err}"
    );

    let data = root.join("data.txt");
    fs::write(&data, "more bytes than the start of an ELF").unwrap();
    let source = OnceSource::new(&GoblinSource);
    let strict = source.read_object_in(host, &data, true).unwrap();
    assert!(strict.info.is_none() && strict.pin.is_none());
    let whole = source.read_object_in(host, &data, false).unwrap();
    let Some(Pin::Open(pin)) = whole.pin else {
        panic!("an included file is held open")
    };
    assert_eq!(pin.read().len, fs::metadata(&data).unwrap().len());
}

// One link per library, so the default drop would recurse as deep as the libraries nest.
#[test]
fn a_long_chain_of_rpath_views_drops_without_recursion() {
    let view = (0..200_000).fold(RpathView::default(), RpathView::below);
    assert_eq!(view.lists().count(), 200_000);
    drop(view);
}

// A 64-bit little-endian ELF with these strings and dynamic entries, and a loader path if `program`.
// The entries come before a DT_NULL, and a name's value is its offset in the strings.
fn with_entries(program: bool, strings: &[u8], entries: &[[u64; 2]]) -> Vec<u8> {
    let interp = b"/ld.so\0";
    let headers = 64 + 4 * 56;
    let names = headers + interp.len();
    let table = (names + strings.len()).next_multiple_of(8);
    let place = [[5, names as u64], [10, strings.len() as u64]];
    let entries = [&place, entries, &[[0, 0]]].concat();
    let whole = table + entries.len() * 16;
    let mut file = b"\x7fELF\x02\x01\x01".to_vec();
    file.resize(16, 0);
    for half in [3u16, goblin::elf::header::EM_X86_64, 1, 0] {
        file.extend(half.to_le_bytes());
    }
    for word in [0u64, 64, 0] {
        file.extend(word.to_le_bytes());
    }
    for half in [0u16, 0, 64, 56, 4, 64, 0, 0] {
        file.extend(half.to_le_bytes());
    }
    let interp_type = if program { 3 } else { 0 };
    for (kind, start, len) in [
        (6u32, 64, 4 * 56),
        (interp_type, headers, interp.len()),
        (1, 0, whole),
        (2, table, entries.len() * 16),
    ] {
        file.extend(kind.to_le_bytes());
        file.extend(6u32.to_le_bytes());
        for value in [start, start, start, len, len, 8] {
            file.extend((value as u64).to_le_bytes());
        }
    }
    file.extend(interp);
    file.extend(strings);
    file.resize(table, 0);
    file.extend(entries.concat().iter().flat_map(|n| n.to_le_bytes()));
    file
}

const AUDIT: u64 = 0x6fff_fefc;
const DEPAUDIT: u64 = 0x6fff_fefb;
const FILTER: u64 = 0x7fff_ffff;
const AUXILIARY: u64 = 0x7fff_fffd;

#[test]
fn the_entries_that_load_a_library_are_read_as_glibc_reads_them() {
    let strings = b"\0a.so\0b.so\0:\0";
    let [a, b, colon] = [1, 6, 11];
    let entries = [
        [AUDIT, a],
        [AUXILIARY, a],
        [FILTER, a],
        [FILTER, b],
        [FILTER, a],
        [AUDIT, b],
        [DEPAUDIT, colon],
        // Outside the file.
        [FILTER, 9999],
    ];
    let read = |program| {
        let bytes = with_entries(program, strings, &entries);
        parse_elf_info(&bytes).unwrap();
        let found = other_loads(&bytes).unwrap();
        assert!(!found.more);
        found.entries
    };
    let own = |list: &[(&'static str, &str)]| -> Vec<_> {
        list.iter()
            .map(|(kind, name)| (*kind, (*name).to_owned()))
            .collect()
    };
    let filters = own(&[
        ("DT_AUXILIARY", "a.so"),
        ("DT_FILTER", "a.so"),
        ("DT_FILTER", "b.so"),
    ]);
    // Of a library, glibc reads no audit entry, and of a program the last of each type.
    assert_eq!(read(false), filters);
    assert_eq!(read(true), [own(&[("DT_AUDIT", "b.so")]), filters].concat());
}

// Many entries, each with a long name that starts at another byte of one string.
#[test]
fn a_file_with_many_entries_that_load_a_library_gives_few_short_lines() {
    let mut strings = vec![b'\n'; 200_000];
    strings.push(0);
    let entries: Vec<_> = (0..100_000).map(|at| [FILTER, at]).collect();
    let bytes = with_entries(false, &strings, &entries);
    let path = PathBuf::from("/lib/libmany.so");
    let object = parse_elf(&bytes, true).unwrap();
    let mut resolution = Resolution::default();
    resolution.objects.insert(path, object);
    let warnings = resolution.other_load_warnings();
    // The names have equal starts, so their warnings are equal lines.
    let [one, last] = &warnings[..] else {
        panic!("{} warnings", warnings.len());
    };
    assert!(one.len() < 3 * NAME_MAX && one.contains("\\n...`"), "{one}");
    assert!(!one.contains('\n'));
    assert!(last.contains("more than 16 entries"), "{last}");

    let distinct: Vec<u8> = (0..99)
        .flat_map(|n| format!("lib{n:02}.so\0").into_bytes())
        .collect();
    let entries: Vec<_> = (0..99).map(|n| [FILTER, n * 9]).collect();
    let bytes = with_entries(false, &distinct, &entries);
    let object = parse_elf(&bytes, true).unwrap();
    resolution.objects.insert("/lib/libmany.so".into(), object);
    assert_eq!(resolution.other_load_warnings().len(), OTHER_LOADS_MAX + 1);
    // musl reads none of them.
    resolution.musl = Some(MuslSearch::default());
    assert_eq!(resolution.other_load_warnings(), [] as [String; 0]);
}

#[test]
fn a_library_that_the_loader_finds_by_the_name_of_an_entry_gives_no_warning() {
    let long = ["a.so"; OTHER_LOADS_MAX + 1].join(":");
    // The entry, the library's file and DT_SONAME, and whether it warns.
    let cases = [
        (FILTER, "libown.so", "lib1.so", Some("libown.so"), false),
        (FILTER, "libown.so", "lib1.so", Some("libother.so"), true),
        (FILTER, "libfile.so", "libfile.so", None, false),
        // `ldconfig` skips a file of this name.
        (FILTER, "libown.so", "own.so", Some("libown.so"), true),
        (FILTER, "/lib/libfile.so", "libfile.so", None, true),
        // One name, not a list.
        (FILTER, "liba.so:liba.so", "liba.so", None, true),
        (AUDIT, "liba.so::liba.so", "liba.so", None, false),
        (AUDIT, "liba.so:libb.so", "liba.so", None, true),
        (AUDIT, &long[5..], "lib1.so", Some("a.so"), false),
        (AUDIT, &long, "lib1.so", Some("a.so"), true),
    ];
    let resolution = |tag, name: &str, file: &str, soname: Option<&str>| {
        let strings = [b"\0", name.as_bytes(), b"\0"].concat();
        let bytes = with_entries(tag == AUDIT, &strings, &[[tag, 1]]);
        let app = parse_elf(&bytes, true).unwrap();
        let mut lib = app.clone();
        lib.other_loads = OtherLoads::default();
        lib.info.soname = soname.map(str::to_owned);
        let path = Path::new("/lib").join(file);
        Resolution {
            libs: vec![ResolvedLib {
                soname: "any".into(),
                path: path.clone(),
            }],
            objects: [("/app".into(), app), (path, lib)].into(),
            ..Resolution::default()
        }
    };
    let warns = |resolution: &Resolution| resolution.other_load_warnings().len() == 1;
    for (tag, name, file, soname, want) in cases {
        let found = resolution(tag, name, file, soname);
        assert_eq!(warns(&found), want, "{tag:#x} {name} {file} {soname:?}");
    }
    // The cache gives a library only to an object of its class and machine.
    let change: [fn(&mut ElfInfo); 2] = [
        |info| info.is_64 = false,
        |info| info.machine = goblin::elf::header::EM_AARCH64,
    ];
    for change in change {
        let mut other = resolution(FILTER, "liba.so", "liba.so", None);
        assert!(!warns(&other));
        let lib = other.objects.get_mut(Path::new("/lib/liba.so")).unwrap();
        change(&mut lib.info);
        assert!(warns(&other));
    }
    // What the walk found for the same object under the same name.
    let edge = |name: &str| DepEdge {
        from: "/app".into(),
        soname: name.into(),
        to: Some("/lib/lib1.so".into()),
        ..DepEdge::default()
    };
    let (x, relative) = ("x.so", "sub/x.so");
    let from = |from: &str| DepEdge {
        from: from.into(),
        ..edge(x)
    };
    let lost = DepEdge {
        to: None,
        ..edge(x)
    };
    let as_written = DepEdge {
        as_written: true,
        ..edge(x)
    };
    for (name, edge, want) in [
        (x, edge(x), false),
        ("/opt/x.so", edge("/opt/x.so"), false),
        (relative, edge(relative), true),
        (x, from("/lib/lib1.so"), true),
        (x, lost, true),
        (x, as_written, true),
    ] {
        let mut found = resolution(FILTER, name, "lib1.so", None);
        found.edges.push(edge.clone());
        assert_eq!(warns(&found), want, "{edge:?}");
    }
}

// The CPU time of this thread, which other work on the host does not add to.
fn thread_cpu_time() -> std::time::Duration {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` is a valid timespec for the call to write.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &raw mut now) };
    assert_eq!(rc, 0);
    std::time::Duration::new(
        now.tv_sec.try_into().unwrap(),
        now.tv_nsec.try_into().unwrap(),
    )
}

// A scan of the edges for each name takes about 100 times as long.
#[test]
fn many_libraries_with_entries_that_load_a_library_are_checked_in_little_time() {
    const LIBS: usize = 3000;
    let strings: Vec<u8> = (0..16)
        .flat_map(|n| format!("x{n:02}\0").into_bytes())
        .collect();
    let entries: Vec<_> = (0..16).map(|n| [FILTER, n * 4]).collect();
    let object = parse_elf(&with_entries(false, &strings, &entries), true).unwrap();
    let mut resolution = Resolution::default();
    for n in 0..LIBS {
        let path = PathBuf::from(format!("/lib/lib{n:04}.so"));
        resolution.objects.insert(path.clone(), object.clone());
        resolution.edges.push(DepEdge {
            from: "/app".into(),
            soname: format!("lib{n:04}.so"),
            to: Some(path.clone()),
            ..DepEdge::default()
        });
        let soname = String::new();
        resolution.libs.push(ResolvedLib { soname, path });
    }
    let start = thread_cpu_time();
    let warnings = resolution.other_load_warnings();
    let took = thread_cpu_time().saturating_sub(start);
    let (last, shown) = warnings.split_last().unwrap();
    assert!(took < std::time::Duration::from_secs(3), "{took:?}");
    // TASK-993. The rest is counted.
    let bytes: usize = shown.iter().map(String::len).sum();
    assert!(
        (PRINTED_MAX..PRINTED_MAX + 1000).contains(&bytes),
        "{bytes}"
    );
    let more = LIBS * 16 - shown.len();
    assert!(
        last.starts_with(&format!(
            "{more} more warnings about an entry of the type DT_FILTER are left out"
        )),
        "{last}"
    );
    // They hide no other type.
    let end = Path::new("/lib/lib2999.so");
    let object = with_entries(false, b"one\0", &[[AUXILIARY, 0]]);
    let object = parse_elf(&object, true).unwrap();
    resolution.objects.insert(end.into(), object);
    let warnings = resolution.other_load_warnings();
    let one = warnings.iter().filter(|w| w.contains("DT_AUXILIARY"));
    assert_eq!(one.count(), 1);
}

// TASK-993. The other notes and warnings have the same limit, and a normal number of them stays whole.
#[test]
fn a_kind_of_note_or_warning_has_a_limit() {
    let line = |about, text: &str| Line::new(about, text.to_owned());
    let few = [line("x", "a"), line("x", "b")];
    assert_eq!(capped(&few, "notes about"), ["a", "b"]);
    let long = "x".repeat(PRINTED_MAX / 2);
    let mut lines = vec![line("a thing", &long); 5];
    lines.push(line("another", "the only one"));
    let shown = capped(&lines, "notes about");
    let left =
        "3 more notes about a thing are left out, because there are too many or they are too long";
    assert_eq!(shown, [&*long, &*long, "the only one", left]);
    // One line is never left out, however long it is.
    let huge = [line("x", &"x".repeat(2 * PRINTED_MAX))];
    assert_eq!(capped(&huge, "notes about").len(), 1);
}

// TASK-993. Many libraries of another architecture do not hide the warning about a library that only a
// RUNPATH entry through a file finds, or a deprecation of another kind.
#[test]
fn a_flood_of_one_warning_leaves_the_others() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let deep = format!("opt/{0}/{0}/{0}", "d".repeat(250));
    let names: Vec<_> = (0..400).map(|n| format!("lib{n:03}.so")).collect();
    let needed: Vec<_> = names
        .iter()
        .map(|name| &**name)
        .chain(["libt.so"])
        .collect();
    let exe = root.join("exe");
    let runpaths = [&*format!("/{deep}"), "/opt/file/../t"];
    let mut infos = HashMap::from([(exe.clone(), elf(&needed, &[], &runpaths, None))]);
    let mut other = elf(&[], &[], &[], None);
    other.machine = goblin::elf::header::EM_AARCH64;
    for name in &names {
        infos.insert(root.join(&deep).join(name), other.clone());
    }
    infos.insert(root.join("opt/t/libt.so"), elf(&[], &[], &[], None));
    for file in infos.keys() {
        touch(file);
    }
    touch(&root.join("opt/file"));
    let mut res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
    assert!(res.missing.is_empty(), "{:?}", res.missing);
    let one = |lines: &[Line], text: &str| {
        let shown = capped(lines, "warnings about");
        assert!(shown.len() < 400, "{}", shown.len());
        assert!(shown[0].contains("lib000.so"), "{}", shown[0]);
        assert_eq!(shown.iter().filter(|l| l.contains(text)).count(), 1);
        let left =
            "more warnings about a library of another architecture, which 3.0 will refuse, are";
        assert!(shown.last().unwrap().contains(left), "{:?}", shown.last());
    };
    one(&res.arch_warnings, "libt.so");
    assert_eq!(res.deprecated.len(), 400);
    res.deprecated
        .push(Line::new("another thing", "the other".to_owned()));
    one(&res.deprecated, "the other");
}

// An --include file for another CPU in a directory with ':' and a damaged copy in the default directory:
// 2.9.3 took the first, and gave a result although another library is missing.
#[test]
fn a_missing_library_beside_a_refused_one_gives_a_result_as_in_293() {
    struct Damaged(MapSource, PathBuf);
    impl LinkInfoSource for Damaged {
        fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
            if canonical(path) == self.1 {
                bail!("damaged");
            }
            self.0.read(path)
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let (exe, other, damaged) = (
        root.join("exe"),
        root.join("opt/x:y/libx.so"),
        root.join("usr/lib/libx.so"),
    );
    let mut info = elf(&[], &[], &[], None);
    info.machine = goblin::elf::header::EM_AARCH64;
    let program = |needed: &[&str]| elf(needed, &[], &["/opt/x:y"], None);
    for file in [&exe, &other, &damaged] {
        touch(file);
    }
    let walk = |needed: &[&str]| {
        let infos = HashMap::from([
            (exe.clone(), program(needed)),
            (other.clone(), info.clone()),
        ]);
        let source = Damaged(MapSource { infos }, damaged.clone());
        resolve_with(&exe, &Sysroot::new(root), &["libx.so".into()], &source).unwrap()
    };
    assert_eq!(walk(&[]).missing, [""; 0]);
    let found = walk(&["libgone.so"]);
    assert_eq!(found.missing, ["libgone.so"]);
    assert!(found.libs.iter().any(|lib| lib.path == other), "{found:?}");
}

// TASK-1150. The search takes a path that it cannot read for a missing one. The child prints to stderr.
#[test]
fn an_error_of_the_disk_on_a_search_path_gives_one_warning() {
    const AT: &str = "SCRATCHSMITH_TEST_UNREAD";
    if let Ok(at) = std::env::var(AT) {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(tmp.path());
        let exe = root.join("exe");
        let names = ["liba.so", "libb.so"];
        let mut infos = HashMap::from([(exe.clone(), elf(&names, &[], &["/opt/lib"], None))]);
        for name in names {
            for dir in ["opt/lib", "usr/lib"] {
                infos.insert(root.join(dir).join(name), elf(&[], &[], &[], None));
            }
        }
        for file in infos.keys() {
            touch(file);
        }
        WALK_FAILS_AT.set((!at.is_empty()).then(|| root.join(&at)));
        let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
        let dir = if at.is_empty() { "opt/lib" } else { "usr/lib" };
        assert_eq!(res.libs[1].path, root.join(dir).join("libb.so"));
        return;
    }
    let test = "resolver::tests::an_error_of_the_disk_on_a_search_path_gives_one_warning";
    for (at, warnings) in [("", 0), ("opt/lib", 1)] {
        let out = crate::test_support::rerun(test, [(AT, at)]).unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        let told = stderr
            .lines()
            .filter(|l| l.starts_with("warning: cannot read "));
        let told: Vec<_> = told.collect();
        assert_eq!(told.len(), warnings, "{stderr}");
        assert!(
            told.iter()
                .all(|l| l.contains("/opt/lib") && l.contains("os error 5")),
            "{stderr}"
        );
    }
}

// TASK-806. The host's own ldconfig caches a library under a needed name exactly when the three checks
// of the walk say so. In the image, the real file has a link by the needed name beside it, or a link in
// the listed directory of another library, as the second walk of an --include library can leave it.
#[test]
fn the_names_that_ldconfig_caches_are_those_of_the_host_ldconfig() {
    use crate::ldcache::tests::{host_ldconfig, tiny_dso_bytes};
    let ldconfig = required!(host_ldconfig(), "ldconfig is not installed");
    let machine = host_machine();
    // The real file, its DT_SONAME, and the needed name.
    let cases = [
        ("libh.so.1", Some("libh.so.1"), "libh.so.1"),
        ("libh.so.1", Some("libh.so.1"), "libh.so"),
        ("libh.so.1.2", Some("libh.so.1"), "libh.so"),
        ("libh.so.1.2", Some("libh.so.1"), "libh.so.1"),
        ("libh.so.1.2", None, "libh.so.1"),
        ("libh.so.1.2", Some("libh.so.1"), "libh.so.1.2"),
        ("libh.so.1", Some("libg.so.1"), "libh.so.1"),
        ("libh.so.1", Some("libg.so.1"), "libh.so"),
        ("libplug.so", Some("plug"), "plug"),
        ("plug", Some("libplug.so"), "libplug.so"),
        ("plug", None, "plug"),
        ("libh.so.1;a", Some("libh.so.1;a"), "libh.so.1;a"),
        ("libh.so.1", Some("libh.so.1;a"), "libh.so.1;a"),
        ("libh.so.1;a", Some("libh.so.1"), "libh.so.1"),
        ("libh.so.dpkg-new", None, "libh.so.dpkg-new"),
        ("libh.so.dpkg-new", None, "libh.so"),
        ("libh.so.1", Some("d/libh.so.1"), "libh.so.1"),
    ];
    for (file, own, needed) in cases {
        for (dir, linked) in [("/opt/lib", "/opt/lib"), ("/opt/a:b", "/opt/x")] {
            let case = format!("{file} with {own:?} as {needed}, linked in {linked}");
            let tmp = tempfile::tempdir().unwrap();
            let root = &canonical(tmp.path());
            let under = |dir: &str, name: &str| root.join(&dir[1..]).join(name);
            let (real, at) = (under(dir, file), under(linked, needed));
            let other = under(linked, "libother.so");
            for (path, own) in [(&other, None), (&real, own)] {
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, tiny_dso_bytes(machine, own.map(str::as_bytes))).unwrap();
            }
            if at != real {
                std::os::unix::fs::symlink(Path::new(dir).join(file), &at).unwrap();
            }
            let info = elf(&[], &[], &[], None);
            let info = ElfInfo { machine, ..info };
            let miss = cache_miss(needed, &at, &GoblinSource, root);
            let lib = |path: &Path, soname: &str| ResolvedLib {
                soname: soname.to_owned(),
                path: path.to_owned(),
            };
            let object = Object {
                info: read_elf_info(&real).unwrap(),
                versions: SymbolVersions::default(),
                other_loads: OtherLoads::default(),
            };
            // The stager links the first needed name beside the real file.
            let first = if linked == dir { needed } else { file };
            let walk = Resolution {
                sysroot: Sysroot::new(root).root().clone(),
                libs: vec![lib(&other, "libother.so"), lib(&real, first)],
                edges: vec![DepEdge {
                    from: root.join("opt/exe"),
                    // A name with a slash opens at its path.
                    soname: format!("{linked}/{needed}"),
                    to: Some(real.clone()),
                    ..DepEdge::default()
                }],
                objects: [(real.clone(), object)].into(),
                ..Resolution::default()
            };
            let cached = caches(&walk, needed, &info, &GoblinSource);
            let held = HeldNames::new(&walk).hold(Path::new("/none"), &info, needed);

            fs::create_dir_all(root.join("etc")).unwrap();
            fs::write(root.join("etc/ld.so.conf"), format!("{dir}\n{linked}\n")).unwrap();
            let run = std::process::Command::new(ldconfig)
                .args(["-X", "-r"])
                .arg(root)
                .output()
                .unwrap();
            assert!(run.status.success(), "{case}: {run:?}");
            let cache = fs::read(root.join("etc/ld.so.cache")).unwrap();
            let entries = crate::ldcache::parse(&cache).unwrap();
            let theirs = |dir: &str| {
                let at =
                    |e: &crate::ldcache::Entry| e.path.starts_with(format!("{dir}/").as_bytes());
                let mut entries = entries.iter();
                entries.any(|e| e.soname == needed.as_bytes() && at(e))
            };
            assert_eq!(cached, theirs(linked) || theirs(dir), "{case}: {entries:?}");
            // The other two know no link in another directory.
            if linked == dir {
                assert_eq!(miss.is_none(), theirs(dir), "{case}: {miss:?}");
                assert!(!held || theirs(dir), "{case}");
            }
        }
    }
}

// A program that needs `libfoo.so.1`, in a root whose `ld.so.conf` names `/usr/local/lib`.
struct ConfRoot {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    infos: HashMap<PathBuf, ElfInfo>,
}

impl ConfRoot {
    fn new(app: ElfInfo, libs: &[(&str, ElfInfo)]) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(tmp.path());
        let mut infos = HashMap::new();
        for (at, info) in [("app/app", app)].iter().chain(libs) {
            touch(&root.join(at));
            infos.insert(root.join(at), info.clone());
        }
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(root.join("etc/ld.so.conf"), "/usr/local/lib\n").unwrap();
        Self {
            _tmp: tmp,
            root,
            infos,
        }
    }

    fn walk(&self, image: bool, includes: &[String]) -> Resolution {
        let sysroot = if image {
            Sysroot::of(Root::of_image(self.root.clone(), "img@sha256:0"))
        } else {
            Sysroot::new(&self.root)
        };
        let source = MapSource {
            infos: self.infos.clone(),
        };
        resolve_with(&self.root.join("app/app"), &sysroot, includes, &source).unwrap()
    }

    fn libs(&self, walk: &Resolution) -> Vec<String> {
        let libs = walk
            .libs
            .iter()
            .map(|lib| lib.path.strip_prefix(&self.root));
        libs.map(|lib| lib.unwrap().to_str().unwrap().to_owned())
            .collect()
    }
}

fn needs(names: &[&str]) -> ElfInfo {
    elf(names, &[], &[], None)
}

const LOCAL: &str = "usr/local/lib/libfoo.so.1";
const SYSTEM: &str = "usr/lib/libfoo.so.1";

// TASK-1111.
#[test]
fn a_library_in_a_folder_of_ld_so_conf_is_found() {
    let tree = ConfRoot::new(
        needs(&["libfoo.so.1"]),
        &[
            (LOCAL, needs(&["libbar.so.1"])),
            ("usr/local/lib/libbar.so.1", needs(&[])),
            ("usr/local/lib/libplug.so", needs(&[])),
        ],
    );
    for image in [false, true] {
        let walk = tree.walk(image, &["libplug.so".into()]);
        let want = [
            LOCAL,
            "usr/local/lib/libbar.so.1",
            "usr/local/lib/libplug.so",
        ];
        assert_eq!(tree.libs(&walk), want);
        assert_eq!(walk.missing, [""; 0]);
        assert_eq!(walk.arch_warnings, [""; 0]);
        assert_eq!(walk.hints, [""; 0]);
        assert_eq!(walk.notes, [""; 0]);
    }
    fs::remove_file(tree.root.join("etc/ld.so.conf")).unwrap();
    for image in [false, true] {
        assert_eq!(tree.walk(image, &[]).missing, ["libfoo.so.1"]);
    }
}

#[test]
fn the_pick_of_a_sysroot_stays_and_that_of_an_image_is_the_loaders() {
    let tree = ConfRoot::new(
        needs(&["libfoo.so.1"]),
        &[(LOCAL, needs(&[])), (SYSTEM, needs(&["libgone.so"]))],
    );
    let walk = tree.walk(false, &[]);
    assert_eq!(tree.libs(&walk), [SYSTEM]);
    let want = "the loader of the root takes libfoo.so.1 from /usr/local/lib (named in \
                /etc/ld.so.conf), and the image gets the one in /usr/lib. 3.0 will follow the loader";
    assert_eq!(walk.arch_warnings, [want]);
    assert_eq!(walk.deprecated, [want]);
    // It must not change what ships with an added file or a tini.
    assert_eq!(walk.warnings_of_295().count(), 0);
    let walk = tree.walk(true, &[]);
    assert_eq!(tree.libs(&walk), [LOCAL]);
    assert_eq!(walk.missing, [""; 0]);
    assert_eq!(walk.arch_warnings, [""; 0]);
    // The same file by two names.
    fs::remove_file(tree.root.join(LOCAL)).unwrap();
    std::os::unix::fs::symlink("/usr/lib/libfoo.so.1", tree.root.join(LOCAL)).unwrap();
    assert_eq!(tree.walk(false, &[]).arch_warnings, [""; 0]);
}

#[test]
fn an_entry_that_the_loader_searches_comes_before_ld_so_conf() {
    // The loader does not search the second one.
    for (entry, image_takes, warnings) in [("/opt", "opt/libfoo.so.1", 0), ("opt", LOCAL, 1)] {
        let app = ElfInfo {
            runpaths: vec![entry.into()],
            ..needs(&["libfoo.so.1"])
        };
        let opt = if entry == "opt" { "app/opt" } else { "opt" }.to_owned() + "/libfoo.so.1";
        let tree = ConfRoot::new(app, &[(LOCAL, needs(&[])), (&opt, needs(&[]))]);
        let walk = tree.walk(false, &[]);
        assert_eq!(tree.libs(&walk), [&*opt]);
        assert_eq!(walk.arch_warnings.len(), warnings);
        assert_eq!(tree.libs(&tree.walk(true, &[])), [image_takes]);
    }
}

// The loader reads only the last list, and finds the folder of the first one through the cache.
#[test]
fn a_folder_of_ld_so_conf_that_a_dead_list_names_too_gives_no_note() {
    let app = ElfInfo {
        runpaths: vec!["/usr/local/lib".into(), "/opt".into()],
        ..needs(&["libfoo.so.1"])
    };
    let tree = ConfRoot::new(app, &[(LOCAL, needs(&[]))]);
    for (image, notes) in [(true, 0), (false, 1)] {
        let walk = tree.walk(image, &[]);
        assert_eq!(tree.libs(&walk), [LOCAL]);
        assert_eq!(walk.notes.len(), notes, "{:?}", walk.notes);
        assert_eq!(walk.arch_warnings, [""; 0]);
    }
}

// A walk that misses no library ignores those folders, also for one of another machine.
#[test]
fn a_walk_that_misses_nothing_takes_nothing_from_ld_so_conf() {
    let warned = |walk: &Resolution| {
        let from_conf = |line: &Line| {
            let name = line.strip_prefix("the loader of the root takes ")?;
            name.split_once(" from /usr/local/lib ")
                .map(|(name, _)| name.to_owned())
        };
        walk.arch_warnings
            .iter()
            .filter_map(from_conf)
            .collect::<Vec<_>>()
    };
    let conf = [
        ("usr/local/lib/libm1.so", needs(&[])),
        ("usr/local/lib/libv.so", needs(&[])),
    ];
    // ldconfig caches the program's `libv.so` only by its link, which the search takes last.
    let own = ElfInfo {
        soname: Some("libv.so.1".into()),
        ..needs(&[])
    };
    for included in [false, true] {
        let needed = ["libv.so", "libm1.so"];
        let app = ElfInfo {
            runpaths: vec!["/opt/x:y".into()],
            ..needs(&needed[..if included { 1 } else { 2 }])
        };
        let libs = [
            ("opt/x:y/libv.so.1", own.clone()),
            ("usr/lib/libm1.so", elf_32()),
        ];
        let mut tree = ConfRoot::new(app, &[&conf[..], &libs].concat());
        std::os::unix::fs::symlink("libv.so.1", tree.root.join("opt/x:y/libv.so")).unwrap();
        let includes = if included {
            vec!["libm1.so".into()]
        } else {
            vec![]
        };
        let walk = tree.walk(false, &includes);
        assert_eq!(tree.libs(&walk), ["opt/x:y/libv.so.1", "usr/lib/libm1.so"]);
        assert_eq!(warned(&walk), needed);
        assert!(walk.arch_warnings.iter().any(|line| line.misfit.is_some()));
        // Without that one, a library is missing.
        let misfit = tree.root.join("usr/lib/libm1.so");
        fs::remove_file(&misfit).unwrap();
        tree.infos.remove(&misfit);
        let walk = tree.walk(false, &includes);
        assert_eq!(
            tree.libs(&walk),
            ["usr/local/lib/libv.so", "usr/local/lib/libm1.so"]
        );
        assert_eq!(walk.arch_warnings, [""; 0]);
    }
    // The loader does not load the `libm1.so` that has loaded `libv.so` before `libu.so` needs it.
    for runpath in ["/usr/lib", "/opt"] {
        let m1 = ElfInfo {
            needed: vec!["libv.so".into()],
            runpaths: vec![runpath.into()],
            ..elf_32()
        };
        let own = format!("{}/libv.so", runpath.trim_start_matches('/'));
        let libs = [
            ("usr/lib/libm1.so", m1),
            ("usr/lib/libu.so", needs(&["libv.so"])),
            (&*own, needs(&[])),
        ];
        let tree = ConfRoot::new(
            needs(&["libm1.so", "libu.so"]),
            &[&conf[..], &libs].concat(),
        );
        let walk = tree.walk(false, &[]);
        assert_eq!(
            tree.libs(&walk),
            ["usr/lib/libm1.so", "usr/lib/libu.so", &own]
        );
        assert_eq!(warned(&walk), ["libm1.so", "libv.so"]);
    }
    // The loader skips one of another machine also in a folder that it searches first.
    let app = ElfInfo {
        runpaths: vec!["/opt".into()],
        ..needs(&["libm1.so"])
    };
    let tree = ConfRoot::new(app, &[&conf[..], &[("opt/libm1.so", elf_32())]].concat());
    let walk = tree.walk(false, &[]);
    assert_eq!(tree.libs(&walk), ["opt/libm1.so"]);
    assert_eq!(warned(&walk), ["libm1.so"]);
}

// What only a walk of the program and all `--include` libraries together finds.
#[test]
fn a_pick_of_the_old_order_comes_before_ld_so_conf() {
    let first = ElfInfo {
        rpaths: vec!["/opt/private".into()],
        ..needs(&["libshared.so"])
    };
    let shared = needs(&["libdeep.so"]);
    let (deep, conf) = ("opt/private/libdeep.so", "usr/local/lib/libdeep.so");
    let mut libs = vec![
        ("usr/lib/libone.so", first),
        ("usr/lib/libtwo.so", needs(&["libshared.so"])),
        ("usr/lib/libshared.so", shared),
        (deep, needs(&[])),
        (conf, needs(&[])),
    ];
    let includes = ["libone.so".to_owned(), "libtwo.so".to_owned()];
    let tree = ConfRoot::new(needs(&[]), &libs);
    let walk = tree.walk(false, &includes);
    let found = tree.libs(&walk);
    assert!(found.contains(&deep.to_owned()), "{found:?}");
    assert!(!found.contains(&conf.to_owned()), "{found:?}");
    assert!(walk.start_refused || !walk.arch_warnings.is_empty());
    // No order finds it elsewhere.
    libs.retain(|(at, _)| *at != deep);
    let walk = ConfRoot::new(needs(&[]), &libs).walk(false, &includes);
    assert_eq!(walk.missing, [""; 0]);
    assert!(walk.libs.iter().any(|lib| lib.path.ends_with(conf)));
}

// What a walk keeps of text from a root.
fn text_of(lines: &[Line]) -> usize {
    lines.iter().map(|line| line.len()).sum()
}

// TASK-1111. Each object can need a name with any number of levels. The text about them is built once.
#[test]
fn the_note_about_many_levels_is_built_once() {
    const OBJECTS: usize = 40;
    const LEVELS: usize = 100;
    let objects: Vec<String> = (0..OBJECTS)
        .map(|i| format!("/usr/lib/liby{i}.so"))
        .collect();
    for (image, is_there) in [(false, true), (true, true), (false, false), (true, false)] {
        let object = |name: &String| (name[1..].to_owned(), needs(&["libx.so"]));
        let mut libs: Vec<_> = objects.iter().map(object).collect();
        if is_there {
            libs.push(("usr/lib/libx.so".into(), needs(&[])));
        }
        let level = |i| format!("opt/glibc-hwcaps/v{i:03}/libx.so");
        libs.extend((0..LEVELS).map(|i| (level(i), needs(&[]))));
        let libs: Vec<_> = libs
            .iter()
            .map(|(at, info)| (&**at, info.clone()))
            .collect();
        // So that the search of `--sysroot` goes on to the folders of `ld.so.conf`.
        let tree = ConfRoot::new(needs(&["libnone.so"]), &libs);
        fs::write(tree.root.join("etc/ld.so.conf"), "/opt\n").unwrap();
        LEVEL_TEXTS.set(0);
        // What an --include needs is not loaded at the start, so each of them searches for the name.
        let walk = tree.walk(image, &objects);
        let lines = if is_there { &walk.notes } else { &walk.hints };
        let about = lines
            .iter()
            .filter(|line| line.contains("`v007` and 92 more"));
        // The loader of a `--sysroot` root looks there too, but the walk only after the default dirs.
        let want = usize::from(image || !is_there);
        assert_eq!(about.count(), want, "{lines:?}");
        // A walk can have a second round.
        assert!(LEVEL_TEXTS.get() <= 2 * want, "{}", LEVEL_TEXTS.get());
        assert!(text_of(lines) < 2000, "{lines:?}");
    }
}

// TASK-1111. The folder that the loader takes a library from can have a long name, and a root many libraries.
#[test]
fn the_lines_about_a_folder_of_ld_so_conf_have_one_limit() {
    const NAMES: usize = 300;
    let long = "./".repeat(1900);
    let names: Vec<String> = (0..NAMES).map(|i| format!("libx{i}.so")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut all = names.clone();
    all.push("libnone.so");
    for has_pick in [true, false] {
        let mut info = needs(&[]);
        if !has_pick {
            info.soname = Some("x".repeat(20_000));
        }
        let mut libs = Vec::new();
        for name in &names {
            if has_pick {
                libs.push((format!("usr/lib/{name}"), needs(&[])));
            }
            libs.push((format!("opt/lib/{name}"), info.clone()));
        }
        let libs: Vec<_> = libs
            .iter()
            .map(|(at, info)| (&**at, info.clone()))
            .collect();
        let tree = ConfRoot::new(needs(&all), &libs);
        fs::write(
            tree.root.join("etc/ld.so.conf"),
            format!("/opt/{long}lib\n"),
        )
        .unwrap();
        let walk = tree.walk(false, &[]);
        let (lines, what) = if has_pick {
            assert_eq!(walk.arch_warnings, walk.deprecated);
            (&walk.deprecated, "warnings about")
        } else {
            (&walk.hints, "notes about")
        };
        assert!(
            text_of(lines) < PRINTED_MAX + 2 * PATH_MAX,
            "{}",
            text_of(lines)
        );
        // None is lost from the count, also if the lines of two walks are shown together.
        let left = NAMES - (lines.len() - 1);
        let count = |left: usize| format!("{left} more {what} {} are left out", lines[0].about);
        assert!(lines.last().unwrap().starts_with(&count(left)), "{left}");
        let two = [&lines[..], &lines[..]].concat();
        let shown = capped(&two, what);
        assert_eq!(shown.len(), lines.len());
        let left = 2 * NAMES - (lines.len() - 1);
        assert!(shown.last().unwrap().starts_with(&count(left)), "{left}");
    }
}

// TASK-1111. Each file in those folders is looked at once, however many objects need its name, and a name
// gets a few hints.
#[test]
fn the_folders_of_ld_so_conf_are_searched_once_for_a_name() {
    const FOLDERS: usize = 60;
    const NAMES: usize = 10;
    const OBJECTS: usize = 15;
    let names: Vec<String> = (0..NAMES).map(|i| format!("libx{i}.so")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let objects: Vec<String> = (0..OBJECTS).map(|i| format!("liby{i}.so")).collect();
    let needed: Vec<&str> = objects.iter().map(String::as_str).collect();
    for (image, hwcaps) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut libs: Vec<_> = objects
            .iter()
            .map(|name| (format!("usr/lib/{name}"), needs(&names)))
            .collect();
        let sub = if hwcaps {
            "glibc-hwcaps/x86-64-v3/"
        } else {
            ""
        };
        let files =
            (0..FOLDERS).flat_map(|i| names.iter().map(move |n| format!("opt/{i}/{sub}{n}")));
        let files: Vec<_> = files.collect();
        libs.extend(
            files
                .iter()
                .map(|at| (at.clone(), if hwcaps { needs(&[]) } else { elf_32() })),
        );
        let libs: Vec<_> = libs
            .iter()
            .map(|(at, info)| (at.as_str(), info.clone()))
            .collect();
        let tree = ConfRoot::new(needs(&needed), &libs);
        let conf: Vec<_> = (0..FOLDERS).map(|i| format!("/opt/{i}")).collect();
        fs::write(tree.root.join("etc/ld.so.conf"), conf.join("\n")).unwrap();
        LOOKUPS.set(0);
        PARTS.set(0);
        let walk = tree.walk(image, &[]);
        assert_eq!(walk.missing.len(), NAMES);
        let few = files.len() + 100 * OBJECTS * NAMES;
        assert!(LOOKUPS.get() < few, "{}", LOOKUPS.get());
        assert!(
            PARTS.get() < 10 * files.len() + 200 * OBJECTS * NAMES,
            "{}",
            PARTS.get()
        );
        assert_eq!(
            walk.hints.len(),
            NAMES * if hwcaps { 3 } else { 4 },
            "{:?}",
            walk.hints
        );
        if !hwcaps {
            let more =
                "`libx0.so` is in 57 more folders that /etc/ld.so.conf names, and Scratchsmith \
                        takes none of these copies.";
            assert!(
                walk.hints.iter().any(|hint| &**hint == more),
                "{:?}",
                walk.hints
            );
        }
    }
}

// TASK-1111. The limit for the paths can end the search for a name. Each copy here is a chain of long links.
#[test]
fn a_count_of_folders_that_is_cut_says_at_least() {
    let tree = ConfRoot::new(needs(&["libx.so"]), &[]);
    let at = |path: &str| tree.root.join(path);
    touch(&at("b/l0"));
    for i in 1..39 {
        let to = format!("{}l{}", "./".repeat(2000), i - 1);
        std::os::unix::fs::symlink(to, at(&format!("b/l{i}"))).unwrap();
    }
    for i in 0..200 {
        fs::create_dir_all(at(&format!("opt/{i}"))).unwrap();
        std::os::unix::fs::symlink("/b/l38", at(&format!("opt/{i}/libx.so"))).unwrap();
    }
    let folders: Vec<String> = (0..200).map(|i| format!("/opt/{i}")).collect();
    fs::write(at("etc/ld.so.conf"), folders.join("\n")).unwrap();
    let hints = tree.walk(false, &[]).hints;
    let counts = |line: &&Line| line.contains("`libx.so` is in at least ");
    assert_eq!(hints.iter().filter(counts).count(), 1, "{hints:?}");
}

#[test]
fn a_folder_of_ld_so_conf_gives_only_what_the_loader_takes_from_the_cache() {
    let soname = |name: &str| ElfInfo {
        soname: Some(name.into()),
        ..needs(&[])
    };
    let app = || needs(&["libfoo.so.1"]);
    for image in [false, true] {
        let tree = ConfRoot::new(app(), &[(LOCAL, soname("libother.so.1"))]);
        let walk = tree.walk(image, &[]);
        assert_eq!(walk.missing, ["libfoo.so.1"]);
        assert_eq!(
            walk.hints,
            ["`libfoo.so.1` is in /usr/local/lib, which /etc/ld.so.conf names, and ldconfig does \
              not cache it under that name: it lists the file by its SONAME `libother.so.1`. So the \
              loader does not find it there."]
        );
        if image {
            let _held = hold_root(&tree.root, Some("img@sha256:0"));
            let hint = tree.walk(image, &[]).hints[0].to_string();
            let named =
                "in /usr/local/lib in --sysroot-image img@sha256:0, which /etc/ld.so.conf names";
            assert!(hint.contains(named), "{hint}");
        }
        let big = ElfInfo {
            big_endian: true,
            ..needs(&[])
        };
        for (library, why) in [
            (Some(elf_32()), "it is for another architecture"),
            (Some(big), "it is for another byte order or ARM float type"),
            (None, "it is no ELF file"),
        ] {
            let mut tree = ConfRoot::new(app(), &[(LOCAL, needs(&[]))]);
            tree.infos.remove(&tree.root.join(LOCAL));
            tree.infos
                .extend(library.map(|lib| (tree.root.join(LOCAL), lib)));
            let walk = tree.walk(image, &[]);
            assert_eq!(walk.missing, ["libfoo.so.1"]);
            let hint = "`libfoo.so.1` is in /usr/local/lib, which /etc/ld.so.conf names, but";
            assert_eq!(walk.hints, [format!("{hint} {why}.")]);
        }
        // musl reads no such file.
        let musl = ElfInfo {
            interpreter: Some("/lib/ld-musl-x86_64.so.1".into()),
            ..app()
        };
        let loader = ("lib/ld-musl-x86_64.so.1", needs(&[]));
        let tree = ConfRoot::new(musl, &[loader, ("opt/lib/libfoo.so.1", needs(&[]))]);
        fs::write(tree.root.join("etc/ld.so.conf"), "/opt/lib\n").unwrap();
        assert_eq!(tree.walk(image, &[]).missing, ["libfoo.so.1"]);
        let sysroot = Sysroot::new(&tree.root);
        let source = MapSource {
            infos: tree.infos.clone(),
        };
        resolve_with(&tree.root.join("app/app"), &sysroot, &[], &source).unwrap();
        assert!(sysroot.ld_conf.get().is_none());
        // 2.11.0 took a copy that the loader skips only because it found no other.
        let tree = ConfRoot::new(app(), &[(SYSTEM, elf_32()), (LOCAL, needs(&[]))]);
        let walk = tree.walk(image, &[]);
        assert_eq!(tree.libs(&walk), [if image { LOCAL } else { SYSTEM }]);
        assert_eq!(walk.arch_warnings.len(), if image { 0 } else { 2 });
    }
}
