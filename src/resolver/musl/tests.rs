use super::*;
use crate::display::breaks_a_line;
use crate::resolver::tests::{
    assert_not_found, climbing_root, elf, elf_32, elf_aarch64, has, mkfifo, resolve_err,
    resolve_swapped, returns, secret, touch, with_both_opens, Counting, MapSource, Pinning,
    RootSpy, SwapBeforeReadIn,
};
use crate::resolver::{canonical, read_elf_info, resolve_with};
use crate::test_support::required;
use std::fs;

// The musl walk (decision-043). The loader sits where Alpine puts it, with no path file, so
// the system dirs are musl's defaults unless a test writes one.

// TASK-425: the musl walk keeps the ELF type of a library the binary named and of an
// `--include`d ELF alike, so the stager checks each copy (TASK-370, TASK-405).
#[test]
fn a_declared_library_and_an_include_keep_their_elf_type() {
    use goblin::elf::header::{ET_DYN, ET_EXEC};
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    let dep = root.join("lib/libdep.so.1");
    let plug = root.join("plug/plugin.so");
    touch(&dep);
    touch(&plug);
    let mut plugin = elf(&[], &[], &[], None);
    plugin.e_type = ET_EXEC;
    let infos = HashMap::from([
        (canonical(&exe), bin(&["libdep.so.1"], &[], &[])),
        (canonical(&plug), plugin),
    ]);
    let include = plug.display().to_string();
    let res = resolve_with(
        &exe,
        &Sysroot::new(root),
        std::slice::from_ref(&include),
        &with_leaves(root, infos),
    )
    .unwrap();
    assert!(res.musl.is_some(), "{res:?}");
    assert_eq!(res.elf_types.get(&canonical(&dep)), Some(&ET_DYN));
    assert_eq!(res.elf_types.get(&canonical(&plug)), Some(&ET_EXEC));
}

const LOADER: &str = "/lib/ld-musl-x86_64.so.1";

// A sysroot with the binary at `/app/exe` and the musl loader in place.
fn setup(root: &Path) -> PathBuf {
    let exe = root.join("app/exe");
    touch(&exe);
    touch(&root.join(LOADER.trim_start_matches('/')));
    exe
}

fn bin(needed: &[&str], rpaths: &[&str], runpaths: &[&str]) -> ElfInfo {
    elf(needed, rpaths, runpaths, Some(LOADER))
}

// Resolve, with every touched file that has no facts of its own scripted as a leaf.
fn resolve(exe: &Path, root: &Path, infos: HashMap<PathBuf, ElfInfo>) -> Resolution {
    resolve_with(exe, &Sysroot::new(root), &[], &with_leaves(root, infos)).unwrap()
}

// `infos`, with every touched file under `root` that has none scripted as a leaf.
fn with_leaves(root: &Path, mut infos: HashMap<PathBuf, ElfInfo>) -> MapSource {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else if fs::read(&path).is_ok_and(|b| b.starts_with(b"\x7fELF")) {
                out.push(canonical(&path));
            }
        }
    }
    let mut files = Vec::new();
    walk(root, &mut files);
    for file in files {
        infos
            .entry(file)
            .or_insert_with(|| elf(&[], &[], &[], None));
    }
    MapSource { infos }
}

// TASK-678. musl opens a name as it is written, `$ORIGIN` included.
#[test]
fn origin_in_a_name_is_not_expanded() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    touch(&root.join("app/libx.so"));
    let name = "$ORIGIN/libx.so";
    let run = || {
        let infos = HashMap::from([(exe.clone(), bin(&[name], &[], &[]))]);
        resolve(&exe, root, infos)
    };
    let res = run();
    assert_eq!(res.missing, [name]);
    let hint = "musl expands no `$` token in the name of a library";
    assert!(res.hints[0].starts_with(hint), "{:?}", res.hints);
    assert!(res.hints[0].ends_with("in RUNPATH."), "{:?}", res.hints);
    // An --include is no name to link by.
    let infos = HashMap::from([(exe.clone(), bin(&[], &[], &[]))]);
    let source = with_leaves(root, infos);
    let includes = [name.to_string()];
    let res = resolve_with(&exe, &Sysroot::new(root), &includes, &source).unwrap();
    assert_eq!(res.missing, [name]);
    let fix = "Give --include a path with no token.";
    assert!(res.hints[0].ends_with(fix), "{:?}", res.hints);
    let literal = root.join("app/$ORIGIN/libx.so");
    touch(&literal);
    assert_eq!(run().libs[0].path, literal);
}

// TASK-582: the program walk's pins close before the library walk reads a file of its
// own. The program's own resolution holds the ones that ship.
#[test]
fn an_added_library_walk_holds_no_pin_of_the_program_walk() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    let plug = root.join("plug/libplug.so");
    let own = root.join("app/own/libown.so.1");
    let dep = root.join("deps/libdep.so.1");
    for path in [&plug, &own, &dep] {
        touch(path);
    }
    let infos = HashMap::from([
        (
            canonical(&exe),
            bin(&["libown.so.1"], &[], &["$ORIGIN/own:/deps"]),
        ),
        (canonical(&plug), elf(&["libdep.so.1"], &[], &[], None)),
    ]);
    let source = Pinning::new(with_leaves(root, infos));
    let res = resolve_musl_library_with(&plug, &exe, &Sysroot::new(root), &source).unwrap();
    assert_eq!(res.libs[0].path, dep, "{res:?}");
    let open_at = source.open_at.borrow();
    assert!(
        open_at.contains_key(&own),
        "the program walk read its library"
    );
    assert!(!open_at[&dep].contains(&own), "{:?}", open_at[&dep]);
}

// TASK-563. A library musl finds in a system directory is walked inside the root: a
// link that climbs out of it stays in the root, as `..` stops there.
#[test]
fn a_musl_library_through_a_climbing_link_is_the_roots() {
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let root = base.join("root");
    let exe = setup(&root);
    touch(&root.join("host/libx.so.1"));
    touch(&base.join("host/libx.so.1"));
    std::os::unix::fs::symlink("../../host/libx.so.1", root.join("lib/libx.so.1")).unwrap();
    let infos = HashMap::from([(canonical(&exe), bin(&["libx.so.1"], &[], &[]))]);
    let res = resolve(&exe, &root, infos);
    let paths: Vec<_> = res.libs.iter().map(|l| l.path.clone()).collect();
    assert_eq!(paths, [root.join("host/libx.so.1")], "{res:?}");
}

// TASK-563. musl's search finds a library, reads it and judges its arch inside the root.
#[test]
fn the_musl_walk_finds_reads_and_judges_a_library_through_the_root() {
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let root = base.join("root");
    let exe = setup(&root);
    // Inside the root, the link names `<root>/host/libx.so.1`. Through the host it names
    // `<base>/host/libx.so.1`, which is not there.
    touch(&root.join("host/libx.so.1"));
    std::os::unix::fs::symlink("../../host/libx.so.1", root.join("lib/libx.so.1")).unwrap();
    let loader = root.join(LOADER.trim_start_matches('/'));
    let spy = RootSpy::new(
        &root,
        &[
            (exe.clone(), bin(&["libx.so.1"], &[], &[])),
            (root.join("host/libx.so.1"), elf_32()),
            (loader, elf(&[], &[], &[], None)),
        ],
    );
    let res = resolve_with(&exe, &Sysroot::new(&root), &[], &spy).unwrap();
    assert!(res.missing.is_empty(), "{res:?}");
    assert!(
        res.arch_warnings
            .iter()
            .any(|w| w.contains("32-bit 386 library")),
        "{:?}",
        res.arch_warnings
    );
}

// musl's fixture with `libx.so.1` in `usr/lib`, a host copy beside the root, and `at`
// armed to swap `usr/lib` for a link to it.
fn musl_swapped(at: Option<&'static str>, ours: ElfInfo, host: ElfInfo) -> Resolution {
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let (root, host_dir) = (base.join("root"), base.join("host"));
    let exe = setup(&root);
    let lib = root.join("usr/lib/libx.so.1");
    touch(&lib);
    touch(&host_dir.join("libx.so.1"));
    let infos = [
        (exe.clone(), bin(&["libx.so.1"], &[], &[])),
        (lib, ours),
        (host_dir.join("libx.so.1"), host),
        (
            root.join(LOADER.trim_start_matches('/')),
            elf(&[], &[], &[], None),
        ),
    ];
    let swap = at.map(|at| (at, root.join("usr/lib"), host_dir));
    let res = resolve_swapped(&exe, &root, &infos, swap);
    assert!(res.missing.is_empty(), "{res:?}");
    res
}

// TASK-563. musl's arch check reads the library inside the root, never the host's copy
// behind a directory swapped after the walk.
#[test]
fn the_musl_arch_check_reads_no_host_copy_after_a_swap() {
    let res = musl_swapped(None, elf_32(), elf(&[], &[], &[], None));
    assert_eq!(res.arch_warnings.len(), 1, "{res:?}");
    let res = musl_swapped(Some("arch_fits"), elf(&[], &[], &[], None), elf_32());
    assert!(res.arch_warnings.is_empty(), "{:?}", res.arch_warnings);
}

// TASK-563. musl's arch warning names the arch it reads inside the root.
#[test]
fn the_musl_arch_warning_reads_no_host_copy_after_a_swap() {
    let res = musl_swapped(Some("arch_of"), elf_32(), elf_aarch64());
    let [warning] = &res.arch_warnings[..] else {
        panic!("one warning: {:?}", res.arch_warnings);
    };
    assert!(
        warning.contains("which is a different library"),
        "{warning}"
    );
}

#[test]
fn the_musl_walk_reads_each_file_once() {
    // TASK-455, with TASK-457: the arch check takes the walk's own read of a library.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let exe = setup(root);
    // libbaz is an --include: read as any file, then by the arch check as a regular one.
    for lib in ["libfoo.so.1", "libbar.so.1", "libbaz.so.1"] {
        touch(&root.join("app/lib").join(lib));
    }
    let mut bar = elf(&[], &[], &[], None);
    bar.is_64 = false;
    bar.machine = goblin::elf::header::EM_386;
    let infos = HashMap::from([
        (
            canonical(&exe),
            bin(&["libfoo.so.1", "libbar.so.1"], &[], &["$ORIGIN/lib"]),
        ),
        (canonical(&root.join("app/lib/libbar.so.1")), bar),
    ]);
    let source = Counting::new(with_leaves(root, infos));
    let include = ["libbaz.so.1".to_string()];
    let res = resolve_with(&exe, &Sysroot::new(root), &include, &source).unwrap();
    assert_eq!(res.libs.len(), 3, "{res:?}");
    assert_eq!(res.arch_warnings.len(), 1, "{res:?}");
    assert!(source.again().is_empty(), "{:?}", source.again());
    // The program, its loader and the three libraries.
    assert_eq!(
        source.reads.borrow().len(),
        5,
        "{:?}",
        source.reads.borrow()
    );
}

// TASK-278 (decision-045, Option A): a library added beside a musl program resolves by
// musl's rules, as the program sees it when it dlopen's the library.
#[test]
fn an_added_library_walks_by_musl_rules_with_the_programs_loader() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    let plug = root.join("plug/libplug.so");
    touch(&plug);
    // Reached only through the program's RUNPATH, which musl's needed_by chain passes
    // to a library the program dlopen's. glibc's walk of the library alone misses it.
    touch(&root.join("deps/libdep.so.1"));
    // Loaded by the program at start, through a search path the library cannot see.
    touch(&root.join("app/own/libown.so.1"));
    // Its DT_SONAME is `libb.so`, which musl never matches: `libb.so` is its own file.
    touch(&root.join("lib/liba.so"));
    touch(&root.join("real/libb.so"));
    fs::create_dir_all(root.join("usr/lib")).unwrap();
    std::os::unix::fs::symlink("../../real/libb.so", root.join("usr/lib/libb.so")).unwrap();
    let mut infos = HashMap::from([
        (
            canonical(&exe),
            bin(&["libown.so.1"], &[], &["$ORIGIN/own:/deps"]),
        ),
        (
            canonical(&plug),
            // A `$LIB` entry drops the library's whole search path.
            elf(
                &[
                    "libdep.so.1",
                    "libown.so.1",
                    "liba.so",
                    "libb.so",
                    "libc.so",
                ],
                &[],
                &["/opt/$LIB"],
                None,
            ),
        ),
    ]);
    let mut a = elf(&[], &[], &[], None);
    a.soname = Some("libb.so".into());
    infos.insert(canonical(&root.join("lib/liba.so")), a);
    let source = with_leaves(root, infos);
    let res = resolve_musl_library_with(&plug, &exe, &Sysroot::new(root), &source).unwrap();
    assert!(res.missing.is_empty(), "{:?}", res.missing);
    let paths: Vec<PathBuf> = res.libs.iter().map(|l| l.path.clone()).collect();
    assert_eq!(
        paths,
        [
            canonical(&root.join("deps/libdep.so.1")),
            canonical(&root.join("lib/liba.so")),
            canonical(&root.join("real/libb.so")),
        ]
    );
    // The program loaded `libown.so.1`: the edge names its copy, which the program's
    // own resolution stages.
    let own = res
        .edges
        .iter()
        .find(|e| e.soname == "libown.so.1")
        .unwrap();
    assert_eq!(own.to, Some(canonical(&root.join("app/own/libown.so.1"))));
    // `libc.so` is the program's loader.
    assert_eq!(
        res.interpreter.as_ref().map(|i| i.image_path.clone()),
        Some(PathBuf::from(LOADER))
    );
    let libc = res.edges.iter().find(|e| e.soname == "libc.so").unwrap();
    assert_eq!(libc.to, Some(canonical(&root.join(&LOADER[1..]))));
    let musl = res.musl.unwrap();
    assert_eq!(musl.path_file, PathBuf::from("/etc/ld-musl-x86_64.path"));
    assert_eq!(
        musl.system_dirs,
        [PathBuf::from("/lib"), PathBuf::from("/usr/lib")]
    );
    assert_eq!(
        musl.links,
        [(
            root.join("usr/lib/libb.so"),
            canonical(&root.join("real/libb.so"))
        )]
    );
    assert_eq!(res.notes.len(), 1, "{:?}", res.notes);
    assert!(
        res.notes[0].starts_with("musl ignores the search path \"/opt/$LIB\" in "),
        "{}",
        res.notes[0]
    );
}

#[test]
fn an_added_library_needs_a_musl_program_and_no_loader_of_its_own() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    let plug = root.join("plug/libplug.so");
    touch(&plug);
    let glibc_exe = root.join("app/gexe");
    touch(&glibc_exe);
    let lib = root.join("app/libx.so");
    touch(&lib);
    let infos = HashMap::from([
        (canonical(&exe), bin(&[], &[], &[])),
        (
            canonical(&glibc_exe),
            elf(&[], &[], &[], Some("/lib64/ld.so")),
        ),
        (canonical(&plug), bin(&[], &[], &[])),
        (canonical(&lib), elf(&[], &[], &[], None)),
    ]);
    let source = with_leaves(root, infos);
    let sysroot = Sysroot::new(root);
    let err = resolve_musl_library_with(&plug, &exe, &sysroot, &source).unwrap_err();
    assert!(
        format!("{err:#}").contains("names its own loader"),
        "{err:#}"
    );
    let err = resolve_musl_library_with(&lib, &glibc_exe, &sysroot, &source).unwrap_err();
    assert!(
        format!("{err:#}").contains("does not load through musl"),
        "{err:#}"
    );
    let err =
        resolve_musl_library_with(&root.join("nope.so"), &exe, &sysroot, &source).unwrap_err();
    assert!(format!("{err:#}").contains("locating"), "{err:#}");
}

fn path_of(res: &Resolution, soname: &str) -> PathBuf {
    res.libs
        .iter()
        .find(|l| l.soname == soname)
        .unwrap_or_else(|| panic!("`{soname}` not staged: {:?}", res.libs))
        .path
        .clone()
}

#[test]
fn the_path_file_splits_on_colons_and_newlines_and_ends_at_a_nul() {
    use std::os::unix::ffi::OsStrExt;
    assert_eq!(
        parse_musl_path_file(b"/lib/a:/usr/lib/b\n\n/opt/c::\nrel\0/after-nul"),
        ["/lib/a", "/usr/lib/b", "/opt/c"].map(PathBuf::from)
    );
    // A repeat adds nothing. By the bytes, because the long form of a path can be one that does not open.
    let repeated = parse_musl_path_file(b"/b:rel/b\n/a:/b:/b/\n/a");
    let repeated: Vec<_> = repeated.iter().map(|dir| dir.to_str().unwrap()).collect();
    assert_eq!(repeated, ["/b", "/a", "/b/"]);
    assert_eq!(parse_musl_path_file(b""), [] as [PathBuf; 0]);
    assert_eq!(parse_musl_path_file(b":\n:"), [] as [PathBuf; 0]);
    // A file name may hold any byte but NUL and `/`.
    let odd = parse_musl_path_file(b"/x\xff");
    assert_eq!(odd[0].as_os_str().as_bytes(), b"/x\xff");
}

#[test]
fn the_path_file_is_named_from_pt_interp_without_its_last_two_parts() {
    let named = |interp: &str| musl_path_file(OsStr::new(interp), musl_arch(interp).unwrap());
    assert_eq!(
        named("/lib/ld-musl-x86_64.so.1"),
        Path::new("/etc/ld-musl-x86_64.path")
    );
    // Fewer than two parts, and a relative PT_INTERP, give no prefix. Both measured
    // with musl 1.2.5 on Alpine 3.21.
    assert_eq!(
        named("/ld-musl-x86_64.so.1"),
        Path::new("/etc/ld-musl-x86_64.path")
    );
    assert_eq!(
        named("lib/ld-musl-x86_64.so.1"),
        Path::new("/etc/ld-musl-x86_64.path")
    );
    assert_eq!(
        named("/opt/musl/lib/ld-musl-x86_64.so.1"),
        Path::new("/opt/musl/etc/ld-musl-x86_64.path")
    );
    assert_eq!(musl_arch("/lib/ld-musl-aarch64.so.1"), Some("aarch64"));
    assert_eq!(musl_arch("/lib/libc.musl-x86_64.so.1"), None);
    assert_eq!(musl_arch("/lib/ld-musl-.so.1"), None);
}

#[test]
fn a_missing_path_file_gives_the_defaults_and_an_empty_one_gives_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let file = Path::new("/etc/ld-musl-x86_64.path");
    assert_eq!(
        musl_system_dirs(root, file).unwrap(),
        MUSL_DEFAULT_DIRS.map(PathBuf::from)
    );
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::write(root.join("etc/ld-musl-x86_64.path"), b"").unwrap();
    assert_eq!(musl_system_dirs(root, file).unwrap(), [] as [PathBuf; 0]);
    // Relative entries are under the working directory, which a pack cannot know.
    fs::write(root.join("etc/ld-musl-x86_64.path"), b"lib\n/usr/lib/x\n").unwrap();
    assert_eq!(
        musl_system_dirs(root, file).unwrap(),
        [PathBuf::from("/usr/lib/x")]
    );
    // For a program that gives musl's loader this name.
    let program = |interpreter: &str| ElfInfo {
        interpreter: Some(interpreter.into()),
        ..bin(&[], &[], &[])
    };
    let dirs = musl_image_dirs(root, &program("/lib/ld-musl-x86_64.so.1"));
    assert_eq!(dirs, [PathBuf::from("/usr/lib/x")]);
    let dirs = musl_image_dirs(root, &program("/opt/m/lib/ld-musl-x86_64.so.1"));
    assert_eq!(dirs, MUSL_DEFAULT_DIRS.map(PathBuf::from));
    // A path file that is not a regular file cannot be read, and musl searches nothing.
    fs::remove_file(root.join("etc/ld-musl-x86_64.path")).unwrap();
    fs::create_dir(root.join("etc/ld-musl-x86_64.path")).unwrap();
    assert_eq!(musl_system_dirs(root, file).unwrap(), [] as [PathBuf; 0]);
}

// TASK-1106. The security exception: a crafted file under the root cannot take all memory.
#[test]
fn a_path_file_in_a_root_over_its_limit_is_an_error() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    touch(&root.join("opt/l/libx.so"));
    let at = root.join("etc/ld-musl-x86_64.path");
    fs::create_dir_all(root.join("etc")).unwrap();
    let run = |text: &[u8]| {
        fs::write(&at, text).unwrap();
        let infos = HashMap::from([(exe.clone(), bin(&["libx.so"], &[], &[]))]);
        let source = with_leaves(root, infos);
        resolve_with(&exe, &Sysroot::new(root), &[], &source)
    };
    // The entry that finds the library is the last one.
    let sized = |len: usize| {
        let mut text = b"/n\n".repeat((len - 7) / 3);
        text.resize(len - 7, b'\n');
        text.extend(b"/opt/l\n");
        text
    };
    for len in [PATH_FILE_MAX - 1, PATH_FILE_MAX] {
        assert!(has(&run(&sized(len)).unwrap(), "libx.so"), "{len}");
    }
    let mut ended = sized(PATH_FILE_MAX);
    ended.push(0);
    ended.resize(3 * PATH_FILE_MAX, b'x');
    assert!(has(&run(&ended).unwrap(), "libx.so"));
    let mut late_nul = sized(PATH_FILE_MAX + 1);
    late_nul.push(0);
    for text in [sized(PATH_FILE_MAX + 1), late_nul] {
        let err = format!("{:#}", run(&text).unwrap_err());
        let want = format!(
            "{} holds more than 1 MiB before its first NUL",
            at.display()
        );
        assert!(err.contains(&want), "{err}");
    }
    let _held = crate::resolver::hold_root(root, Some("img@sha256:0"));
    let err = format!("{:#}", run(&sized(PATH_FILE_MAX + 1)).unwrap_err());
    assert_eq!(
        err,
        "/etc/ld-musl-x86_64.path in --sysroot-image img@sha256:0 holds more than 1 MiB before its first \
         NUL byte. It is the search path file of musl's loader, and that is the limit for one under a \
         --sysroot-image root. Remove the entries that the program does not need. To change or add a file \
         of an image, unpack it once and name that root with --sysroot"
    );
    // The image's own file, and the host's, have no limit.
    let dirs = musl_image_dirs(root, &bin(&[], &[], &[]));
    assert_eq!(dirs, ["/n", "/opt/l"].map(PathBuf::from));
    let host = Path::new("/");
    assert_eq!(musl_system_dirs(host, &at).unwrap(), dirs);
}

// TASK-1106. musl searches no further, so the first copy stays the pick, with a warning (TASK-1146).
#[test]
fn a_library_of_another_byte_order_or_float_type_stays_the_pick() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    let first = root.join("b/libx.so");
    touch(&first);
    touch(&root.join("a/libx.so"));
    let big = ElfInfo {
        big_endian: true,
        arm_float: 0x200,
        ..elf(&[], &[], &[], None)
    };
    let program = ElfInfo {
        arm_float: 0x400,
        ..bin(&["libx.so"], &[], &["/b:/a"])
    };
    let infos = HashMap::from([(exe.clone(), program), (first.clone(), big)]);
    let res = resolve(&exe, root, infos);
    assert_eq!(path_of(&res, "libx.so"), first);
    let [warning] = &res.arch_warnings[..] else {
        panic!("{res:?}");
    };
    assert!(warning.contains("a big-endian 64-bit X86_64"), "{warning}");
    assert_eq!(res.deprecated, res.arch_warnings);
}

#[test]
fn the_reserved_libc_names_are_the_loader_and_are_not_searched() {
    for name in [
        "libc.so",
        "libc.musl-x86_64.so.1",
        "libm.so",
        "libpthread.so.0",
        "libc.so.6",
        "libdl.so.2",
        "libutil.so.1",
        "libxnet.so",
        "librt.so.1",
    ] {
        assert!(musl_reserved(name), "{name}");
    }
    for name in [
        "libcrypt.so.1",
        "libz.so.1",
        "libmagic.so.1",
        "c.so",
        "libc",
    ] {
        assert!(!musl_reserved(name), "{name}");
    }

    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    // A file of a reserved name on the search path is never reached. A glibc linker
    // script named libc.so is what Debian has there.
    fs::create_dir_all(root.join("usr/lib")).unwrap();
    fs::write(root.join("usr/lib/libc.so"), b"/* GNU ld script */").unwrap();
    touch(&root.join("lib/libcrypt.so.1"));
    let infos = HashMap::from([(
        canonical(&exe),
        bin(&["libc.so", "libm.so", "libcrypt.so.1", LOADER], &[], &[]),
    )]);
    let res = resolve(&exe, root, infos);
    let loader = canonical(&root.join(LOADER.trim_start_matches('/')));
    assert_eq!(res.libs.len(), 1, "{:?}", res.libs);
    assert_eq!(
        path_of(&res, "libcrypt.so.1"),
        canonical(&root.join("lib/libcrypt.so.1"))
    );
    for name in ["libc.so", "libm.so", LOADER] {
        let edge = res.edges.iter().find(|e| e.soname == name).unwrap();
        assert_eq!(edge.to.as_deref(), Some(loader.as_path()), "{name}");
    }
    assert!(res.missing.is_empty(), "{:?}", res.missing);
    assert_eq!(
        res.interpreter.as_ref().map(|i| i.image_path.clone()),
        Some(PathBuf::from(LOADER))
    );
}

#[test]
fn runpath_wins_over_rpath_and_is_inherited_by_every_dependency_below() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    touch(&root.join("opt/run/liba.so.1"));
    touch(&root.join("opt/rpath/liba.so.1"));
    // libb is needed two levels down, by liba's own child, and only the program's
    // RUNPATH reaches it. glibc would not search it there.
    touch(&root.join("opt/run/libb.so.1"));
    touch(&root.join("opt/mid/libmid.so.1"));
    let mut infos = HashMap::from([(
        canonical(&exe),
        bin(&["liba.so.1"], &["/opt/rpath"], &["/opt/run"]),
    )]);
    infos.insert(
        canonical(&root.join("opt/run/liba.so.1")),
        elf(&["libmid.so.1"], &[], &["/opt/mid"], None),
    );
    infos.insert(
        canonical(&root.join("opt/mid/libmid.so.1")),
        elf(&["libb.so.1"], &[], &[], None),
    );
    let res = resolve(&exe, root, infos);
    assert_eq!(
        path_of(&res, "liba.so.1"),
        canonical(&root.join("opt/run/liba.so.1"))
    );
    assert_eq!(
        path_of(&res, "libb.so.1"),
        canonical(&root.join("opt/run/libb.so.1"))
    );
    assert!(res.missing.is_empty(), "{:?}", res.missing);
    // Nothing came from the system dirs, so the image needs no path file entry.
    assert_eq!(res.musl.unwrap().system_dirs, [] as [PathBuf; 0]);
}

#[test]
fn origin_expands_and_any_other_token_drops_the_whole_search_path() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    touch(&root.join("app/libs/liba.so.1"));
    touch(&root.join("app/more/libb.so.1"));
    touch(&root.join("app/x86_64/libc2.so.1"));
    let infos = HashMap::from([(
        canonical(&exe),
        bin(
            &["liba.so.1", "libb.so.1"],
            &[],
            &["$ORIGIN/libs:${ORIGIN}/more"],
        ),
    )]);
    let res = resolve(&exe, root, infos);
    assert!(
        has(&res, "liba.so.1") && has(&res, "libb.so.1"),
        "{:?}",
        res.libs
    );
    assert!(res.notes.is_empty(), "{:?}", res.notes);

    // `$PLATFORM` is not expanded, so the `$ORIGIN` entry beside it is dropped too.
    let infos = HashMap::from([(
        canonical(&exe),
        bin(&["liba.so.1"], &[], &["$ORIGIN/libs:/x/$PLATFORM\n"]),
    )]);
    let res = resolve(&exe, root, infos);
    assert_eq!(res.missing, ["liba.so.1"]);
    assert_eq!(
        res.notes,
        [format!(
            "musl ignores the search path \"$ORIGIN/libs:/x/$PLATFORM\\n\" in {}, \
             because it holds $PLATFORM. Only $ORIGIN is expanded.",
            canonical(&exe).display()
        )]
    );
    assert_eq!(dollar_token("${LIB}/x"), "${LIB}");
    assert_eq!(dollar_token("$LIB/x"), "$LIB");
    assert_eq!(dollar_token("$"), "$");
}

// TASK-759. The chroot's reading of an `$ORIGIN` inside an entry comes first, for the program and
// for a library, and then the host's, which was the only one up to 2.7.0. Neither leaves the root.
#[test]
fn an_origin_inside_an_entry_is_read_as_the_chroot_names_it() {
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let root = &base.join("sr");
    let exe = setup(root);
    let resolve_at = |exe: &Path, runpath: &str| {
        let infos = HashMap::from([
            (exe.to_path_buf(), bin(&["liba.so"], &[], &[runpath])),
            (
                root.join("x/app/lib/liba.so"),
                elf(&["libb.so"], &[], &["/y/${ORIGIN}"], None),
            ),
        ]);
        resolve(exe, root, infos)
    };
    let (first, own) = (root.join("x/app/lib/liba.so"), root.join("own/liba.so"));
    let old = root.join(format!("x{}/lib/liba.so", root.join("app").display()));
    for f in [&first, &own, &old, &root.join("y/x/app/lib/libb.so")] {
        touch(f);
    }
    let runpath = "/x/$ORIGIN/lib:$ORIGIN/../own";
    let res = resolve_at(&exe, runpath);
    assert!(res.missing.is_empty(), "{:?}", res.missing);
    assert_eq!(path_of(&res, "liba.so"), first);
    assert_eq!(path_of(&res, "libb.so"), root.join("y/x/app/lib/libb.so"));
    // The path's other entry comes before the host's reading of the first one.
    fs::remove_file(&first).unwrap();
    assert_eq!(path_of(&resolve_at(&exe, runpath), "liba.so"), own);
    fs::remove_file(&own).unwrap();
    assert_eq!(path_of(&resolve_at(&exe, runpath), "liba.so"), old);
    fs::remove_file(&old).unwrap();

    // The chroot's name of the directory can start with the root's own path.
    let nested = root.join(base.strip_prefix("/").unwrap()).join("sr/app");
    touch(&nested.join("exe"));
    touch(&nested.join("lib/liba.so"));
    touch(&root.join("app/lib/liba.so"));
    let res = resolve_at(&nested.join("exe"), "$ORIGIN/lib");
    assert_eq!(path_of(&res, "liba.so"), nested.join("lib/liba.so"));

    // An entry with no `$ORIGIN` that starts with the root's own path stays as it is.
    touch(&nested.with_file_name("literal/liba.so"));
    touch(&root.join("literal/liba.so"));
    let res = resolve_at(&exe, root.join("literal").to_str().unwrap());
    assert_eq!(path_of(&res, "liba.so"), root.join("literal/liba.so"));

    // `..` stops at the root, so the copy beside it, three folders up from `x/app`, is not found.
    touch(&base.join("beside/liba.so"));
    let up = "/x/$ORIGIN/../../../beside";
    assert_eq!(resolve_at(&exe, up).missing, ["liba.so"]);
    let up = "/x/$ORIGIN/../../../../../beside";
    touch(&root.join("beside/liba.so"));
    let res = resolve_at(&exe, up);
    assert_eq!(
        canonical(&path_of(&res, "liba.so")),
        root.join("beside/liba.so")
    );

    // A program outside the root keeps its host directory.
    let outside = base.join("out/exe");
    touch(&outside);
    let at = root.join(format!("x{}/liba.so", base.join("out").display()));
    touch(&at);
    assert_eq!(path_of(&resolve_at(&outside, "/x/$ORIGIN"), "liba.so"), at);
}

// TASK-759. Measured with musl 1.2.5: the origin of an object at the top of the root is empty if it
// was opened as `/name`, like the program, and `/` if as `//name`, like a hit of the search entry `/`.
#[test]
fn the_origin_at_the_top_of_the_root_is_empty_or_a_slash() {
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let root = &base.join("sr");
    let (top, exe, liba) = (root.join("exe"), setup(root), root.join("liba.so"));
    touch(&top);
    touch(&liba);
    for dir in ["-x", "x-y", "x/-y", "x/lib", "l"] {
        touch(&root.join(dir).join("libb.so"));
    }
    let entries = ["$ORIGIN-x", "/x$ORIGIN-y", "/x/$ORIGIN/lib", "$ORIGIN/l"];
    let by_path = [None, Some("x-y"), Some("x/lib"), Some("l")];
    let by_search = [Some("-x"), Some("x/-y"), Some("x/lib"), Some("l")];
    let check = |res: &Resolution, dir: Option<&str>, case: &str| match dir {
        Some(dir) => assert_eq!(
            path_of(res, "libb.so"),
            root.join(dir).join("libb.so"),
            "{case}"
        ),
        None => assert_eq!(res.missing, ["libb.so"], "{case}"),
    };
    for (i, entry) in entries.into_iter().enumerate() {
        let infos = HashMap::from([(top.clone(), bin(&["libb.so"], &[], &[entry]))]);
        check(&resolve(&top, root, infos), by_path[i], entry);
        for (name, dir) in [
            ("/liba.so", by_path[i]),
            ("//liba.so", by_search[i]),
            ("liba.so", by_search[i]),
        ] {
            let infos = HashMap::from([
                (exe.clone(), bin(&[name], &[], &["/"])),
                (liba.clone(), elf(&["libb.so"], &[], &[entry], None)),
            ]);
            check(
                &resolve(&exe, root, infos),
                dir,
                &format!("{name}: {entry}"),
            );
        }
    }
}

// What musl reads `raw` as with the origin `origin`.
fn texts(raw: &str, origin: &str) -> Vec<Option<String>> {
    let origin = Origin::new(Path::new(origin));
    let pieces = origin.pieces(raw);
    pieces.map(|piece| origin.text(raw, piece)).collect()
}

// musl splits after it expands. The parts between two separators of the origin come once.
#[test]
fn an_origin_with_separators_splits_an_entry() {
    let read = |raw: &str, origin: &str| -> Vec<String> {
        let texts = texts(raw, origin).into_iter();
        texts.map(Option::unwrap).collect()
    };
    assert_eq!(
        read("/x$ORIGIN/y${ORIGIN}z:/p:$ORIGIN/q", "/a:/b\n:/c"),
        ["/x/a", "/b", "", "/c/y/a", "/cz", "/p", "/a", "/c/q"]
    );
    assert_eq!(read("$ORIGIN$ORIGIN", "/a:"), ["/a", "/a", ""]);
    assert_eq!(read("$ORIGIN/x:/y", "/a"), ["/a/x", "/y"]);
}

// musl expands in one pass, so a `$ORIGIN` in the origin directory itself stays as is.
#[test]
fn origin_expands_in_one_pass() {
    let obj = bin(&[], &[], &["$ORIGIN/a:${ORIGIN}x:/b"]);
    let mut notes = Vec::new();
    let dirs = musl_object_dirs(
        &obj,
        Path::new("/srv/$ORIGIN/exe"),
        Path::new("/srv/$ORIGIN"),
        Path::new(""),
        Path::new("/"),
        &mut notes,
    );
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(
        dirs.dirs(Path::new("/"), Reading::Loader)
            .collect::<Vec<_>>(),
        [
            PathBuf::from("/srv/$ORIGIN/a"),
            PathBuf::from("/srv/$ORIGINx"),
            PathBuf::from("/b"),
        ]
    );
}

// TASK-953. musl opens no path past PATH_MAX, and goes on with the next entry.
#[test]
fn an_entry_that_expands_past_path_max_is_skipped() {
    let root = Path::new("/");
    let read = |raw: &str, origin: &str| -> Vec<PathBuf> {
        let path = OwnPath::new(raw, Path::new(origin), Path::new(""), root);
        path.dirs(root, Reading::Loader).collect()
    };
    // 4096 bytes stay, and one more is too long, wherever in the entry it is.
    let origin = format!("/{}", "o".repeat(2045));
    let fits = format!("{origin}/../{origin}");
    assert_eq!(fits.len(), 4096);
    let raw =
        "/a:$ORIGIN/../$ORIGIN:$ORIGIN/../${ORIGIN}x\n/x$ORIGIN/../$ORIGIN:$ORIGIN$ORIGIN$ORIGIN:/b";
    assert_eq!(read(raw, &origin), ["/a", &fits, "/b"].map(PathBuf::from));
    // The limit is on an entry, not on the list, and a repeat is searched once.
    let raw = (0..9).fold(String::new(), |raw, i| {
        raw + "$ORIGIN/" + &i.to_string() + ":"
    });
    assert_eq!(read(&raw, &origin).len(), 9);
    assert_eq!(
        read("/b:$ORIGIN:/b:\n:$ORIGIN:/a", "/o"),
        ["/b", "/o", "/a"].map(PathBuf::from)
    );
    // musl splits after it expands, so a `:` in the origin ends an entry.
    let long = "l".repeat(4096);
    assert_eq!(
        read("$ORIGIN/c", &format!("/a:/{long}:/b")),
        ["/a", "/b/c"].map(PathBuf::from)
    );
    // Any other token still drops the whole string.
    let raw = "$ORIGIN$ORIGIN$ORIGIN:/a/$LIB";
    assert_eq!(other_token(raw), Some("$LIB"));
    assert_eq!(other_token("$ORIGIN:${ORIGIN}x"), None);
}

// TASK-953. Each library doubles the text of its origin, so 30 of them would need gigabytes.
#[test]
fn origins_that_double_with_each_library_stay_short() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    let runpath = "$ORIGIN/../$ORIGIN:$ORIGIN";
    let name = |i: usize| format!("l{i}.so");
    let mut infos = HashMap::from([(exe.clone(), bin(&["l0.so"], &[], &[runpath]))]);
    for i in 0..30 {
        let lib = root.join("app").join(name(i));
        touch(&lib);
        infos.insert(lib, elf(&[&name(i + 1)], &[], &[runpath], None));
    }
    touch(&root.join("app").join(name(30)));
    let res = resolve(&exe, root, infos);
    assert!(res.missing.is_empty(), "{:?}", res.missing);
    assert_eq!(res.libs.len(), 31);
    let links = res.musl.unwrap().links;
    assert_ne!(links, [] as [(PathBuf, PathBuf); 0]);
    for (found, _) in &links {
        assert!(found.as_os_str().len() < 3 * 4096, "{}", found.display());
    }
}

// TASK-953. musl keeps each `/` of an entry in the origin, and the walk's own reading does not.
#[test]
fn an_entry_that_only_musl_reads_as_too_long_warns() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    let (first, second) = (root.join("d/liba.so"), root.join("d/d/libb.so"));
    touch(&first);
    touch(&second);
    let slashes = format!("/d{}", "/".repeat(3000));
    let infos = HashMap::from([
        (exe.clone(), bin(&["liba.so"], &[], &[&slashes])),
        (first, elf(&["libb.so"], &[], &["$ORIGIN$ORIGIN"], None)),
    ]);
    let res = resolve(&exe, root, infos);
    assert_eq!(path_of(&res, "libb.so"), second);
    let [first, second] = &res.arch_warnings[..] else {
        panic!("{:?}", res.arch_warnings);
    };
    assert!(first.contains("needs `liba.so`"), "{first}");
    assert!(first.contains("it is longer than 511 bytes"), "{first}");
    assert!(
        second.contains("skips that entry, because it is too long there")
            && second.contains("an entry of at most "),
        "{second}"
    );
}

// TASK-953. A miss says that an entry was skipped, and only then.
#[test]
fn a_miss_names_an_entry_that_was_skipped() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    let dir = root.join("app").join("d".repeat(200));
    let deep = dir.join("exe");
    touch(&deep);
    touch(&dir.join("liba.so"));
    touch(&exe);
    let long = "$ORIGIN/../".repeat(30);
    let hints = |needed: &str, runpath: &str| {
        let infos = HashMap::from([(deep.clone(), bin(&[needed], &[], &[runpath]))]);
        resolve(&deep, root, infos).hints
    };
    let hint = format!(
        "an entry of the search path in {} is skipped, because `$ORIGIN` makes it longer than \
         4096 bytes.",
        deep.display()
    );
    assert_eq!(hints("liba.so", &long), [hint.as_str()]);
    assert_eq!(hints("liba.so", &format!("{long}:$ORIGIN")), [""; 0]);
    assert_eq!(hints("liba.so", "/no"), [""; 0]);

    // The note names the file that has the entry, not the library that inherits it.
    let libb = dir.join("libb.so");
    let infos = HashMap::from([
        (
            deep.clone(),
            bin(&["libb.so"], &[], &[&format!("{long}:$ORIGIN")]),
        ),
        (libb.clone(), elf(&["libno.so"], &[], &[], None)),
    ]);
    touch(&libb);
    assert_eq!(resolve(&deep, root, infos).hints, [hint]);

    // An origin that splits: the first path of the entry fits, and the last one does not.
    let split = root.join("app/x:y").join("d".repeat(200)).join("exe");
    touch(&split);
    let runpath = format!("$ORIGIN{}", "/".repeat(4000));
    let infos = HashMap::from([(split.clone(), bin(&["liba.so"], &[], &[&runpath]))]);
    let hints = resolve(&split, root, infos).hints;
    assert_eq!(hints.len(), 1, "{hints:?}");
    assert!(hints[0].contains(&split.display().to_string()), "{hints:?}");
}

// Under a root, an entry is read as the chroot names it, and then with the host's path of the root.
#[test]
fn the_note_on_a_long_entry_says_which_reading_is_skipped() {
    let tmp = tempfile::tempdir().unwrap();
    let base = canonical(tmp.path());
    let hints = |root: &Path, count: usize| {
        setup(root);
        let exe = root.join("d".repeat(200)).join("exe");
        touch(&exe);
        let runpath = "$ORIGIN".repeat(count);
        let infos = HashMap::from([(exe.clone(), bin(&["liba.so"], &[], &[&runpath]))]);
        let start = format!("an entry of the search path in {} ", exe.display());
        let hints = resolve(&exe, root, infos).hints;
        let ends = hints.iter().map(|hint| hint.strip_prefix(&start).unwrap());
        ends.map(str::to_owned).collect::<Vec<_>>()
    };
    let skipped = "is skipped, because `$ORIGIN` makes it longer than 4096 bytes.";
    let chroot_only = "is searched only as in a chroot, because the path of the root makes it \
                       longer than 4096 bytes.";
    // An origin of 201 bytes in the chroot: 20 of them fit, and the root's path adds the rest.
    let root = base.join("r".repeat(100));
    // The most that fit with the root's path too, whatever the length of `$TMPDIR` is. 256 bytes stay
    // free for the name of a file.
    let fit = (4096 - 256) / (root.as_os_str().len() + 201);
    assert_eq!(hints(&root, fit), [""; 0]);
    assert_eq!(hints(&root, 20), [chroot_only]);
    assert_eq!(hints(&root, 21), [skipped]);
    // A `:` in the root's path splits only the host's reading, into short paths.
    let root = base.join("r:r");
    assert_eq!(hints(&root, 20), [""; 0]);
    assert_eq!(hints(&root, 21), [skipped]);
}

// musl splits `$ORIGIN` at the `:`, and so finds the library as the walk does.
#[test]
fn a_library_beside_a_directory_with_a_colon_gives_no_warning() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    setup(root);
    let (exe, liba) = (root.join("a:b/exe"), root.join("a/liba.so"));
    touch(&exe);
    touch(&liba);
    let infos = HashMap::from([(exe.clone(), bin(&["liba.so"], &[], &["$ORIGIN"]))]);
    let res = resolve(&exe, root, infos);
    assert_eq!(path_of(&res, "liba.so"), liba);
    assert_eq!(res.arch_warnings, [""; 0]);
}

// TASK-979. musl opens no path of more than 511 bytes on a search path, the name included. Measured
// with musl 1.2.6 on Alpine 3.25: with `liba.so`, an entry of 503 bytes works and one of 504 does not.
#[test]
fn a_library_behind_an_entry_that_is_too_long_for_musl_warns() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    // A directory of `len` bytes, as the image names it.
    let deep = |len: usize| {
        let dir = format!("/{}", "d/".repeat(100));
        let dir = format!("{dir}{}/{}", "x".repeat(200), "y".repeat(len - 402));
        assert_eq!(dir.len(), len);
        touch(&root.join(&dir[1..]).join("liba.so"));
        dir
    };
    let (fits, long) = (deep(503), deep(504));
    let check = |exe: &Path, runpath: &str, warns: bool| {
        let infos = HashMap::from([(exe.to_path_buf(), bin(&["liba.so"], &[], &[runpath]))]);
        let res = resolve(exe, root, infos);
        assert!(res.missing.is_empty(), "{:?}", res.missing);
        let warned = res.arch_warnings.iter().filter(|warning| {
            warning.contains("skips that entry of the search path, because it is longer than 511")
        });
        assert_eq!(warned.count(), usize::from(warns), "{runpath}");
        assert_eq!(res.arch_warnings.len(), usize::from(warns), "{runpath}");
        res
    };
    check(&exe, &fits, false);
    check(&exe, &long, true);
    // The length is that of musl's text, so a shorter text of the same directory is enough.
    let slashes = format!("/d{}", "/".repeat(600));
    touch(&root.join("d/liba.so"));
    check(&exe, &slashes, true);
    check(&exe, &format!("{slashes}:/d"), false);
    // The walk finds nothing past PATH_MAX, and then the shorter text.
    check(&exe, &format!("/d{}:/d", "/".repeat(4094)), false);
    // Another library of the name does not help, because the image does not have it.
    check(&exe, &format!("{long}:/d"), true);
    // `$ORIGIN` counts as what it expands to, less the root.
    let at = |dir: &str| {
        let exe = root.join(&dir[1..]).join("exe");
        touch(&exe);
        exe
    };
    check(&at(&fits), "$ORIGIN", false);
    check(&at(&long), "$ORIGIN", true);

    // The entry of a program above.
    let libb = root.join("app/libb.so");
    touch(&libb);
    let runpath = format!("$ORIGIN:{long}");
    let infos = HashMap::from([
        (exe.clone(), bin(&["libb.so"], &[], &[&runpath])),
        (libb.clone(), elf(&["liba.so"], &[], &[], None)),
    ]);
    let warnings = resolve(&exe, root, infos).arch_warnings;
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    let start = format!("{} needs `liba.so`", libb.display());
    assert!(warnings[0].starts_with(&start), "{warnings:?}");

    // An entry of the path file, unless a default directory has the file too.
    fs::create_dir_all(root.join("etc")).unwrap();
    let path_file = root.join("etc/ld-musl-x86_64.path");
    fs::write(&path_file, format!("{fits}\n")).unwrap();
    check(&exe, "/no", false);
    fs::write(&path_file, format!("{long}\n/usr/lib\n")).unwrap();
    let res = check(&exe, "/no", true);
    assert_eq!(res.musl.unwrap().system_dirs, [PathBuf::from(&long)]);
    let real = root.join("usr/lib/liba.so");
    touch(&real);
    let link = root.join(&long[1..]).join("liba.so");
    fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink("/usr/lib/liba.so", &link).unwrap();
    check(&exe, "/no", false);
}

// TASK-1012. musl reads no `$ORIGIN` for a program whose own path has more than 511 bytes, and drops the
// whole search path. Measured with musl 1.2.6 on Alpine 3.25: a program at 511 bytes starts, and one at
// 512 does not.
#[test]
fn a_program_at_a_path_that_is_too_long_for_its_origin_warns() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    setup(root);
    let dir = root.join(format!("{}/{}", "d".repeat(200), "e".repeat(198)));
    for file in ["liba.so", "sub/libb.so"] {
        touch(&dir.join(file));
    }
    touch(&root.join("opt/libo.so"));
    let check = |len: usize, needed: &[&str], runpath: &str, warnings: usize| {
        let exe = dir.join("p".repeat(len - 401));
        assert_eq!(in_chroot(root, &exe).as_os_str().len(), len);
        touch(&exe);
        let infos = HashMap::from([
            (exe.clone(), bin(needed, &[runpath], &[])),
            (dir.join("liba.so"), elf(&["libb.so"], &[], &[], None)),
        ]);
        let res = resolve(&exe, root, infos);
        assert!(res.missing.is_empty(), "{len} {runpath}: {:?}", res.missing);
        let warned = res.arch_warnings.iter();
        let warned = warned.filter(|w| w.contains("skips the whole search path of a program"));
        // An absolute directory beside `$ORIGIN`, as in `origin`, does not help.
        let warned = warned.filter(|w| w.contains("in place of each `$ORIGIN`"));
        // 511 bytes less `/liba.so`.
        let warned = warned.filter(|w| w.contains("an entry of at most 503 bytes"));
        assert_eq!(warned.count(), warnings, "{len} {runpath}: {res:?}");
        assert_eq!(res.arch_warnings.len(), warnings, "{len} {runpath}");
    };
    let origin = "$ORIGIN:$ORIGIN/sub:/opt";
    check(511, &["liba.so"], origin, 0);
    // Also for a library that finds its own through the RPATH of the program.
    check(512, &["liba.so"], origin, 2);
    // Every entry counts, not only the one that holds `$ORIGIN`.
    check(512, &["libo.so"], origin, 1);
    check(512, &["libo.so"], "/opt", 0);
}

// The path file of the image lists a system directory that the walk used, so musl finds the library
// there although its entry is too long. That is known only when the walk ends.
#[test]
fn a_long_entry_for_a_system_directory_that_the_image_lists_does_not_warn() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    let dir = root.join("opt/lib");
    let (found, above) = (dir.join("liba.so"), root.join("app/libb.so"));
    for file in [
        &found,
        &above,
        &dir.join("libz.so"),
        &dir.join("sub/libd.so"),
    ] {
        touch(file);
    }
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::write(root.join("etc/ld-musl-x86_64.path"), "/opt/lib\n").unwrap();
    let alias = format!("/opt/lib{}", "/.".repeat(300));
    let walk = |needed: &[&str]| {
        let infos = HashMap::from([
            (exe.clone(), bin(needed, &[], &["$ORIGIN"])),
            (above.clone(), elf(&["liba.so"], &[], &[&alias], None)),
            (
                found.clone(),
                elf(&["libd.so"], &[], &["$ORIGIN/sub"], None),
            ),
        ]);
        let res = resolve(&exe, root, infos);
        assert!(res.missing.is_empty(), "{:?}", res.missing);
        res
    };
    let res = walk(&["libb.so"]);
    let [warning] = &res.arch_warnings[..] else {
        panic!("{:?}", res.arch_warnings);
    };
    assert!(warning.contains("needs `liba.so`"), "{warning}");
    assert_eq!(res.musl.unwrap().system_dirs, [""; 0].map(PathBuf::from));
    for needed in [["libb.so", "libz.so"], ["libz.so", "libb.so"]] {
        let res = walk(&needed);
        assert_eq!(res.arch_warnings, [""; 0], "{needed:?}");
        assert_eq!(res.musl.unwrap().system_dirs, [PathBuf::from("/opt/lib")]);
    }
}

// TASK-982. The list of the names in the directories gives what a lookup in each one gives.
#[test]
fn the_names_of_many_directories_give_the_same_first_one() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    with_both_opens(|how| {
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path()).join("sr");
        for at in ["a/x", "b/x", "b/y", "closed/z", "c/z", "c/deep/w"] {
            touch(&root.join(at));
        }
        symlink("no", root.join("a/y")).unwrap();
        symlink("/b/y", root.join("a/v")).unwrap();
        symlink("/c", root.join("link")).unwrap();
        // It opens the names in it, and lists none.
        let closed = root.join("closed");
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o300)).unwrap();
        // The long path of `/b` can be too long for a name, so its other path stays too.
        let long = format!("/c{}/../b", "/.".repeat(1925));
        let entries = [
            "/no", "/a", "/a/.", "/closed", &long, "/b", "/link", "/c", "/c/deep", "/a/x", "/",
        ];
        for root in [root.as_path(), Path::new("/")] {
            let at = if is_host(root) {
                canonical(tmp.path()).join("sr").display().to_string()
            } else {
                String::new()
            };
            let raw = entries.map(|entry| at.clone() + entry).join(":");
            let (looks, lists) = (
                OwnPath::new(&raw, root, root, root),
                OwnPath::new(&raw, root, root, root),
            );
            for name in ["x", "y", "z", "v", "w", "no", ".", "..", "a", ""] {
                let plain = looks.dirs(root, Reading::Loader).map(|dir| dir.join(name));
                let plain = plain.into_iter().find(|at| exists_in(root, at));
                let found =
                    |path: &OwnPath| path.find(root, Reading::Loader, name).map(|(_, at)| at);
                assert_eq!(found(&looks), plain, "{how}: {name}");
                found(&lists);
                lists.dirs[Reading::Loader as usize]
                    .get()
                    .unwrap()
                    .lookups
                    .set(lookups_max(usize::MAX));
                assert_eq!(found(&lists), plain, "{how}: {name}");
            }
            assert!(looks.dirs[Reading::Loader as usize]
                .get()
                .unwrap()
                .names
                .get()
                .is_none());
            let names = lists.dirs[Reading::Loader as usize]
                .get()
                .unwrap()
                .names
                .get()
                .unwrap();
            assert!(!names.others.is_empty(), "{how}");
        }
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o700)).unwrap();
    });
}

// As `a_directory_that_ignores_case_gives_the_same_library_after_many_lookups` in the glibc walk.
#[test]
fn a_directory_that_ignores_case_gives_the_same_file_after_many_lookups() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    touch(&root.join("a/libcase.so"));
    touch(&root.join("b/libcase.so"));
    let path = OwnPath::new("/a:/b", root, root, root);
    path.find(root, Reading::Loader, "libno.so");
    path.dirs[Reading::Loader as usize]
        .get()
        .unwrap()
        .lookups
        .set(lookups_max(usize::MAX));
    crate::resolver::tests::OTHER_CASE.set(true);
    let found = path
        .find(root, Reading::Loader, "libcase.so")
        .map(|(_, at)| at);
    crate::resolver::tests::OTHER_CASE.set(false);
    assert_eq!(found, Some(root.join("a/libcase.so")));
}

// TASK-982. A very long search path does not hold up the walk.
#[test]
fn a_very_long_search_path_is_searched_in_little_time() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    let names: Vec<String> = (0..1000).map(|i| format!("l{i}.so")).collect();
    let needed: Vec<&str> = names.iter().map(String::as_str).collect();
    for i in 0..20_000 {
        fs::create_dir_all(root.join(format!("app/d/{i}"))).unwrap();
    }
    touch(&root.join("app/last/l7.so"));
    let origins = |i: usize| format!("$ORIGIN/d/{i}:");
    for (shape, entry) in [
        (
            "no directory",
            (&|i| format!("/no/{i}:")) as &dyn Fn(usize) -> String,
        ),
        ("directories", &origins),
        ("one directory", &|i| {
            let bits = (0..15).map(|bit| if i >> bit & 1 == 1 { "/./" } else { "/" });
            format!("/lib{}:", bits.collect::<String>())
        }),
    ] {
        let raw: String = (0..20_000).map(entry).collect();
        let runpath = raw + "$ORIGIN/last";
        let infos = HashMap::from([(exe.clone(), bin(&needed, &[], &[&runpath]))]);
        let started = std::time::Instant::now();
        let res = resolve(&exe, root, infos);
        assert_eq!(res.missing.len(), 999, "{shape}");
        assert_eq!(path_of(&res, "l7.so"), root.join("app/last/l7.so"));
        // About a second in a debug build.
        assert!(started.elapsed().as_secs() < 20, "{shape}");
    }
}

// TASK-953. The origin of each library holds a `:`, or the text of the one before it.
#[test]
fn an_origin_that_splits_does_not_grow_with_each_library() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    setup(root);
    let exe = root.join("a:b/exe");
    touch(&exe);
    std::os::unix::fs::symlink("a:b", root.join("a")).unwrap();
    let long = format!("$ORIGIN{}", "/".repeat(4095));
    assert_eq!(
        texts(&long, "/a:b"),
        [
            Some("/a".to_owned()),
            Some(format!("b{}", "/".repeat(4095)))
        ]
    );
    assert_eq!(texts(&(long + "/"), "/a:b"), [Some("/a".to_owned()), None]);

    let runpath = format!("$ORIGIN{}", "/".repeat(4000));
    let name = |i: usize| format!("l{i}.so");
    let mut infos = HashMap::from([(exe.clone(), bin(&["l0.so"], &[], &[&runpath]))]);
    for i in 0..20 {
        let lib = root.join("a:b").join(name(i));
        touch(&lib);
        let needed = name(i + 1);
        let needed: &[&str] = if i < 19 { &[&needed] } else { &[] };
        infos.insert(lib, elf(needed, &[], &[&runpath], None));
    }
    let source = with_leaves(root, infos);
    let sysroot = Sysroot::new(root);
    let walk = resolve_with(&exe, &sysroot, &[], &source).unwrap();
    assert!(walk.missing.is_empty(), "{:?}", walk.missing);
    assert_eq!(walk.libs.len(), 20);
    // musl finds them through `/a`, which holds no `:`.
    assert_eq!(walk.arch_warnings, [""; 0]);
}

// The quick lookup of a candidate gives what the walk alone gives.
#[test]
fn a_candidate_is_found_as_the_walk_finds_it() {
    use std::os::unix::fs::symlink;
    crate::resolver::tests::with_both_opens(|how| {
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        let root = &base.join("root");
        touch(&root.join("dir/name"));
        touch(&root.join("file"));
        touch(&base.join("host/name"));
        for (to, at) in [
            ("/dir", "abs"),
            ("dir", "rel"),
            ("../../dir", "climb"),
            ("no", "dangling"),
            ("loop", "loop"),
        ] {
            symlink(to, root.join(at)).unwrap();
        }
        symlink(base.join("host"), root.join("out")).unwrap();
        let long = "x/".repeat(2100);
        for (path, found) in [
            ("dir/name", true),
            ("dir/no", false),
            ("no/name", false),
            ("no/../dir/name", false),
            ("dir/../dir/name", true),
            ("../../dir/name", true),
            ("file/../dir/name", true),
            ("file/name", false),
            ("abs/name", true),
            ("rel/name", true),
            ("climb/name", true),
            ("dangling", false),
            ("loop/name", false),
            ("out/name", false),
            (&format!("{}dir/name", "dir/../".repeat(700)), true),
            (&format!("{long}name"), false),
        ] {
            let at = root.join(path);
            assert_eq!(exists_in(root, &at), found, "{how}: {path}");
        }
        // The root itself, as the needed name `.` with the entry `/` gives it.
        for at in [root.clone(), root.join("").join("."), root.join("dir/..")] {
            assert!(exists_in(root, &at), "{how}: {}", at.display());
        }
        // A path outside the root is the host's.
        for (path, found) in [("host/name", true), ("host/no", false)] {
            assert_eq!(exists_in(root, &base.join(path)), found, "{how}: {path}");
        }
    });
}

// TASK-851. The walk searches `/` for `/app`, and musl's text of the entry is empty.
#[test]
fn the_origin_of_a_program_at_the_top_is_empty_for_musl() {
    let root = Path::new("/");
    for (app, opened) in [("/app", ""), ("/b/app", "/b")] {
        let app = Path::new(app);
        let (dir, origin) = (app.parent().unwrap(), program_origin(root, app));
        let obj = bin(&[], &[], &["$ORIGIN"]);
        let path = musl_object_dirs(&obj, app, dir, &origin, root, &mut Vec::new());
        assert_eq!(
            path.dirs(root, Reading::Loader).collect::<Vec<_>>(),
            [dir],
            "{app:?}"
        );
        assert_eq!(
            texts(&path.raw, &path.opened.text),
            [Some(opened.to_owned())]
        );
    }
}

#[test]
fn the_path_file_sets_the_system_dirs_and_records_the_ones_used() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::write(
        root.join("etc/ld-musl-x86_64.path"),
        b"/usr/lib/x86_64-linux-musl\n/opt/sys\n",
    )
    .unwrap();
    touch(&root.join("opt/sys/libz.so.1"));
    touch(&root.join("app/libs/libown.so.1"));
    // On the default list, which the path file replaces.
    touch(&root.join("usr/lib/libgone.so.1"));
    let infos = HashMap::from([(
        canonical(&exe),
        bin(
            &["libz.so.1", "libown.so.1", "libgone.so.1"],
            &[],
            &["$ORIGIN/libs"],
        ),
    )]);
    let res = resolve(&exe, root, infos);
    assert_eq!(
        path_of(&res, "libz.so.1"),
        canonical(&root.join("opt/sys/libz.so.1"))
    );
    assert_eq!(res.missing, ["libgone.so.1"]);
    let musl = res.musl.unwrap();
    assert_eq!(musl.path_file, Path::new("/etc/ld-musl-x86_64.path"));
    assert_eq!(musl.system_dirs, [PathBuf::from("/opt/sys")]);
}

// As the glibc walk's edges, but musl reads no cache, so a name found in another
// directory than the file's needs its link there (`MuslSearch::links`), not beside it.
#[test]
fn an_edge_says_who_named_the_library_and_whether_it_is_beside_its_file() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    let real = root.join("lib/libx.so.1.0");
    let mid = root.join("lib/libmid.so");
    touch(&real);
    touch(&mid);
    symlink("libx.so.1.0", root.join("lib/libx.so.1")).unwrap();
    symlink("libx.so.1.0", root.join("lib/libx.so")).unwrap();
    symlink("../lib/libx.so.1.0", root.join("app/libx.so.2")).unwrap();
    let needed = ["libx.so.1", "libx.so.2", "libmid.so"];
    let infos = HashMap::from([
        (canonical(&exe), bin(&needed, &[], &["$ORIGIN"])),
        (mid.clone(), elf(&["libx.so.1"], &[], &[], None)),
    ]);
    let includes = ["libx.so".to_string()];
    let source = with_leaves(root, infos);
    let res = resolve_with(&exe, &Sysroot::new(root), &includes, &source).unwrap();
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
            ("libx.so.2", true, false),
            // Loaded under this name already.
            ("libx.so.1", true, false),
            ("libx.so", false, true),
        ]
    );
}

// musl opens a library by the path its search found, and reads no cache, so a path that
// is not beside the real file is recorded for the stager: a search dir that is a link,
// and a library that is a link into another dir. A link beside its file is not.
#[test]
fn a_found_path_away_from_the_real_file_is_recorded() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::write(root.join("etc/ld-musl-x86_64.path"), b"/usr/lib64\n/lib\n").unwrap();
    touch(&root.join("usr/lib/libz.so.1"));
    symlink("lib", root.join("usr/lib64")).unwrap();
    touch(&root.join("opt/other/libown.so.1.0"));
    fs::create_dir_all(root.join("app/libs")).unwrap();
    symlink(
        "../../opt/other/libown.so.1.0",
        root.join("app/libs/libown.so.1"),
    )
    .unwrap();
    touch(&root.join("lib/libnear.so.1.2"));
    symlink("libnear.so.1.2", root.join("lib/libnear.so.1")).unwrap();
    let infos = HashMap::from([(
        canonical(&exe),
        bin(
            &["libz.so.1", "libown.so.1", "libnear.so.1"],
            &[],
            &["$ORIGIN/libs"],
        ),
    )]);
    let res = resolve(&exe, root, infos);
    assert!(res.missing.is_empty(), "{:?}", res.missing);
    let musl = res.musl.unwrap();
    assert_eq!(
        musl.links,
        [
            (
                root.join("usr/lib64/libz.so.1"),
                canonical(&root.join("usr/lib/libz.so.1"))
            ),
            (
                canonical(&root.join("app/libs")).join("libown.so.1"),
                canonical(&root.join("opt/other/libown.so.1.0"))
            ),
        ]
    );
    assert_eq!(
        musl.system_dirs,
        [PathBuf::from("/usr/lib64"), PathBuf::from("/lib")]
    );
}

#[test]
fn a_loader_under_a_prefix_reads_the_path_file_under_that_prefix() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let exe = root.join("app/exe");
    touch(&exe);
    let loader = "/opt/musl/lib/ld-musl-x86_64.so.1";
    touch(&root.join(loader.trim_start_matches('/')));
    fs::create_dir_all(root.join("opt/musl/etc")).unwrap();
    fs::write(
        root.join("opt/musl/etc/ld-musl-x86_64.path"),
        b"/opt/musl/lib",
    )
    .unwrap();
    touch(&root.join("opt/musl/lib/libz.so.1"));
    let infos = HashMap::from([(canonical(&exe), elf(&["libz.so.1"], &[], &[], Some(loader)))]);
    let res = resolve(&exe, root, infos);
    assert!(has(&res, "libz.so.1"), "{:?}", res.missing);
    let musl = res.musl.unwrap();
    assert_eq!(
        musl.path_file,
        Path::new("/opt/musl/etc/ld-musl-x86_64.path")
    );
    assert_eq!(musl.system_dirs, [PathBuf::from("/opt/musl/lib")]);
}

#[test]
fn a_loaded_file_name_is_not_searched_again_and_the_soname_is_never_read() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    touch(&root.join("app/libs/libz.so.1"));
    touch(&root.join("lib/libz.so.1"));
    touch(&root.join("lib/liba.so.1"));
    touch(&root.join("lib/libalias.so"));
    let mut infos = HashMap::from([(
        canonical(&exe),
        bin(&["libz.so.1", "liba.so.1"], &[], &["$ORIGIN/libs"]),
    )]);
    // liba has no search path that reaches app/libs, so only the loaded name finds
    // that copy. Its DT_SONAME names another library, which musl never matches.
    let mut z = elf(&[], &[], &[], None);
    z.soname = Some("libalias.so".into());
    infos.insert(canonical(&root.join("app/libs/libz.so.1")), z);
    infos.insert(
        canonical(&root.join("lib/liba.so.1")),
        elf(&["libz.so.1", "libalias.so"], &[], &[], None),
    );
    let res = resolve(&exe, root, infos);
    let z_edges: Vec<_> = res
        .edges
        .iter()
        .filter(|e| e.soname == "libz.so.1")
        .collect();
    assert_eq!(z_edges.len(), 2);
    assert!(z_edges
        .iter()
        .all(|e| e.to == Some(canonical(&root.join("app/libs/libz.so.1")))));
    assert_eq!(
        path_of(&res, "libalias.so"),
        canonical(&root.join("lib/libalias.so"))
    );
}

#[test]
fn the_same_file_under_two_names_is_one_object() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    touch(&root.join("lib/libz.so.1"));
    fs::hard_link(root.join("lib/libz.so.1"), root.join("lib/libz-alias.so")).unwrap();
    let infos = HashMap::from([(
        canonical(&exe),
        bin(&["libz.so.1", "libz-alias.so"], &[], &[]),
    )]);
    let res = resolve(&exe, root, infos);
    assert_eq!(res.libs.len(), 1, "{:?}", res.libs);
    let alias = res
        .edges
        .iter()
        .find(|e| e.soname == "libz-alias.so")
        .unwrap();
    assert_eq!(alias.to, Some(canonical(&root.join("lib/libz.so.1"))));
}

#[test]
fn a_glibc_libc_fails_and_a_musl_libc_is_the_loader() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    touch(&root.join("lib/libg.so.6"));
    let mut glibc = elf(&[], &[], &[], None);
    glibc.libc = Some(Libc::Glibc);
    let infos = HashMap::from([
        (canonical(&exe), bin(&["libg.so.6"], &[], &[])),
        (canonical(&root.join("lib/libg.so.6")), glibc),
    ]);
    let err = format!(
        "{:#}",
        resolve_with(&exe, &Sysroot::new(root), &[], &with_leaves(root, infos)).unwrap_err()
    );
    assert_eq!(
        err,
        format!(
            "{} is a glibc libc, and {} uses musl. musl loads its own libc in its \
             place. Build the dependency against musl.",
            canonical(&root.join("lib/libg.so.6")).display(),
            canonical(&exe).display()
        )
    );

    touch(&root.join("lib/libmuslcopy.so"));
    let mut musl = elf(&["libnever.so.1"], &[], &[], None);
    musl.libc = Some(Libc::Musl);
    let infos = HashMap::from([
        (
            canonical(&exe),
            bin(&["libmuslcopy.so", "libz.so.1"], &[], &[]),
        ),
        (canonical(&root.join("lib/libmuslcopy.so")), musl),
        (
            canonical(&root.join("lib/libz.so.1")),
            elf(&["libmuslcopy.so"], &[], &[], None),
        ),
    ]);
    touch(&root.join("lib/libz.so.1"));
    let res = resolve(&exe, root, infos);
    assert!(res.missing.is_empty(), "{res:?}");
    assert_eq!(res.libs.len(), 1, "{res:?}");
    // The second request, from libz, lands on the loader too, so no edge dangles.
    let loader = Some(canonical(&root.join(LOADER.trim_start_matches('/'))));
    let copy_edges: Vec<_> = res
        .edges
        .iter()
        .filter(|e| e.soname == "libmuslcopy.so")
        .collect();
    assert_eq!(copy_edges.len(), 2, "{res:?}");
    assert!(copy_edges.iter().all(|e| e.to == loader), "{res:?}");
}

// TASK-1225. musl opens a copy of its libc before it takes the loader in its place, so the image needs a
// file at each path where it opens one.
#[test]
fn a_musl_libc_copy_links_to_the_loader_where_musl_opens_it() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    let mut musl = elf(&[], &[], &[], None);
    musl.libc = Some(Libc::Musl);
    let (copy, other) = (root.join("a/libcopy.so"), root.join("b/libother.so"));
    touch(&copy);
    fs::create_dir(root.join("b")).unwrap();
    std::os::unix::fs::symlink("../a/libcopy.so", &other).unwrap();
    let infos = HashMap::from([
        (
            canonical(&exe),
            bin(&["libcopy.so", "libother.so"], &[], &["/a:/b"]),
        ),
        (copy.clone(), musl),
    ]);
    let res = resolve(&exe, root, infos);
    assert!(res.libs.is_empty(), "{res:?}");
    let loader = root.join(LOADER.trim_start_matches('/'));
    let links = [(copy, loader.clone()), (other, loader)];
    assert_eq!(res.musl.unwrap().late_links, links);
}

// TASK-1225. The image has one copy of a file with two names, and a link where musl opens the other one.
#[test]
fn a_loaded_file_under_another_name_keeps_its_link_and_its_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::write(root.join("etc/ld-musl-x86_64.path"), "/lib\n/b\n").unwrap();
    let (file, other) = (root.join("lib/libz.so"), root.join("b/liby.so"));
    for hard in [true, false] {
        touch(&file);
        fs::create_dir_all(root.join("b")).unwrap();
        if hard {
            fs::hard_link(&file, &other).unwrap();
        } else {
            fs::remove_file(&other).unwrap();
            std::os::unix::fs::symlink("../lib/libz.so", &other).unwrap();
        }
        let infos = HashMap::from([(canonical(&exe), bin(&["libz.so", "liby.so"], &[], &[]))]);
        let search = resolve(&exe, root, infos).musl.unwrap();
        // 2.11.0 had the link to a file that it staged.
        let (links, none) = if hard {
            (&search.late_links, &search.links)
        } else {
            (&search.links, &search.late_links)
        };
        assert_eq!(*links, [(other.clone(), file.clone())], "{hard}");
        assert!(none.is_empty(), "{none:?}");
        // 2.11.0 wrote no path file here.
        let lists: Vec<_> = search.image_lists().collect();
        let dirs = ["/lib", "/b", "/usr/local/lib", "/usr/lib"].map(PathBuf::from);
        let path_file = Path::new("/etc/ld-musl-x86_64.path");
        assert_eq!(lists, [(path_file, dirs.to_vec(), false)]);
        assert_eq!(search.system_dirs, [PathBuf::from("/lib")]);
    }
}

// The same for a file that no name has loaded, because an --include names it by its path.
#[test]
fn an_included_file_under_another_name_keeps_its_link() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    let (file, other) = (root.join("a/libz.so"), root.join("b/liby.so"));
    let plug = root.join("c/plug.so");
    touch(&file);
    touch(&plug);
    fs::create_dir(root.join("b")).unwrap();
    std::os::unix::fs::symlink("../a/libz.so", &other).unwrap();
    let source = with_leaves(
        root,
        HashMap::from([(plug, elf(&["liby.so"], &[], &[], None))]),
    );
    let source = OnceSource::new(&source);
    // The two names are of --include, as the program declares none.
    let program = bin(&["/a/libz.so", "/c/plug.so"], &[], &["/b"]);
    for order in [Order::AsLoaded, Order::Merged] {
        let start = MuslStart::program(Vec::new(), order);
        let walked = resolve_musl(&exe, &program, 0, &start, &Sysroot::new(root), &source);
        let (res, _) = walked.unwrap();
        assert_eq!(res.libs.len(), 2, "{res:?}");
        assert_eq!(res.musl.unwrap().links, [(other.clone(), file.clone())]);
    }
}

// TASK-1225. The image searches the directories in the order of the source.
#[test]
fn the_path_file_of_the_image_keeps_the_order_of_the_source() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    for lib in ["opt/b/libb.so", "opt/a/liba.so", "usr/lib/libu.so"] {
        touch(&root.join(lib));
    }
    fs::create_dir_all(root.join("opt/unused")).unwrap();
    fs::create_dir_all(root.join("etc")).unwrap();
    for (listed, needed, want) in [
        (
            "/opt/b:/opt/unused:/usr/lib:/opt/a:/lib",
            &["liba.so", "libb.so"][..],
            Some(("/opt/b:/usr/lib:/opt/a:/lib:/usr/local/lib", true)),
        ),
        (
            "/usr/lib:/opt/b",
            &["libu.so"],
            Some(("/usr/lib:/lib:/usr/local/lib", false)),
        ),
        // The loader searches these in the same order with no file.
        ("/lib:/usr/local/lib:/usr/lib:/opt/b", &["libu.so"], None),
        ("/usr/lib:/lib", &[], None),
    ] {
        fs::write(root.join("etc/ld-musl-x86_64.path"), listed).unwrap();
        let infos = HashMap::from([(canonical(&exe), bin(needed, &[], &[]))]);
        let search = resolve(&exe, root, infos).musl.unwrap();
        let lists: Vec<_> = search.image_lists().collect();
        let want = want.map(|(dirs, has_other)| {
            let dirs = dirs.split(':').map(PathBuf::from).collect();
            (Path::new("/etc/ld-musl-x86_64.path"), dirs, has_other)
        });
        assert_eq!(lists, Vec::from_iter(want), "{listed}");
    }
}

#[test]
fn the_first_file_of_a_name_is_used_even_of_another_class() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    touch(&root.join("lib/libz.so.1"));
    touch(&root.join("usr/lib/libz.so.1"));
    let mut i386 = elf(&[], &[], &[], None);
    i386.is_64 = false;
    i386.machine = goblin::elf::header::EM_386;
    let infos = HashMap::from([
        (canonical(&exe), bin(&["libz.so.1"], &[], &[])),
        (canonical(&root.join("lib/libz.so.1")), i386),
    ]);
    let res = resolve(&exe, root, infos);
    // musl 1.2.5 opens the first file and fails on it, where glibc keeps searching.
    assert_eq!(
        path_of(&res, "libz.so.1"),
        canonical(&root.join("lib/libz.so.1"))
    );
    assert_eq!(res.arch_warnings.len(), 1, "{:?}", res.arch_warnings);
    assert!(
        res.arch_warnings[0].contains("the first file of that name on the search path"),
        "{:?}",
        res.arch_warnings
    );
}

#[test]
fn only_x86_64_and_aarch64_musl_are_resolved() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = root.join("app/exe");
    touch(&exe);
    let err = |info: ElfInfo| {
        let infos = HashMap::from([(canonical(&exe), info)]);
        resolve_err(&exe, root, &[], &MapSource { infos })
    };
    let shown = canonical(&exe).display().to_string();
    let only = "scratchsmith packs x86_64 and aarch64 musl binaries only.";
    for arch in ["riscv64", "aarch64_be", "armhf", "x86_64x"] {
        let loader = format!("/lib/ld-musl-{arch}.so.1");
        assert_eq!(
            err(elf(&[], &[], &[], Some(&loader))),
            format!("{shown} uses musl on {arch}. {only}")
        );
    }
    assert_eq!(
        err(elf(&[], &[], &[], Some("/lib/libc.musl-x86_64.so.1"))),
        format!(
            "{shown} uses musl through the loader /lib/libc.musl-x86_64.so.1, which \
             does not have the form ld-musl-<arch>.so.1, so the search path file \
             cannot be named."
        )
    );
    // The machine, the class or the byte order does not fit the loader's name.
    let arm = |loader| ElfInfo {
        interpreter: Some(String::from(loader)),
        ..elf_aarch64()
    };
    let mut riscv = arm(ARM_LOADER);
    riscv.machine = goblin::elf::header::EM_RISCV;
    let mut narrow = arm(ARM_LOADER);
    narrow.is_64 = false;
    let mut big = arm(ARM_LOADER);
    big.big_endian = true;
    for (info, on) in [
        (riscv, "64-bit RISCV"),
        (narrow, "32-bit AARCH64"),
        (big, "big-endian 64-bit AARCH64"),
    ] {
        assert_eq!(err(info), format!("{shown} uses musl on {on}. {only}"));
    }
    for (info, label, loader, arch) in [
        (arm(LOADER), "AARCH64", LOADER, "x86_64"),
        (
            elf(&[], &[], &[], Some(ARM_LOADER)),
            "X86_64",
            ARM_LOADER,
            "aarch64",
        ),
    ] {
        assert_eq!(
            err(info),
            format!(
                "{shown} is a 64-bit {label} binary, but its loader {loader} is the one of musl \
                 for {arch}. Link it for one architecture."
            )
        );
    }
}

const ARM_LOADER: &str = "/lib/ld-musl-aarch64.so.1";

// An arm64 program in a root with its loader, and a library in a directory that only the path file
// of arm64 names.
fn arm_setup(root: &Path) -> (PathBuf, PathBuf, ElfInfo) {
    let exe = root.join("app/exe");
    let lib = root.join("opt/sys/libx.so.1");
    for path in [&exe, &lib, &root.join(ARM_LOADER.trim_start_matches('/'))] {
        touch(path);
    }
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::write(root.join("etc/ld-musl-aarch64.path"), "/lib\n/opt/sys\n").unwrap();
    // The file of the other architecture is not read.
    fs::write(root.join("etc/ld-musl-x86_64.path"), "/nowhere\n").unwrap();
    let info = ElfInfo {
        interpreter: Some(ARM_LOADER.into()),
        needed: vec!["libx.so.1".into(), "libc.musl-aarch64.so.1".into()],
        ..elf_aarch64()
    };
    (exe, lib, info)
}

#[test]
fn an_arm64_program_searches_by_the_path_file_of_its_loader() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let (exe, lib, info) = arm_setup(root);
    let run = |library: ElfInfo| {
        let infos = HashMap::from([(exe.clone(), info.clone()), (lib.clone(), library)]);
        resolve(&exe, root, infos)
    };
    let res = run(elf_aarch64());
    assert_eq!(res.missing, Vec::<String>::new());
    assert!(res.arch_warnings.is_empty(), "{:?}", res.arch_warnings);
    assert_eq!(res.libs.len(), 1, "{:?}", res.libs);
    assert_eq!(res.libs[0].path, lib);
    // libc is the loader.
    let loader = root.join(ARM_LOADER.trim_start_matches('/'));
    assert_eq!(res.edges[1].to, Some(loader));
    let musl = res.musl.unwrap();
    assert_eq!(musl.path_file, Path::new("/etc/ld-musl-aarch64.path"));
    assert_eq!(musl.system_dirs, [Path::new("/opt/sys")]);
    // musl takes the first file, also one for x86_64.
    let warnings = run(elf(&[], &[], &[], None)).arch_warnings;
    assert!(
        warnings[0].contains("is a 64-bit X86_64 library"),
        "{warnings:?}"
    );
}

#[test]
fn a_program_of_another_architecture_than_the_host_says_where_to_pack_it() {
    let host = crate::resolver::host_machine();
    let info = |machine| ElfInfo {
        machine,
        ..elf(&[], &[], &[], None)
    };
    let hint = |machine| other_host_hint(Path::new("/app"), &info(machine));
    assert_eq!(hint(host), None);
    let other = if host == goblin::elf::header::EM_AARCH64 {
        goblin::elf::header::EM_X86_64
    } else {
        goblin::elf::header::EM_AARCH64
    };
    let want = format!(
        "/app is a {} musl program, and this host is {}. Pack it on a host of its own \
         architecture, or name a root of that architecture with --sysroot.",
        arch_label(true, other),
        arch_label(true, host)
    );
    assert_eq!(hint(other).unwrap(), want);
}

#[test]
fn an_arm64_file_that_musl_reads_in_another_way_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let (exe, lib, info) = arm_setup(root);
    let faulty = |mut info: ElfInfo| {
        info.musl_fault = Some("the reason".into());
        info
    };
    for (program, library, at) in [
        (faulty(info.clone()), elf_aarch64(), &exe),
        (info, faulty(elf_aarch64()), &lib),
    ] {
        let infos = HashMap::from([(exe.clone(), program), (lib.clone(), library)]);
        let said = resolve_err(&exe, root, &[], &with_leaves(root, infos));
        let want = format!("the loader can read {} in another way", at.display());
        assert!(said.contains(&want), "{said}");
        assert!(said.ends_with("the reason"), "{said}");
    }
}

#[test]
fn a_missing_loader_is_missing_once_and_its_names_resolve_to_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let exe = root.join("app/exe");
    touch(&exe);
    let infos = HashMap::from([(canonical(&exe), bin(&["libc.musl-x86_64.so.1"], &[], &[]))]);
    let res = resolve(&exe, root, infos);
    assert_eq!(res.missing, [LOADER]);
    assert_eq!(res.edges[0].to, None);
    assert!(res.interpreter.is_none());
}

// A DT_NEEDED equal to a relative PT_INTERP is the loader, so no file was read for it.
#[test]
fn a_name_answered_by_a_missing_loader_shows_no_path() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = root.join("app/exe");
    touch(&exe);
    let loader = "lib2/ld-musl-x86_64.so.1";
    let needed = [loader, "lib2/libx.so"];
    let infos = HashMap::from([(exe.clone(), elf(&needed, &[], &[], Some(loader)))]);
    let res = resolve(&exe, root, infos);
    assert_eq!(res.missing, needed);
    let want = format!(
        "\"{loader}\", \"lib2/libx.so\" (read as \"/app/lib2/libx.so\" in the --sysroot \
         root \"{}\", from the directory of \"{}\")",
        root.display(),
        exe.display()
    );
    assert_eq!(res.missing_for_display(), want);
}

#[test]
fn a_needed_name_that_reaches_a_data_file_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    let secret = secret(root);
    let infos = HashMap::from([(
        canonical(&exe),
        bin(&["/home/user/.docker/config.json"], &[], &[]),
    )]);
    let err = resolve_err(&exe, root, &[], &with_leaves(root, infos));
    assert!(
        err.contains("that file is not an ELF")
            && err.contains(&canonical(&secret).display().to_string()),
        "{err}"
    );
    // The operator's --include may still name a data file, which stays a leaf.
    let infos = HashMap::from([(canonical(&exe), bin(&[], &[], &[]))]);
    let res = resolve_with(
        &exe,
        &Sysroot::new(root),
        &["/home/user/.docker/config.json".to_string()],
        &with_leaves(root, infos),
    )
    .unwrap();
    assert_eq!(res.libs.len(), 1);
}

// TASK-471: the musl walk shares the glibc walk's refusals.
#[test]
fn a_needed_name_that_reaches_a_fifo_is_refused_unread() {
    // Scripted facts for the binary and the loader, real reads for the rest, so a read
    // that ran would open the FIFO and block.
    struct ScriptedOrRead(HashMap<PathBuf, ElfInfo>);
    impl LinkInfoSource for ScriptedOrRead {
        fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
            match self.0.get(&canonical(path)) {
                Some(info) => Ok(Some(info.clone())),
                None => GoblinSource.read(path),
            }
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    let fifo = root.join("lib/libfifo.so.1");
    mkfifo(&fifo);
    let src = ScriptedOrRead(HashMap::from([
        (canonical(&exe), bin(&["libfifo.so.1"], &[], &[])),
        (
            canonical(&root.join(LOADER.trim_start_matches('/'))),
            elf(&[], &[], &[], None),
        ),
    ]));
    let (exe2, root2) = (exe.clone(), root.clone());
    let err = returns(move || {
        format!(
            "{:#}",
            resolve_with(&exe2, &Sysroot::new(&root2), &[], &src).unwrap_err()
        )
    });
    assert_eq!(
        err,
        format!(
            "{} needs `libfifo.so.1`, which resolved to {}, and that is not a regular \
             file. Refusing it, because that name can point at any host file. Rebuild \
             the binary so it names a real library.",
            canonical(&exe).display(),
            fifo.display()
        )
    );
}

#[test]
fn a_needed_elf_that_is_not_a_shared_object_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    let lib = root.join("lib/libexec.so.1");
    touch(&lib);
    let mut exec = elf(&[], &[], &[], None);
    exec.e_type = goblin::elf::header::ET_EXEC;
    let infos = HashMap::from([
        (canonical(&exe), bin(&["libexec.so.1"], &[], &[])),
        (canonical(&lib), exec),
    ]);
    let err = resolve_err(&exe, root, &[], &with_leaves(root, infos));
    assert_eq!(
        err,
        format!(
            "{} needs `libexec.so.1`, which resolved to {}, and that file is an \
             executable (ET_EXEC), not a shared object. Refusing it, because that name \
             can point at any host file. Rebuild the binary so it names a real library.",
            canonical(&exe).display(),
            lib.display()
        )
    );
}

// An --include is the operator's: a FIFO named there is not refused as a declared name.
#[test]
fn an_included_fifo_is_not_refused_as_a_declared_name() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    let fifo = root.join("plug/plugin.fifo");
    fs::create_dir_all(fifo.parent().unwrap()).unwrap();
    mkfifo(&fifo);
    // No leaf scan: it would read the FIFO. The scripted read finds no ELF, a leaf.
    let infos = HashMap::from([
        (canonical(&exe), bin(&[], &[], &[])),
        (
            canonical(&root.join(LOADER.trim_start_matches('/'))),
            elf(&[], &[], &[], None),
        ),
    ]);
    let res = resolve_with(
        &exe,
        &Sysroot::new(root),
        &["/plug/plugin.fifo".to_string()],
        &MapSource { infos },
    )
    .unwrap();
    assert_eq!(res.libs.len(), 1, "{res:?}");
}

const SEARCHED: &str = "the first file of that name on the search path";

// A library of another class, one of another byte order and one of another machine, each with its arch and
// what the warning says when it loads at start, and when only a plugin needs it.
fn misfits() -> [(ElfInfo, &'static str, &'static str, &'static str); 3] {
    let big = ElfInfo {
        big_endian: true,
        ..elf(&[], &[], &[], None)
    };
    [
        (
            big,
            "big-endian 64-bit X86_64",
            ", so musl will not load it and the program cannot start",
            ", so musl will not load it and the program cannot open it",
        ),
        (
            elf_32(),
            "32-bit 386",
            ", so musl will not load it and the program cannot start",
            ", so musl will not load it and the program cannot open it",
        ),
        (
            elf_aarch64(),
            "64-bit AARCH64",
            ". musl does not check the machine of a library, so the program can fail to start, \
             or crash when it uses the library",
            ". musl does not check the machine of a library, so the program can fail to open it, \
             or crash",
        ),
    ]
}

fn arch_warning(
    name: &str,
    file: &Path,
    arch: &str,
    exe: &Path,
    how: &str,
    effect: &str,
) -> String {
    let place = if how == SEARCHED {
        "first on the search path"
    } else {
        "at that path"
    };
    let (ours, order) = if arch.starts_with("big-endian") {
        ("little-endian", "little-endian ")
    } else {
        ("64-bit X86_64", "")
    };
    format!(
        "`{name}` resolved to {}, {how}, which is a {arch} library. {} is {ours}{effect}. This is \
         deprecated, and 3.0 will refuse the library. Put a {order}64-bit X86_64 copy {place}.",
        file.display(),
        exe.display()
    )
}

// TASK-742. musl refuses a library of another class. It does not check the machine, so one of the
// same class can load. A name with a slash is opened with no search.
#[test]
fn a_wrong_arch_library_warns_by_how_it_loads() {
    for (info, arch, at_start, opened) in misfits() {
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let exe = canonical(&setup(root));
        let at = |name: &str| root.join(name);
        let (z, p, dep) = (at("lib/libz.so.1"), at("opt/libp.so"), at("lib/libdep.so"));
        let plugin = at("plug/plugin.so");
        for file in [&z, &p, &dep, &plugin] {
            touch(file);
        }
        let infos = HashMap::from([
            (exe.clone(), bin(&["libz.so.1", "/opt/libp.so"], &[], &[])),
            (z.clone(), info.clone()),
            (p.clone(), info.clone()),
            (plugin, elf(&["libdep.so"], &[], &[], None)),
            (dep.clone(), info),
        ]);
        let res = resolve_with(
            &exe,
            &Sysroot::new(root),
            &["/plug/plugin.so".to_string()],
            &with_leaves(root, infos),
        )
        .unwrap();
        // The program starts without the library that only the plugin needs.
        let want = [
            arch_warning("libz.so.1", &z, arch, &exe, SEARCHED, at_start),
            arch_warning("/opt/libp.so", &p, arch, &exe, "named by path", at_start),
            arch_warning("libdep.so", &dep, arch, &exe, SEARCHED, opened),
        ];
        assert_eq!(res.arch_warnings, want);
        assert_eq!(res.deprecated, want);
    }
}

// TASK-742. The program cannot start without a library that its own needs lead to, also when
// a plugin or an `--include` of it is nearer.
#[test]
fn a_wrong_arch_library_needed_at_start_and_by_a_plugin_warns_about_the_start() {
    type Needs = &'static [(&'static str, &'static [&'static str])];
    const BY_PATH: &str = "/lib/libdep.so";
    // What each object needs, and the `--include`.
    let cases: [(&str, Needs, &str); 5] = [
        (
            "the plugin is nearer to it",
            &[
                ("exe", &["liba.so"]),
                ("liba.so", &["libb.so"]),
                ("libb.so", &["libdep.so"]),
                ("plugin.so", &["libdep.so"]),
            ],
            "/lib/plugin.so",
        ),
        (
            "the program is nearer to it",
            &[("exe", &["libdep.so"]), ("plugin.so", &["libdep.so"])],
            "/lib/plugin.so",
        ),
        (
            "the include is the library, and is nearer to the program",
            &[("exe", &["liba.so"]), ("liba.so", &["libdep.so"])],
            BY_PATH,
        ),
        (
            "the include is the library, which the program needs itself",
            &[("exe", &["libdep.so"])],
            BY_PATH,
        ),
        (
            "a library that the plugin is nearer to needs it",
            &[
                ("exe", &["liba.so"]),
                ("liba.so", &["libb.so"]),
                ("libb.so", &["libmid.so"]),
                ("plugin.so", &["libmid.so"]),
                ("libmid.so", &["libdep.so"]),
            ],
            "/lib/plugin.so",
        ),
    ];
    for (case, needs, include) in cases {
        for (info, arch, at_start, _) in misfits() {
            let tmp = tempfile::tempdir().unwrap();
            let root = &canonical(tmp.path());
            let exe = canonical(&setup(root));
            let dep = root.join("lib/libdep.so");
            touch(&dep);
            let mut infos = HashMap::from([(dep.clone(), info)]);
            for (object, needed) in needs {
                if *object == "exe" {
                    infos.insert(exe.clone(), bin(needed, &[], &[]));
                } else {
                    let file = root.join("lib").join(object);
                    touch(&file);
                    infos.insert(file, elf(needed, &[], &[], None));
                }
            }
            let res = resolve_with(
                &exe,
                &Sysroot::new(root),
                &[include.to_string()],
                &with_leaves(root, infos),
            )
            .unwrap();
            let want = arch_warning("libdep.so", &dep, arch, &exe, SEARCHED, at_start);
            assert_eq!(res.arch_warnings, [want], "{case}");
        }
    }
}

// TASK-742. The program opens an `--add-binary` library after its start, so a library that only
// this one needs does not stop the start. One that the program loads at start gets one warning,
// from the program's own walk, also after the merge.
#[test]
fn a_wrong_arch_library_of_an_added_library_warns_about_the_open() {
    for needed_at_start in [false, true] {
        for (info, arch, at_start, opened) in misfits() {
            let tmp = tempfile::tempdir().unwrap();
            let root = &canonical(tmp.path());
            let exe = canonical(&setup(root));
            let in_lib = |name: &str| root.join("lib").join(name);
            let (plugin, mid, dep) = (
                in_lib("plugin.so"),
                in_lib("libmid.so"),
                in_lib("libdep.so"),
            );
            for file in [&plugin, &mid, &dep] {
                touch(file);
            }
            let needs: &[&str] = if needed_at_start { &["libdep.so"] } else { &[] };
            let infos = HashMap::from([
                (exe.clone(), bin(needs, &[], &[])),
                (plugin.clone(), elf(&["libmid.so"], &[], &[], None)),
                (mid, elf(&["libdep.so"], &[], &[], None)),
                (dep.clone(), info),
            ]);
            let source = with_leaves(root, infos);
            let sysroot = Sysroot::new(root);
            let mut merged = resolve_with(&exe, &sysroot, &[], &source).unwrap();
            let added = resolve_musl_library_with(&plugin, &exe, &sysroot, &source).unwrap();
            merged.merge(added);
            let (from, effect) = if needed_at_start {
                (&exe, at_start)
            } else {
                (&plugin, opened)
            };
            let want = arch_warning("libdep.so", &dep, arch, from, SEARCHED, effect);
            assert_eq!(merged.arch_warnings, [want], "at start: {needed_at_start}");
        }
    }
}

// The libc check comes before the type refusal: a libc of any ELF type is musl's call.
#[test]
fn a_libc_that_is_not_a_shared_object_is_still_told_apart() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    let libc = root.join("lib/libg.so.6");
    touch(&libc);
    let libc_of = |kind| {
        let mut info = elf(&[], &[], &[], None);
        info.e_type = goblin::elf::header::ET_EXEC;
        info.libc = Some(kind);
        HashMap::from([
            (canonical(&exe), bin(&["libg.so.6"], &[], &[])),
            (canonical(&libc), info),
        ])
    };
    let err = resolve_err(&exe, root, &[], &with_leaves(root, libc_of(Libc::Glibc)));
    assert!(err.ends_with("Build the dependency against musl."), "{err}");
    let res = resolve(&exe, root, libc_of(Libc::Musl));
    assert!(res.libs.is_empty(), "{res:?}");
    let loader = Some(canonical(&root.join(LOADER.trim_start_matches('/'))));
    assert_eq!(res.edges[0].to, loader, "{res:?}");
}

#[test]
fn a_glibc_binary_carries_no_musl_facts() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let exe = root.join("app/exe");
    touch(&exe);
    let infos = HashMap::from([(canonical(&exe), elf(&[], &[], &[], None))]);
    assert_eq!(resolve(&exe, root, infos).musl, None);
}

#[test]
fn a_real_libc_is_told_apart_by_its_versions() {
    let glibc = [
        "/lib/x86_64-linux-gnu/libc.so.6",
        "/lib64/libc.so.6",
        "/usr/lib/libc.so.6",
    ]
    .into_iter()
    .find(|p| Path::new(p).is_file());
    let Some(glibc) = glibc else {
        crate::test_support::skip_required("no glibc libc.so.6 on this host");
        return;
    };
    assert_eq!(
        read_elf_info(Path::new(glibc)).unwrap().libc,
        Some(Libc::Glibc)
    );
    let id = Path::new("/usr/bin/id");
    required!(id.is_file().then_some(()), "no /usr/bin/id");
    assert_eq!(read_elf_info(id).unwrap().libc, None);
    let musl = Path::new("/usr/lib/x86_64-linux-musl/libc.so");
    required!(musl.is_file().then_some(()), "musl-tools is not installed");
    assert_eq!(read_elf_info(musl).unwrap().libc, Some(Libc::Musl));
}

#[test]
fn the_musl_loader_refusal_escapes_the_interpreter() {
    // PT_INTERP is a raw string out of the packed binary, and main prints this error to
    // the terminal. A newline, a terminal escape, a line separator or a bidi isolate in it
    // must not let the binary forge a line of scratchsmith's own output.
    let mut forged = elf(
        &[],
        &[],
        &[],
        Some("/lib/ld-musl\nerror: forged\r\x1b[2J\u{2028}\u{2067}"),
    );
    forged.is_64 = true;
    forged.machine = goblin::elf::header::EM_X86_64;
    let err = format!(
        "{:#}",
        ensure_packable_musl(Path::new("/app"), &forged).unwrap_err()
    );
    assert!(!err.chars().any(breaks_a_line), "{err:?}");
    assert!(err.contains("which does not have the form"), "{err}");
}

// TASK-1239. The message on a program outside the root, whose first library misses one.
#[test]
fn the_warning_on_the_order_outside_the_root_escapes_each_name() {
    let tmp = tempfile::tempdir().unwrap();
    let base = &canonical(tmp.path()).join("o\x1b");
    let (root, exe) = outside(base);
    let first = base.join("host/lib/libone.so");
    touch(&first);
    touch(&root.join("usr/lib/libone.so"));
    let infos = HashMap::from([
        (exe, bin(&["libone.so"], &[], &["$ORIGIN/lib"])),
        (first, elf(&["lib\x1b.so"], &[], &[], None)),
    ]);
    let warned = resolve_outside(base, infos).arch_warnings;
    let [line] = &warned[..] else {
        panic!("{warned:?}");
    };
    assert!(!line.chars().any(breaks_a_line), "{line:?}");
    assert!(
        line.contains("in the order in which musl's loader searches"),
        "{line}"
    );
    assert_eq!(line.matches("\\u{1b}").count(), 2, "{line}");
}

// TASK-1239. Each other message of this file, with an ESC in each name that it shows. `count` is the
// number of those, so a message that stops showing a name fails too.
#[test]
fn every_musl_message_escapes_each_name() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path()).join("r\x1b");
    let exe = &setup(root);
    let check = |text: &str, says: &str, count: usize| {
        assert!(!text.chars().any(breaks_a_line), "{text:?}");
        assert!(text.contains(says), "{says}: {text}");
        assert_eq!(text.matches("\\u{1b}").count(), count, "{text}");
    };
    let error = |error: anyhow::Error| format!("{error:#}");

    let forged = |loader: &str| {
        let info = elf(&[], &[], &[], Some(loader));
        error(ensure_packable_musl(exe, &info).unwrap_err())
    };
    check(&forged("/lib/ld-musl\x1b"), "does not have the form", 2);
    check(&forged("/ld-musl-\x1b.so.1"), "uses musl on", 2);
    let other = forged("/\x1b/ld-musl-aarch64.so.1");
    check(&other, "but its loader", 2);
    for (machine, big_endian) in [
        (goblin::elf::header::EM_RISCV, false),
        (goblin::elf::header::EM_AARCH64, true),
    ] {
        let info = ElfInfo {
            machine,
            big_endian,
            ..bin(&[], &[], &[])
        };
        let refused = ensure_packable_musl(exe, &info).unwrap_err();
        check(&error(refused), "binaries only", 1);
    }
    let foreign = ElfInfo {
        machine: goblin::elf::header::EM_RISCV,
        ..bin(&[], &[], &[])
    };
    let hint = other_host_hint(exe, &foreign).unwrap();
    check(&hint, "and this host is", 1);

    // What a walk from `exe` says or fails with. `lib` is the one file that the source knows more of.
    let walk = |exe: &Path, info: ElfInfo, lib: Option<(&Path, ElfInfo)>| {
        let lib = lib.map(|(path, info)| (path.to_path_buf(), info));
        let infos = HashMap::from_iter([(exe.to_path_buf(), info)].into_iter().chain(lib));
        let res = resolve_with(exe, &Sysroot::new(root), &[], &with_leaves(root, infos))?;
        let lines = res.notes.iter().chain(&res.hints).chain(&res.arch_warnings);
        let lines: Vec<String> = lines.map(ToString::to_string).collect();
        let [line] = &lines[..] else {
            panic!("{lines:?}");
        };
        Ok::<_, anyhow::Error>(line.clone())
    };
    let token = walk(exe, bin(&[], &[], &["/\x1b/${\x1b}"]), None).unwrap();
    check(&token, "musl ignores the search path", 4);
    let named = walk(exe, bin(&["\x1b$ORIGIN"], &[], &[]), None).unwrap();
    check(&named, "musl expands no `$` token", 1);
    let long = "$ORIGIN/../".repeat(1000);
    let skipped = walk(exe, bin(&["libno.so"], &[], &[&long]), None).unwrap();
    check(&skipped, "an entry of the search path in", 1);

    let lib = &root.join("lib/lib\x1b.so");
    touch(lib);
    let needs = || bin(&["lib\x1b.so"], &[], &[]);
    let mut glibc = elf(&[], &[], &[], None);
    glibc.libc = Some(Libc::Glibc);
    let refused = walk(exe, needs(), Some((lib, glibc))).unwrap_err();
    check(&error(refused), "is a glibc libc", 3);
    let mut misfit = elf(&[], &[], &[], None);
    misfit.machine = goblin::elf::header::EM_AARCH64;
    let warned = walk(exe, needs(), Some((lib, misfit))).unwrap();
    check(&warned, "the first file of that name", 4);
    fs::remove_file(lib).unwrap();

    // Only the walk finds these: the entry is too long for musl, and musl reads `$ORIGIN` in another way.
    let long = format!("/d{}", "/".repeat(600));
    touch(&root.join("d/lib\x1b.so"));
    let warned = walk(exe, bin(&["lib\x1b.so"], &[], &[&long]), None).unwrap();
    check(&warned, "skips that entry of the search path", 3);
    let (host, deep) = (root.join("app/\x1b"), root.join("app/\x1b/exe"));
    touch(&deep);
    touch(&root.join(format!("x{}/lib\x1b.so", host.display())));
    let info = bin(&["lib\x1b.so"], &[], &["/x$ORIGIN"]);
    let warned = walk(&deep, info, None).unwrap();
    check(&warned, "reads that entry as", 7);

    let library = root.join("plug.so");
    touch(&library);
    let added = |source: MapSource| {
        let sysroot = Sysroot::new(root);
        error(resolve_musl_library_with(&library, exe, &sysroot, &source).unwrap_err())
    };
    let infos = HashMap::new();
    check(&added(MapSource { infos }), "is not a valid ELF binary", 1);
    let refused = added(with_leaves(root, HashMap::new()));
    check(&refused, "does not load through musl", 1);
    let program = elf(&[], &[], &[], Some("/\x1b"));
    let infos = HashMap::from([
        (exe.clone(), bin(&[], &[], &[])),
        (library.clone(), program),
    ]);
    let refused = added(with_leaves(root, infos));
    check(&refused, "names its own loader", 2);

    fs::create_dir(root.join("etc")).unwrap();
    let path_file = root.join("etc/ld-musl-x86_64.path");
    fs::write(path_file, vec![b'/'; PATH_FILE_MAX + 1]).unwrap();
    let refused = walk(exe, bin(&[], &[], &[]), None).unwrap_err();
    check(&error(refused), "holds more than 1 MiB", 1);
}

// TASK-563. musl's path file is read inside the root.
#[test]
fn the_musl_path_file_is_read_in_the_root() {
    with_both_opens(|how| {
        let (_tmp, root, host) = climbing_root();
        let file = Path::new("/etc/ld-musl-x86_64.path");
        fs::create_dir_all(host.join("etc")).unwrap();
        fs::write(host.join("etc/ld-musl-x86_64.path"), b"/host-only\n").unwrap();
        fs::create_dir_all(root.join("in/etc")).unwrap();
        fs::write(root.join("in/etc/ld-musl-x86_64.path"), b"/root-only\n").unwrap();
        let dirs = musl_system_dirs(&root.join("in"), file).unwrap();
        assert_eq!(dirs, [PathBuf::from("/root-only")], "{how}");
        std::os::unix::fs::symlink("d/etc", root.join("etc")).unwrap();
        let dirs = musl_system_dirs(&root, file).unwrap();
        assert!(
            !dirs.contains(&PathBuf::from("/host-only")),
            "{how}: {dirs:?}"
        );
    });
}

// TASK-589. The program of `--add-binary`'s musl walk is not located through a link that
// climbs out of the root.
#[test]
fn a_musl_program_behind_a_climbing_link_is_not_located_on_the_host() {
    with_both_opens(|how| {
        let (_tmp, root, host) = climbing_root();
        fs::copy(std::env::current_exe().unwrap(), host.join("exe")).unwrap();
        let program = root.join("d/exe");
        let err =
            resolve_musl_library_with(&program, &program, &Sysroot::new(&root), &GoblinSource)
                .expect_err(how);
        assert!(
            err.to_string().contains("not in the --sysroot root"),
            "{how}: {err:#}"
        );
    });
}

// TASK-563. The program of `--add-binary`'s musl walk is read inside the root.
#[test]
fn a_musl_programs_dir_swapped_for_a_host_link_after_locate_reads_no_host_byte() {
    with_both_opens(|how| {
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        let (root, host) = (base.join("root"), base.join("host"));
        let exe = std::env::current_exe().unwrap();
        for dir in [root.join("app"), host.clone()] {
            fs::create_dir_all(&dir).unwrap();
            fs::copy(&exe, dir.join("exe")).unwrap();
        }
        touch(&root.join("lib/libadded.so"));
        let src = SwapBeforeReadIn {
            target: root.join("app/exe"),
            dir: root.join("app"),
            link: host,
        };
        let res = resolve_musl_library_with(
            &root.join("lib/libadded.so"),
            &root.join("app/exe"),
            &Sysroot::new(&root),
            &src,
        );
        assert_not_found(&res.expect_err(how));
    });
}

// TASK-1106. `base/root` with the loader, and a program outside it at `base/host/exe`.
fn outside(base: &Path) -> (PathBuf, PathBuf) {
    let (root, exe) = (base.join("root"), base.join("host/exe"));
    touch(&root.join(LOADER.trim_start_matches('/')));
    touch(&exe);
    (root, exe)
}

fn resolve_outside(base: &Path, infos: HashMap<PathBuf, ElfInfo>) -> Resolution {
    let (sysroot, exe) = (Sysroot::new(base.join("root")), base.join("host/exe"));
    resolve_with(&exe, &sysroot, &[], &with_leaves(base, infos)).unwrap()
}

// TASK-1106. The program and a library beside it each read `$ORIGIN` as their own host directory.
#[test]
fn a_program_outside_the_root_finds_the_libraries_beside_it() {
    let tmp = tempfile::tempdir().unwrap();
    let base = &canonical(tmp.path());
    let (_, exe) = outside(base);
    let (one, two) = (
        base.join("host/lib/libone.so"),
        base.join("host/two/libtwo.so"),
    );
    touch(&one);
    touch(&two);
    for origin in ["$ORIGIN", "${ORIGIN}"] {
        let infos = HashMap::from([
            (
                exe.clone(),
                bin(&["libone.so"], &[], &[&format!("{origin}/lib")]),
            ),
            (
                one.clone(),
                elf(&["libtwo.so"], &[], &[&format!("{origin}/../two")], None),
            ),
        ]);
        let res = resolve_outside(base, infos);
        assert_eq!(res.missing, [] as [String; 0], "{origin}");
        assert_eq!(path_of(&res, "libone.so"), one, "{origin}");
        assert_eq!(path_of(&res, "libtwo.so"), two, "{origin}");
        assert_eq!(res.arch_warnings, [] as [String; 0], "{origin}");
    }
}

// TASK-1145. musl searches `$ORIGIN` in its place, so the copy beside the program comes before the system
// dirs. An entry that does not start with `$ORIGIN` names no host directory (TASK-1106).
#[test]
fn a_library_beside_a_program_outside_the_root_comes_in_the_order_of_musl() {
    let tmp = tempfile::tempdir().unwrap();
    let base = &canonical(tmp.path());
    let (root, exe) = outside(base);
    let host = base.join("host/lib/libone.so");
    touch(&host);
    let run = |runpath: &str| {
        let infos = HashMap::from([(exe.clone(), bin(&["libone.so"], &[], &[runpath]))]);
        resolve_outside(base, infos)
    };
    let absolute = host.parent().unwrap().display().to_string();
    assert_eq!(run(&absolute).missing, ["libone.so"]);
    assert_eq!(run("/x/$ORIGIN/lib").missing, ["libone.so"]);
    let beside = run("$ORIGIN/lib");
    assert_eq!(path_of(&beside, "libone.so"), host);
    let system = root.join("usr/lib/libone.so");
    touch(&system);
    let rerooted = root.join(host.strip_prefix("/").unwrap());
    touch(&rerooted);
    let both = run("$ORIGIN/lib");
    assert_eq!(path_of(&both, "libone.so"), host);
    assert_eq!(both.arch_warnings, [] as [String; 0]);
    assert_eq!(path_of(&run("/usr/lib:$ORIGIN/lib"), "libone.so"), system);
    // Earlier releases looked under the root for `$ORIGIN`, so that copy is still found, but last.
    fs::remove_file(&host).unwrap();
    assert_eq!(path_of(&run("$ORIGIN/lib"), "libone.so"), system);
    fs::remove_file(&system).unwrap();
    assert_eq!(path_of(&run("$ORIGIN/lib"), "libone.so"), rerooted);
}

// TASK-1145, decision-279. 2.9.4 looked beside the program last. A program that it found all libraries of
// still resolves, with a warning, if the order of musl leads to a copy that cannot load.
#[test]
fn a_program_outside_the_root_keeps_the_copies_of_294_if_the_first_ones_cannot_load() {
    use goblin::elf::header::ET_EXEC;
    let tmp = tempfile::tempdir().unwrap();
    let base = &canonical(tmp.path());
    let (root, exe) = outside(base);
    let host = base.join("host/lib/libone.so");
    let system = root.join("usr/lib/libone.so");
    let rerooted = root.join(host.strip_prefix("/").unwrap());
    let leaf = || elf(&[], &[], &[], None);
    let misses = || elf(&["libgone.so"], &[], &[], None);
    let refused = || ElfInfo {
        e_type: ET_EXEC,
        ..leaf()
    };
    let run = |files: &[(&PathBuf, ElfInfo)]| {
        let program = bin(&["libone.so"], &[], &["$ORIGIN/lib"]);
        let mut infos = HashMap::from([(exe.clone(), program)]);
        for path in [&host, &system, &rerooted] {
            let _ = fs::remove_file(path);
        }
        for (path, info) in files {
            touch(path);
            infos.insert((*path).clone(), info.clone());
        }
        let sysroot = Sysroot::new(&root);
        resolve_with(&exe, &sysroot, &[], &with_leaves(base, infos))
    };
    for (first, bad, why) in [
        (&host, misses(), "misses `libgone.so`"),
        (&host, refused(), "Scratchsmith refuses a file for"),
    ] {
        let res = run(&[(first, bad), (&system, leaf())]).unwrap();
        assert_eq!(res.missing, [] as [String; 0]);
        assert_eq!(path_of(&res, "libone.so"), system);
        let [warning] = &res.arch_warnings[..] else {
            panic!("{:?}", res.arch_warnings);
        };
        assert!(warning.contains(why), "{warning}");
        assert_eq!(res.deprecated, [] as [String; 0]);
    }
    // With no copy beside the program too: 2.9.4 took the one under the root before a system dir.
    let res = run(&[(&system, misses()), (&rerooted, leaf())]).unwrap();
    assert_eq!(res.missing, [] as [String; 0]);
    assert_eq!(path_of(&res, "libone.so"), rerooted);
    // Neither order finds all, so the one of musl counts. A report stays a report.
    let res = run(&[(&host, misses()), (&system, misses())]).unwrap();
    assert_eq!(res.missing, ["libgone.so"]);
    assert_eq!(path_of(&res, "libone.so"), host);
    assert_eq!(res.arch_warnings, [] as [String; 0]);
    let res = run(&[(&host, refused()), (&system, misses())]).unwrap();
    assert_eq!(res.missing, ["libgone.so"]);
    assert_eq!(path_of(&res, "libone.so"), system);
    assert!(run(&[(&host, refused()), (&system, refused())]).is_err());
}

// TASK-1173. The same for a library that the program opens, if only the program's own search path names
// `$ORIGIN`.
#[test]
fn an_added_library_keeps_the_copies_of_294_on_the_search_path_of_its_program() {
    let tmp = tempfile::tempdir().unwrap();
    let base = &canonical(tmp.path());
    let (root, exe) = outside(base);
    let (host, system) = (
        base.join("host/lib/libone.so"),
        root.join("usr/lib/libone.so"),
    );
    let plug = root.join("opt/libplug.so");
    for path in [&host, &system, &plug] {
        touch(path);
    }
    let infos = HashMap::from([
        (exe.clone(), bin(&[], &[], &["$ORIGIN/lib"])),
        (plug.clone(), elf(&["libone.so"], &[], &[], None)),
        (host, elf(&["libgone.so"], &[], &[], None)),
    ]);
    let source = with_leaves(base, infos);
    let res = resolve_musl_library_with(&plug, &exe, &Sysroot::new(&root), &source).unwrap();
    assert_eq!(res.missing, [] as [String; 0]);
    assert_eq!(path_of(&res, "libone.so"), system);
    let [warning] = &res.arch_warnings[..] else {
        panic!("{:?}", res.arch_warnings);
    };
    assert!(warning.contains("misses `libgone.so`"), "{warning}");
}

// TASK-1106. A library in the root, found through a link beside the program, takes no host file.
#[test]
fn a_library_in_the_root_behind_a_host_link_finds_nothing_beside_the_link() {
    let tmp = tempfile::tempdir().unwrap();
    let base = &canonical(tmp.path());
    let (root, exe) = outside(base);
    let real = root.join("opt/libone.so");
    touch(&real);
    touch(&base.join("host/secret/libsecret.so"));
    fs::create_dir(base.join("host/lib")).unwrap();
    std::os::unix::fs::symlink(&real, base.join("host/lib/libone.so")).unwrap();
    let infos = HashMap::from([
        (exe.clone(), bin(&["libone.so"], &[], &["$ORIGIN/lib"])),
        (
            real.clone(),
            elf(&["libsecret.so"], &[], &["$ORIGIN/../secret"], None),
        ),
    ]);
    let res = resolve_outside(base, infos);
    assert_eq!(path_of(&res, "libone.so"), real);
    assert_eq!(res.missing, ["libsecret.so"]);
}
