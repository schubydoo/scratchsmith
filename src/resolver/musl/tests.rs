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
        ["/lib/a", "/usr/lib/b", "/opt/c", "rel"].map(PathBuf::from)
    );
    assert_eq!(parse_musl_path_file(b""), [] as [PathBuf; 0]);
    assert_eq!(parse_musl_path_file(b":\n:"), [] as [PathBuf; 0]);
    // A file name may hold any byte but NUL and `/`.
    let odd = parse_musl_path_file(b"/x\xff");
    assert_eq!(odd[0].as_os_str().as_bytes(), b"/x\xff");
}

#[test]
fn the_path_file_is_named_from_pt_interp_without_its_last_two_parts() {
    let named = |interp: &str| musl_path_file(interp, musl_arch(interp).unwrap());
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
        musl_system_dirs(root, file),
        MUSL_DEFAULT_DIRS.map(PathBuf::from)
    );
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::write(root.join("etc/ld-musl-x86_64.path"), b"").unwrap();
    assert_eq!(musl_system_dirs(root, file), [] as [PathBuf; 0]);
    // Relative entries are under the working directory, which a pack cannot know.
    fs::write(root.join("etc/ld-musl-x86_64.path"), b"lib\n/usr/lib/x\n").unwrap();
    assert_eq!(musl_system_dirs(root, file), [PathBuf::from("/usr/lib/x")]);
    // A path file that is not a regular file cannot be read, and musl searches nothing.
    fs::remove_file(root.join("etc/ld-musl-x86_64.path")).unwrap();
    fs::create_dir(root.join("etc/ld-musl-x86_64.path")).unwrap();
    assert_eq!(musl_system_dirs(root, file), [] as [PathBuf; 0]);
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
    let by_path = ["-x", "x-y", "x/lib", "l"];
    let by_search = ["-x", "x/-y", "x/lib", "l"];
    let check = |res: &Resolution, dir: &str, case: &str| {
        let want = root.join(dir).join("libb.so");
        assert_eq!(path_of(res, "libb.so"), want, "{case}");
        // The empty origin makes `-x` relative.
        let relative = dir == "-x" && !case.starts_with("//") && !case.starts_with("liba");
        assert_eq!(res.arch_warnings.len(), usize::from(relative), "{case}");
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

// TASK-851. musl's origin is the text before the last `/` of the path it opened, so a last `/` or
// `/.` of a search entry stays in it. Measured with musl 1.2.5, as is each case of the next test.
#[test]
fn the_origin_keeps_the_text_of_the_opened_path() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let (exe, liba) = (setup(root), root.join("d/liba.so"));
    let top = root.join("libt.so");
    for file in [&liba, &top] {
        touch(file);
    }
    touch(&root.join("etc/ld-musl-x86_64.path"));
    std::fs::write(root.join("etc/ld-musl-x86_64.path"), "/lib:/d/").unwrap();
    for dir in ["d/-x", "d/.-x", "d-x", ".-x", "-x"] {
        touch(&root.join(dir).join("libb.so"));
    }
    for (name, entry, dir) in [
        ("liba.so", "/d/", "d/-x"),
        ("liba.so", "/d/.", "d/.-x"),
        ("liba.so", "/d", "d-x"),
        // The system path names `/d/`.
        ("liba.so", "/none", "d/-x"),
        ("/d//liba.so", "/none", "d/-x"),
        ("/./libt.so", "/none", ".-x"),
        ("//libt.so", "/none", "-x"),
    ] {
        let needs_b = || elf(&["libb.so"], &[], &["$ORIGIN-x"], None);
        let infos = HashMap::from([
            (exe.clone(), bin(&[name], &[], &[entry])),
            (liba.clone(), needs_b()),
            (top.clone(), needs_b()),
        ]);
        let res = resolve(&exe, root, infos);
        let want = root.join(dir).join("libb.so");
        assert_eq!(path_of(&res, "libb.so"), want, "{name} {entry}");
        assert!(res.arch_warnings.is_empty(), "{:?}", res.arch_warnings);
    }
}

// TASK-851. A directory that only releases to 2.7.3 read comes after each one that musl searches, the
// system dirs included, and a library found only there gets a warning.
#[test]
fn a_directory_that_musl_does_not_search_comes_last_and_warns() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    setup(root);
    let top = root.join("exe");
    let (beside, system) = (root.join("liba.so"), root.join("usr/lib/liba.so"));
    touch(&top);
    touch(&beside);
    let found = || {
        let infos = HashMap::from([(top.clone(), bin(&["liba.so"], &[], &["$ORIGIN"]))]);
        let res = resolve(&top, root, infos);
        assert!(res.missing.is_empty(), "{:?}", res.missing);
        (path_of(&res, "liba.so"), res.arch_warnings)
    };
    let (path, warnings) = found();
    assert_eq!(path, beside);
    let said = format!(
        "{} needs `liba.so`, found at {}, where musl's loader never looks.",
        top.display(),
        beside.display()
    );
    assert!(
        warnings.len() == 1 && warnings[0].starts_with(&said),
        "{warnings:?}"
    );

    touch(&system);
    assert_eq!(found(), (system, Vec::new()));
}

// TASK-851. musl reads `-x` in its place in the order, from the working directory. So a library there
// goes before the later entries and the system dirs, and warns. Its own origin is `-x`.
#[test]
fn an_entry_that_an_empty_origin_makes_relative_keeps_its_place_and_warns() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    setup(root);
    let top = root.join("exe");
    let liba = root.join("-x/liba.so");
    for file in ["exe", "-x/liba.so", "d/liba.so", "usr/lib/liba.so"] {
        touch(&root.join(file));
    }
    for dir in ["q-x", "q/-x"] {
        touch(&root.join(dir).join("libb.so"));
    }
    let infos = HashMap::from([
        (top.clone(), bin(&["liba.so"], &[], &["$ORIGIN-x:/d"])),
        (liba.clone(), elf(&["libb.so"], &[], &["/q$ORIGIN"], None)),
    ]);
    let res = resolve(&top, root, infos);
    assert_eq!(path_of(&res, "liba.so"), liba);
    assert_eq!(path_of(&res, "libb.so"), root.join("q-x/libb.so"));
    let said = format!(
        "{0} needs `liba.so`, found at {1}, where musl's loader looks only if the working directory \
         is /. So the program can fail to start, or to open the library. Set an absolute directory in \
         place of `$ORIGIN` in the search path of {0}",
        top.display(),
        liba.display()
    );
    assert_eq!(res.arch_warnings, [said]);
}

// TASK-851. Under a sysroot, the readings of releases to 2.7.3 still find a library, with a warning
// that names the object whose search path to change: with the normalised directory as the origin, and
// with the root's prefix in it.
#[test]
fn the_old_readings_under_a_root_find_a_library_and_name_the_owner() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = setup(root);
    let (liba, next) = (root.join("d/liba.so"), root.join("e/libb.so"));
    let normal = root.join("d-x/libc1.so");
    let inside = root.join("y/d-z/libc1.so");
    let prefixed = root.join(format!("x{}/libc1.so", root.join("d").display()));
    for file in [&liba, &next] {
        touch(file);
    }
    for (entry, at) in [
        ("$ORIGIN-x", &normal),
        ("/y$ORIGIN-z", &inside),
        ("/x/$ORIGIN", &prefixed),
    ] {
        touch(at);
        let own = format!("{entry}:/e");
        let infos = HashMap::from([
            (exe.clone(), bin(&["liba.so"], &[], &["/d/"])),
            (liba.clone(), elf(&["libb.so"], &[], &[&own], None)),
            (next.clone(), elf(&["libc1.so"], &[], &[], None)),
        ]);
        let res = resolve(&exe, root, infos);
        assert_eq!(&path_of(&res, "libc1.so"), at);
        let [warning] = &res.arch_warnings[..] else {
            panic!("{:?}", res.arch_warnings);
        };
        let needs = format!("{} needs `libc1.so`, found at ", next.display());
        let owner = format!("in the search path of {}", liba.display());
        assert!(
            warning.starts_with(&needs) && warning.ends_with(&owner),
            "{warning}"
        );
    }
}

// TASK-851. Only the root's own bytes come off, so another spelling of it stays whole.
#[test]
fn the_origin_loses_only_the_bytes_of_the_root() {
    let root = Path::new("/srv/root");
    for (opened, origin) in [
        ("/srv/root/x/liba.so", "/x"),
        ("/srv/root/liba.so", "/"),
        ("/srv//root/x/liba.so", "/srv//root/x"),
        ("/srv/rootx/liba.so", "/srv/rootx"),
    ] {
        let got = musl_origin(root, Path::new(opened));
        assert_eq!(got.as_os_str(), origin, "{opened}");
    }
}

// TASK-851. The copy that musl takes needs a library that is nowhere, or is refused, so the one that
// releases to 2.7.3 took stays in the image: a program that packed before still packs. The library
// that the old reading does not find either keeps the error of musl's.
#[test]
fn a_copy_that_does_not_load_gives_way_to_the_one_that_2_7_3_took() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    setup(root);
    let top = root.join("exe");
    let liba = root.join("d/liba.so");
    let data = root.join("usrlib/libdata.so");
    touch(&top);
    touch(&liba);
    fs::create_dir_all(data.parent().unwrap()).unwrap();
    fs::write(&data, "no ELF").unwrap();
    // The second has `$ORIGIN-x` in a library that the entry `/d/` finds.
    for (of_top, musls, olds) in [
        (true, "usr/lib/libb.so", "libb.so"),
        (false, "d/-x/libb.so", "d-x/libb.so"),
    ] {
        let (musls, olds) = (root.join(musls), root.join(olds));
        let needer = if of_top { &top } else { &liba };
        for (gone, refused) in [("libgone.so", false), ("/usrlib/libdata.so", true)] {
            for file in [&musls, &olds] {
                touch(file);
            }
            let walk = |more: &[&str]| {
                let program = [&[if of_top { "libb.so" } else { "liba.so" }], more].concat();
                let entry = if of_top { "$ORIGIN" } else { "/d/" };
                let infos = HashMap::from([
                    (top.clone(), bin(&program, &[], &[entry])),
                    (liba.clone(), elf(&["libb.so"], &[], &["$ORIGIN-x"], None)),
                    (musls.clone(), elf(&[gone, "libgone2.so"], &[], &[], None)),
                ]);
                let source = with_leaves(root, infos);
                resolve_with(&top, &Sysroot::new(root), &[], &source)
            };
            let res = walk(&[]).unwrap();
            assert_eq!(path_of(&res, "libb.so"), olds, "{gone}");
            assert!(res.libs.iter().all(|l| l.path != musls), "{:?}", res.libs);
            let [warning] = &res.arch_warnings[..] else {
                panic!("{:?}", res.arch_warnings);
            };
            let says = format!(
                "{} needs `libb.so`. Where the program was found, musl's loader takes {}, and then \
                 its search fails: ",
                needer.display(),
                musls.display(),
            );
            assert!(
                warning.starts_with(&says) && !warning.contains(".."),
                "{warning}"
            );
            let takes = format!("So Scratchsmith takes {},", olds.display());
            assert!(
                warning.contains(gone) && warning.contains(&takes),
                "{warning}"
            );

            assert_eq!(warning.contains(" (and 1 more)"), !refused, "{warning}");

            // 2.7.3 refused this one too.
            match walk(&["libnone.so"]) {
                Ok(res) => {
                    assert_eq!(res.missing, ["libnone.so", gone, "libgone2.so"]);
                    assert!(res.arch_warnings.is_empty(), "{:?}", res.arch_warnings);
                }
                Err(e) => assert!(refused, "{e:#}"),
            }
            fs::remove_file(&musls).unwrap();
            fs::remove_file(&olds).unwrap();
        }
    }
}

// TASK-851. The same for an added library, which must agree with the program's walk on the copy that
// is loaded: what only musl's copy brings is not in the image, so the library's walk must bring it.
#[test]
fn an_added_library_reads_the_origin_as_the_programs_walk_does() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    setup(root);
    let [top, plug, musls, olds, extra] = [
        "exe",
        "plug.so",
        "usr/lib/libb.so",
        "libb.so",
        "usr/lib/libq.so",
    ]
    .map(|file| root.join(file));
    for file in [&top, &plug, &musls, &olds, &extra] {
        touch(file);
    }
    let infos = HashMap::from([
        (top.clone(), bin(&["libb.so"], &[], &["$ORIGIN"])),
        (musls, elf(&["libq.so", "libgone.so"], &[], &[], None)),
        (plug.clone(), elf(&["libb.so", "libq.so"], &[], &[], None)),
    ]);
    let source = with_leaves(root, infos);
    let res = resolve_musl_library_with(&plug, &top, &Sysroot::new(root), &source).unwrap();
    assert!(res.missing.is_empty(), "{:?}", res.missing);
    assert_eq!(path_of(&res, "libq.so"), extra);
    let edge = res.edges.iter().find(|e| e.soname == "libb.so").unwrap();
    assert_eq!(edge.to.as_ref(), Some(&olds));
}

// TASK-851. The two copies can be links to one file. `$ORIGIN` in it is then the directory of the
// link that 2.7.3 took.
#[test]
fn a_second_link_to_the_same_file_keeps_the_origin_that_2_7_3_read() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    setup(root);
    let [top, plug, real, libb] =
        ["exe", "plug.so", "real/liba.so", "sub/libb.so"].map(|file| root.join(file));
    for file in [&top, &plug, &real, &libb] {
        touch(file);
    }
    let [musls, olds] = ["usr/lib/liba.so", "liba.so"].map(|link| root.join(link));
    fs::create_dir_all(musls.parent().unwrap()).unwrap();
    for link in [&musls, &olds] {
        std::os::unix::fs::symlink("/real/liba.so", link).unwrap();
    }
    let source = |needed: &[&str]| {
        let infos = HashMap::from([
            (top.clone(), bin(needed, &[], &["$ORIGIN"])),
            (plug.clone(), elf(&["liba.so"], &[], &[], None)),
            (real.clone(), elf(&["libb.so"], &[], &["$ORIGIN/sub"], None)),
        ]);
        with_leaves(root, infos)
    };
    let sysroot = Sysroot::new(root);
    let program = resolve_with(&top, &sysroot, &[], &source(&["liba.so"])).unwrap();
    let added = resolve_musl_library_with(&plug, &top, &sysroot, &source(&[])).unwrap();
    for (res, name) in [(&program, "exe"), (&added, "plug.so")] {
        assert!(res.missing.is_empty(), "{name}: {:?}", res.missing);
        let [warning] = &res.arch_warnings[..] else {
            panic!("{name}: {:?}", res.arch_warnings);
        };
        let takes = format!("So Scratchsmith takes {},", olds.display());
        assert!(warning.contains(&takes), "{warning}");
        assert_eq!(path_of(res, "libb.so"), libb);
    }
}

fn paths_of(dirs: &[MuslDir]) -> Vec<PathBuf> {
    dirs.iter().map(|dir| dir.path.clone()).collect()
}

// TASK-851. The same on the host, where the program sits at the top of `/`.
#[test]
fn a_program_at_the_top_of_the_host_has_an_empty_origin() {
    let dirs = |raw: &str| {
        let host = Path::new("/");
        let origin = start_origin(host, Path::new("/exe"));
        let info = bin(&[], &[], &[raw]);
        let dirs = musl_object_dirs(&info, Path::new("/exe"), host, &origin, host, &mut vec![]);
        (paths_of(&dirs.read), paths_of(&dirs.old))
    };
    let paths = |all: &[&str]| -> Vec<PathBuf> { all.iter().map(PathBuf::from).collect() };
    assert_eq!(dirs("$ORIGIN"), (vec![], paths(&["/"])));
    assert_eq!(dirs("$ORIGIN-x"), (paths(&["/-x"]), paths(&["/-x"])));
    assert_eq!(dirs("lib:x$ORIGIN"), (vec![], vec![]));
    assert_eq!(dirs("/x$ORIGIN-y"), (paths(&["/x-y"]), paths(&["/x/-y"])));
    assert_eq!(dirs("$ORIGIN/l"), (paths(&["/l"]), paths(&["/l"])));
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
        Path::new("/srv/$ORIGIN"),
        Path::new("/"),
        &mut notes,
    );
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(
        paths_of(&dirs.read),
        [
            PathBuf::from("/srv/$ORIGIN/a"),
            PathBuf::from("/srv/$ORIGINx"),
            PathBuf::from("/b"),
        ]
    );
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
fn only_x86_64_musl_is_resolved() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &canonical(tmp.path());
    let exe = root.join("app/exe");
    touch(&exe);
    let err = |info: ElfInfo| {
        let infos = HashMap::from([(canonical(&exe), info)]);
        resolve_err(&exe, root, &[], &MapSource { infos })
    };
    let shown = canonical(&exe).display().to_string();
    assert_eq!(
        err(elf(&[], &[], &[], Some("/lib/ld-musl-aarch64.so.1"))),
        format!("{shown} uses musl on aarch64. scratchsmith packs x86_64 musl binaries only.")
    );
    assert_eq!(
        err(elf(&[], &[], &[], Some("/lib/libc.musl-x86_64.so.1"))),
        format!(
            "{shown} uses musl through the loader /lib/libc.musl-x86_64.so.1, which \
             does not have the form ld-musl-<arch>.so.1, so the search path file \
             cannot be named."
        )
    );
    let mut arm = elf(&[], &[], &[], Some(LOADER));
    arm.machine = goblin::elf::header::EM_AARCH64;
    assert_eq!(
        err(arm),
        format!(
            "{shown} uses musl on 64-bit AARCH64. scratchsmith packs x86_64 musl binaries only."
        )
    );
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

// A library of another class and one of another machine, each with its arch and what the warning
// says when it loads at start, and when only a plugin needs it.
fn misfits() -> [(ElfInfo, &'static str, &'static str, &'static str); 2] {
    [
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
    format!(
        "`{name}` resolved to {}, {how}, which is a {arch} library. {} is 64-bit X86_64{effect}. \
         Put a 64-bit X86_64 copy {place}.",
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
        let dirs = musl_system_dirs(&root.join("in"), file);
        assert_eq!(dirs, [PathBuf::from("/root-only")], "{how}");
        std::os::unix::fs::symlink("d/etc", root.join("etc")).unwrap();
        let dirs = musl_system_dirs(&root, file);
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
