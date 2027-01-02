//! Real-ELF fixtures compiled at test time. The unit tests in `src/resolver/` drive the
//! search logic through scripted dependency graphs; these confirm the goblin-backed parser
//! and resolver agree with what an actual linker emits (`DT_RPATH` vs `DT_RUNPATH`, `$ORIGIN`,
//! versioned sonames). Skipped when no C compiler is available.

// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping.
#![allow(clippy::disallowed_methods)]

use scratchsmith::pack::PackOptions;
use scratchsmith::resolver::{host_machine, read_elf_info, resolve, Sysroot};
use std::path::{Path, PathBuf};
use std::process::Command;

mod common;
use common::differential::{chroot_available, in_rootfs, text};
use common::{
    big_endian, cc, cc_available, dso_bytes, fake_tools, glibc_fixture, musl_gcc, pack_rootfs,
    skip_optional, skip_required, tool_available, walk_contains, write_program,
};

// Build `dir/<lib>` with `foo()`, and `dir/<app>`, which needs it and exits 0 when `foo()` returns
// 42. `dtags` makes `rpath` an RPATH or a RUNPATH. Returns the app path.
fn foo_app(
    dir: &Path,
    lib: &str,
    soname: Option<&str>,
    app: &str,
    dtags: &str,
    rpath: &str,
) -> PathBuf {
    std::fs::write(dir.join("foo.c"), "int foo(void){return 42;}").unwrap();
    std::fs::write(
        dir.join("main.c"),
        "extern int foo(void); int main(void){return foo()==42?0:1;}",
    )
    .unwrap();
    let p = |path: &Path| path.to_str().unwrap().to_string();
    let (lib, app) = (dir.join(lib), dir.join(app));
    let (lib_dir, lib_name) = (lib.parent().unwrap(), lib.file_name().unwrap());
    std::fs::create_dir_all(lib_dir).unwrap();
    std::fs::create_dir_all(app.parent().unwrap()).unwrap();

    let mut args = vec!["-shared".to_string(), "-fPIC".to_string()];
    args.extend(soname.map(|name| format!("-Wl,-soname,{name}")));
    args.extend(["-o".to_string(), p(&lib), p(&dir.join("foo.c"))]);
    cc(&args);
    // The source must precede the library on the command line. Without a soname, `-l:` makes the
    // linker record the bare file name as NEEDED, where a path would be recorded whole.
    cc(&[
        dtags,
        &format!("-Wl,-rpath,{rpath}"),
        "-o",
        &p(&app),
        &p(&dir.join("main.c")),
        &format!("-L{}", lib_dir.display()),
        &format!("-l:{}", lib_name.to_str().unwrap()),
    ]);
    app
}

// Build libfoo (real file libfoo.so.1.2.3 + soname symlink libfoo.so.1) and an app
// that needs it, linked with the given dtag flag so RPATH or RUNPATH is emitted.
// RPATH is $ORIGIN, so the app finds libfoo beside itself at runtime. Returns the app path.
fn build_fixture(dir: &Path, app_name: &str, dtag_flag: &str) -> PathBuf {
    let soname = "libfoo.so.1";
    let app = foo_app(
        dir,
        "libfoo.so.1.2.3",
        Some(soname),
        app_name,
        dtag_flag,
        "$ORIGIN",
    );
    let soname_link = dir.join(soname);
    if soname_link.symlink_metadata().is_err() {
        std::os::unix::fs::symlink("libfoo.so.1.2.3", &soname_link).unwrap();
    }
    app
}

#[test]
fn rpath_and_runpath_are_read_as_the_linker_emits_them() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();

    let rpath_app = build_fixture(tmp.path(), "app_rpath", "-Wl,--disable-new-dtags");
    let info = read_elf_info(&rpath_app).unwrap();
    assert_eq!(info.rpaths, vec!["$ORIGIN".to_string()]);
    assert!(info.runpaths.is_empty(), "old dtags => RPATH only");

    let runpath_app = build_fixture(tmp.path(), "app_runpath", "-Wl,--enable-new-dtags");
    let info = read_elf_info(&runpath_app).unwrap();
    assert_eq!(info.runpaths, vec!["$ORIGIN".to_string()]);
    assert!(info.rpaths.is_empty(), "new dtags => RUNPATH only");
}

// `compile` builds `dir/app`, which exits with the number that `foo` returns: 1 from `dir/a/libfoo.so`
// and 2 from `dir/b/libfoo.so`. Its search path, in entries with this dtag flag, names both.
fn two_copies(dir: &Path, compile: fn(&[String]), dtag_flag: &str) -> PathBuf {
    let at = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    let args = |list: &[&str]| list.iter().map(ToString::to_string).collect::<Vec<_>>();
    for (name, number) in [("a", 1), ("b", 2)] {
        std::fs::create_dir_all(dir.join(name)).unwrap();
        let source = at(&format!("{name}.c"));
        std::fs::write(&source, format!("int foo(void) {{ return {number}; }}")).unwrap();
        let lib = at(&format!("{name}/libfoo.so"));
        compile(&args(&["-shared", "-fPIC", "-o", &lib, &source]));
    }
    // Three names that PT_INTERP can lead the loader to. The second is not UTF-8.
    let source = format!(
        "int foo(void);\nconst char needed[] = \"@libfoo.so\";\n\
         const char bytes[] = \"@\\377foo.so\";\n\
         const char prefix[] = \"@{}/lib/ld-musl-x86_64.so.1\";\n\
         int main(int c, char **v) {{ return c > 9 ? needed[c] + prefix[c] : foo(); }}",
        dir.display()
    );
    std::fs::write(dir.join("app.c"), source).unwrap();
    let search = "-Wl,-rpath,$ORIGIN/a:$ORIGIN/b";
    let (app, libs) = (at("app"), format!("-L{}", at("a")));
    compile(&args(&[
        &at("app.c"),
        "-o",
        &app,
        &libs,
        "-lfoo",
        dtag_flag,
        search,
    ]));
    dir.join("app")
}

fn number(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..][..8].try_into().unwrap())
}

fn find(bytes: &[u8], text: &[u8]) -> usize {
    let mut windows = bytes.windows(text.len());
    windows.position(|w| w == text).unwrap()
}

// Where the first program header of this type is, in a 64-bit little-endian file.
fn header_at(bytes: &[u8], kind: u32) -> usize {
    let table = usize::try_from(number(bytes, 32)).unwrap();
    (table..)
        .step_by(56)
        .find(|at| bytes[*at..][..4] == kind.to_le_bytes())
        .unwrap()
}

// Where this place of the file is in memory.
fn address_of(bytes: &[u8], at: usize) -> u64 {
    let count = usize::from(u16::from_le_bytes([bytes[56], bytes[57]]));
    let headers = usize::try_from(number(bytes, 32)).unwrap();
    // The place, address and size in the file of each segment.
    let mut segments = (0..count)
        .map(|i| headers + i * 56)
        .filter(|at| bytes[*at..][..4] == 1u32.to_le_bytes())
        .map(|at| [8, 16, 32].map(|field| number(bytes, at + field)));
    let at = at as u64;
    let holder = segments.find(|[offset, _, size]| (*offset..offset + size).contains(&at));
    let [offset, address, _] = holder.unwrap();
    at - offset + address
}

// The second half of the search path `$ORIGIN/a:$ORIGIN/b` of `app` gets an entry of its own, in place
// of DT_DEBUG.
fn split_list(app: &Path, tag: u64) {
    let mut bytes = std::fs::read(app).unwrap();
    let table = usize::try_from(number(&bytes, header_at(&bytes, 2) + 8)).unwrap();
    let entry = |tag: u64| {
        let mut entries = (table..).step_by(16);
        entries.find(|at| number(&bytes, *at) == tag).unwrap()
    };
    let (list, spare) = (entry(tag), entry(21));
    let half = number(&bytes, list + 8) + "$ORIGIN/a:".len() as u64;
    let colon = find(&bytes, b":$ORIGIN/b\0");
    bytes[colon] = 0;
    bytes[spare..][..8].copy_from_slice(&tag.to_le_bytes());
    bytes[spare + 8..][..8].copy_from_slice(&half.to_le_bytes());
    write_program(app, &bytes);
}

// `app` with the address of PT_INTERP at this text of its read-only data.
fn named(app: &Path, text: &[u8]) {
    let mut bytes = std::fs::read(app).unwrap();
    let address = address_of(&bytes, find(&bytes, &[b"@", text, b"\0"].concat()) + 1);
    let interp = header_at(&bytes, 3);
    bytes[interp + 16..][..8].copy_from_slice(&address.to_le_bytes());
    write_program(app, bytes);
}

// The file that the program's `libfoo.so` resolves to, and the status that the program exits with.
fn foo_of(app: &Path) -> (Option<PathBuf>, Option<i32>) {
    let resolution = resolve(app, &Sysroot::new("/")).unwrap();
    let foo = resolution.libs.iter().find(|l| l.soname == "libfoo.so");
    let status = Command::new(app).status().unwrap();
    (foo.map(|foo| foo.path.clone()), status.code())
}

// Of two search path entries in one file, glibc and musl use only the last.
#[test]
fn the_last_of_two_search_path_entries_counts() {
    if !cc_available() || !tool_available("musl-gcc") {
        skip_required("no C compiler or no musl-gcc");
        return;
    }
    for compile in [cc::<String> as fn(&[String]), musl_gcc::<String>] {
        for (flag, tag) in [
            ("-Wl,--disable-new-dtags", 15),
            ("-Wl,--enable-new-dtags", 29),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path().canonicalize().unwrap();
            let app = two_copies(&dir, compile, flag);
            assert_eq!(foo_of(&app), (Some(dir.join("a/libfoo.so")), Some(1)));

            split_list(&app, tag);
            let info = read_elf_info(&app).unwrap();
            let lists = [info.rpaths, info.runpaths].concat();
            assert_eq!(lists, ["$ORIGIN/a", "$ORIGIN/b"]);
            assert_eq!(foo_of(&app), (Some(dir.join("b/libfoo.so")), Some(2)));

            // Only the first list has a copy. glibc finds it through the cache of the image, and
            // musl has no cache.
            std::fs::remove_file(dir.join("b/libfoo.so")).unwrap();
            let (foo, status) = foo_of(&app);
            assert_eq!(status, Some(127));
            let musl = info.interpreter.unwrap().contains("musl");
            assert_eq!(foo, (!musl).then(|| dir.join("a/libfoo.so")));
            let rootfs = dir.join("rootfs");
            let mut pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
            pack.args(["pack", "-n", "-o"]).arg(&rootfs).arg(&app);
            let out = pack.output().unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(i32::from(musl)), "{stderr}");
            if musl {
                continue;
            }
            assert_eq!(stderr.matches("note: ").count(), 1, "{stderr}");
            assert!(stderr.contains("it uses only the last"), "{stderr}");
            if !chroot_available() {
                skip_required("no unprivileged user namespace for `unshare -r chroot`");
                return;
            }
            std::fs::create_dir_all(rootfs.join("proc")).unwrap();
            let status = in_rootfs(&rootfs, &app).status().unwrap();
            assert_eq!(status.code(), Some(1));
        }
    }
}

// `file`, linked with `--audit`, gets this type in place of DT_AUDIT.
fn retag(file: &Path, tag: u64) {
    let mut bytes = std::fs::read(file).unwrap();
    let table = usize::try_from(number(&bytes, header_at(&bytes, 2) + 8)).unwrap();
    let mut entries = (table..).step_by(16);
    let entry = entries.find(|at| number(&bytes, *at) == 0x6fff_fefc);
    bytes[entry.unwrap()..][..8].copy_from_slice(&tag.to_le_bytes());
    write_program(file, &bytes);
}

// `dir/app`, which needs `dir/libfoo.so`, and `dir/libextra.so`, which prints "extra" when it loads.
// `dir/named/app` and `dir/named/libfoo.so` are the same with a `tag` entry that names it.
fn build_with_entry(dir: &Path, compile: fn(&[String]), tag: u64) {
    let extra = "#include <unistd.h>\nunsigned la_version(unsigned v) { return v; }\n\
                 __attribute__((constructor)) static void c(void)\n\
                 { if (write(1, \"extra\", 5) != 5) _exit(9); }";
    let main = "int foo(void); int main(void) { return foo(); }";
    std::fs::create_dir(dir.join("named")).unwrap();
    let at = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    for (name, text) in [
        ("extra.c", extra),
        ("foo.c", "int foo(void) { return 0; }"),
        ("main.c", main),
    ] {
        std::fs::write(at(name), text).unwrap();
    }
    let build = |out: &str, source: &str, more: &[&str]| {
        let mut args = vec!["-o".to_owned(), at(out), at(source)];
        args.extend(more.iter().map(ToString::to_string));
        compile(&args);
    };
    let search = format!("-Wl,--disable-new-dtags,-rpath,{}", dir.display());
    let (folder, entry) = (format!("-L{}", dir.display()), "-Wl,--audit=libextra.so");
    let shared = |name| ["-shared", "-fPIC", name];
    build("libextra.so", "extra.c", &shared("-Wl,-soname,libextra.so"));
    let foo = shared("-Wl,-soname,libfoo.so");
    build("libfoo.so", "foo.c", &foo);
    build("named/libfoo.so", "foo.c", &[&foo[..], &[entry]].concat());
    build("app", "main.c", &[&folder, "-lfoo", &search]);
    build("named/app", "main.c", &[&folder, "-lfoo", &search, entry]);
    retag(&dir.join("named/app"), tag);
    retag(&dir.join("named/libfoo.so"), tag);
}

// The warning for a `kind` entry of the library or the program `from`.
fn entry_warning(from: &str, kind: &str, library: bool) -> String {
    let effect = match (kind, library) {
        ("DT_FILTER", true) => format!(
            "The loader cannot load {from} without that library. If the image needs it, add \
         it with --include"
        ),
        ("DT_FILTER", false) => format!(
            "{from} does not start without that library, and the loader can crash if it \
         finds it. Link the program without the entry"
        ),
        ("DT_AUXILIARY", true) => "The loader loads that library too, if it finds it. If the \
                               image needs it, add it with --include"
            .to_owned(),
        ("DT_AUXILIARY", false) => format!(
            "The loader can crash at the start of {from} if it finds that library. Link the \
         program without the entry"
        ),
        _ => format!(
            "At the start of {from}, the loader of glibc 2.32 or later loads that as an \
         audit module. If it does not find it, it prints an error and goes on. If the \
         image needs it, add it with --include"
        ),
    };
    format!(
        "warning: {from} names `libextra.so` in a {kind} entry, which scratchsmith does not \
     follow. {effect}"
    )
}

// The entries of glibc that load a library beside DT_NEEDED: what the loader does with each one in a
// program and in a library, and what `graph` and `pack` say of it.
#[test]
fn an_entry_that_loads_a_library_gives_a_warning_that_fits_the_loader() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let chroot = chroot_available();
    for (kind, tag, in_library, missing) in [
        ("DT_AUDIT", 0x6fff_fefc_u64, false, 0),
        ("DT_DEPAUDIT", 0x6fff_fefb, false, 0),
        ("DT_FILTER", 0x7fff_ffff, true, 127),
        ("DT_AUXILIARY", 0x7fff_fffd, true, 0),
    ] {
        for library in [false, true] {
            let case = format!("{kind}, library: {library}");
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path().canonicalize().unwrap();
            build_with_entry(&dir, cc, tag);
            let file = if library { "libfoo.so" } else { "app" };
            std::fs::rename(dir.join("named").join(file), dir.join(file)).unwrap();
            let app = dir.join("app");
            let counts = !library || in_library;
            // The status, whether the library loaded, and stderr.
            let run = |command: &mut Command| {
                let out = command.output().unwrap();
                let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
                (out.status.code(), out.stdout.ends_with(b"extra"), stderr)
            };
            // glibc 2.41 crashes if it finds the library, so a run with it shows nothing.
            let crashes = in_library && !library;
            if !crashes {
                let there = run(&mut Command::new(&app));
                assert_eq!((there.0, there.1), (Some(0), counts), "{case}: {there:?}");
            }

            let scratchsmith = |args: &[&str], include: bool| {
                let mut command = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
                command.args(args);
                if include {
                    command.args(["--include", "libextra.so"]);
                }
                let out = command.arg(&app).output().unwrap();
                let stderr = String::from_utf8(out.stderr).unwrap();
                assert_eq!(out.status.code(), Some(0), "{case}: {stderr}");
                let report = String::from_utf8(out.stdout).unwrap();
                assert!(!report.contains(kind), "{case}: {report}");
                let lines = stderr.lines().filter(|line| line.contains("DT_"));
                lines.map(str::to_owned).collect::<Vec<_>>()
            };
            let rootfs = dir.join("rootfs");
            let pack = [
                "pack",
                "-n",
                "--format",
                "json",
                "-o",
                rootfs.to_str().unwrap(),
            ];
            let from = dir.join(file).display().to_string();
            let line = entry_warning(&from, kind, library);
            for include in [true, false] {
                for args in [&["graph", "--format", "json"][..], &pack] {
                    let lines = scratchsmith(args, include);
                    let wanted = crashes || counts && !include;
                    let wanted: Vec<_> = wanted.then(|| line.clone()).into_iter().collect();
                    assert_eq!(lines, wanted, "{case}");
                }
                if chroot && !(crashes && include) {
                    std::fs::create_dir_all(rootfs.join("proc")).unwrap();
                    let (status, loaded, stderr) = run(&mut in_rootfs(&rootfs, &app));
                    let want = if counts && !include { missing } else { 0 };
                    assert_eq!(status, Some(want), "{case}, {include}: {stderr}");
                    assert_eq!(loaded, counts && include, "{case}, {include}: {stderr}");
                }
                std::fs::remove_dir_all(&rootfs).unwrap();
            }

            std::fs::remove_file(dir.join("libextra.so")).unwrap();
            let gone = run(&mut Command::new(&app));
            assert_eq!(
                gone.0,
                Some(if counts { missing } else { 0 }),
                "{case}: {gone:?}"
            );
            let told = gone.2.contains("cannot be loaded as audit interface");
            assert_eq!(told, counts && kind.ends_with("AUDIT"), "{case}: {gone:?}");
        }
    }
    if !chroot {
        skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
}

// An added library is named too. musl reads none of the entries.
#[test]
fn an_entry_that_loads_a_library_warns_for_an_added_library_and_not_for_musl() {
    if !cc_available() || !tool_available("musl-gcc") {
        skip_required("no C compiler or no musl-gcc");
        return;
    }
    for (compile, warned) in [
        (cc::<String> as fn(&[String]), true),
        (musl_gcc::<String>, false),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().canonicalize().unwrap();
        build_with_entry(&dir, compile, 0x7fff_ffff);
        let library = dir.join("named/libfoo.so");
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "-n", "-o"])
            .arg(dir.join("rootfs"))
            .arg("--add-binary")
            .arg(&library)
            .arg(dir.join("app"))
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{stderr}");
        let line = format!("warning: {} names `libextra.so`", library.display());
        assert_eq!(stderr.contains(&line), warned, "{stderr}");
        assert_eq!(stderr.contains("DT_FILTER"), warned, "{stderr}");
        if !warned {
            let out = Command::new(dir.join("named/app")).output().unwrap();
            assert_eq!((out.status.code(), &out.stdout[..]), (Some(0), &b""[..]));
        }
    }
}

// The two rules above and below, for a library that the program opens.
#[test]
fn an_added_library_follows_the_last_list_and_the_loader_name_of_the_program() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let rpath = "-Wl,--disable-new-dtags";
    two_copies(&dir, cc::<String>, rpath);
    let at = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    // The program does not need `libfoo.so` itself, or that copy would count.
    let source = format!(
        "#include <dlfcn.h>\nconst char name[] = \"@libfoo.so\";\n\
         int main(int c, char **v) {{\n\
         void *plugin = dlopen(\"{}\", RTLD_NOW);\n\
         return plugin ? ((int (*)(void))dlsym(plugin, \"plugin\"))() : name[c]; }}",
        at("plugin.so")
    );
    std::fs::write(at("opener.c"), source).unwrap();
    let source =
        "__attribute__((weak)) int foo(void); int plugin(void) { return foo ? foo() : 0; }";
    std::fs::write(at("plugin.c"), source).unwrap();
    let (opener, plugin, libs) = (at("opener"), at("plugin.so"), format!("-L{}", at("a")));
    let search = "-Wl,-rpath,$ORIGIN/a:$ORIGIN/b";
    cc(&["-o", &opener, &at("opener.c"), rpath, search, "-ldl"]);
    let shared = ["-shared", "-fPIC", "-Wl,--no-as-needed", "-o", &plugin];
    cc(&[&shared[..], &[&at("plugin.c"), &libs, "-lfoo"]].concat());

    // The status of the program, with the copies in the image.
    let check = |status: i32, copies: [bool; 2]| {
        let host = Command::new(&opener).status().unwrap();
        assert_eq!(host.code(), Some(status));
        let rootfs = at("rootfs");
        let _ = std::fs::remove_dir_all(&rootfs);
        let mut pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
        pack.args([
            "pack",
            "-n",
            "-o",
            &rootfs,
            "--add-binary",
            &plugin,
            &opener,
        ]);
        let out = pack.output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        let staged = ["a", "b"].map(|name| {
            let copy = at(&format!("{name}/libfoo.so"));
            Path::new(&format!("{rootfs}{copy}")).exists()
        });
        assert_eq!(staged, copies, "{stderr}");
    };
    check(1, [true, false]);
    split_list(Path::new(&opener), 15);
    check(2, [false, true]);
    // The loader stands in for the library.
    named(Path::new(&opener), b"libfoo.so");
    check(0, [false, false]);
}

// The kernel finds the loader by the file offset of PT_INTERP, and the loader reads its own name at the
// address there. It takes a library of that name for itself, and musl's finds its search path file by it.
#[test]
fn the_loader_goes_by_the_name_at_the_address_of_pt_interp() {
    if !cc_available() || !tool_available("musl-gcc") {
        skip_required("no C compiler or no musl-gcc");
        return;
    }
    for compile in [cc::<String> as fn(&[String]), musl_gcc::<String>] {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().canonicalize().unwrap();
        let app = two_copies(&dir, compile, "-Wl,--enable-new-dtags");
        named(&app, b"libfoo.so");
        let info = read_elf_info(&app).unwrap();
        assert_eq!(info.loader_name.as_deref(), Some("libfoo.so".as_ref()));
        // The loader stands in for the library, and has no `foo`.
        let (foo, status) = foo_of(&app);
        assert!(!foo.is_some_and(|foo| foo.starts_with(&dir)));
        assert_eq!(status, Some(127));

        // The name of this library is what a name that is not UTF-8 is often shown as.
        let app = two_copies(&dir, compile, "-Wl,--enable-new-dtags");
        named(&app, b"\xfffoo.so");
        let lossy = "\u{fffd}foo.so";
        let mut bytes = std::fs::read(&app).unwrap();
        let needed = find(&bytes, b"\0libfoo.so\0") + 1;
        bytes[needed..][..9].copy_from_slice(lossy.as_bytes());
        write_program(&app, bytes);
        std::fs::rename(dir.join("a/libfoo.so"), dir.join("a").join(lossy)).unwrap();
        assert_eq!(Command::new(&app).status().unwrap().code(), Some(1));
        let resolution = resolve(&app, &Sysroot::new("/")).unwrap();
        let foo = resolution.libs.iter().find(|lib| lib.soname == lossy);
        assert_eq!(foo.unwrap().path, dir.join("a").join(lossy));
    }

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let app = two_copies(&dir, musl_gcc::<String>, "-Wl,--enable-new-dtags");
    std::fs::create_dir(dir.join("etc")).unwrap();
    let list = dir.join("etc/ld-musl-x86_64.path");
    std::fs::remove_dir_all(dir.join("a")).unwrap();
    std::fs::rename(dir.join("b"), dir.join("c")).unwrap();
    std::fs::write(&list, dir.join("c").to_str().unwrap()).unwrap();
    let name = format!("{}/lib/ld-musl-x86_64.so.1", dir.display());
    named(&app, name.as_bytes());
    assert_eq!(foo_of(&app), (Some(dir.join("c/libfoo.so")), Some(2)));

    // TASK-984. The image has a list for each name.
    let at = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    std::fs::write(at("main.c"), "int main(void) { return 0; }").unwrap();
    musl_gcc(&["-o", &at("main"), &at("main.c")]);
    let rootfs = dir.join("rootfs");
    for [packed, added] in [["main", "app"], ["app", "main"]] {
        let _ = std::fs::remove_dir_all(&rootfs);
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "-n", "-o"])
            .arg(&rootfs)
            .args(["--add-binary", &at(added), &at(packed)])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{stderr}");
        assert!(rootfs.join(list.strip_prefix("/").unwrap()).exists());
        // `main` finds no library with its own.
        assert!(!rootfs.join("etc/ld-musl-x86_64.path").exists());
        if !chroot_available() {
            skip_required("no unprivileged user namespace for `unshare -r chroot`");
            return;
        }
        std::fs::create_dir_all(rootfs.join("proc")).unwrap();
        let status = in_rootfs(&rootfs, &app).output().unwrap().status;
        assert_eq!(status.code(), Some(2));
    }
}

// TASK-984. The loader answers to the name that the program gives it, so no file is missing.
#[test]
fn an_added_program_with_its_own_loader_name_gets_no_warning() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let app = two_copies(&dir, cc::<String>, "-Wl,--enable-new-dtags");
    named(&app, b"libfoo.so");
    let app = app.to_str().unwrap();
    for args in [
        ["/usr/bin/id", "--add-binary", app],
        [app, "--add-binary", "/usr/bin/id"],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "-n", "-o"])
            .arg(dir.join("rootfs"))
            .args(args)
            .output()
            .unwrap();
        let said = [&out.stdout[..], &out.stderr].concat();
        let said = String::from_utf8_lossy(&said);
        assert_eq!(out.status.code(), Some(0), "{said}");
        assert!(!said.contains(" needs `libfoo.so`"), "{said}");
        std::fs::remove_dir_all(dir.join("rootfs")).unwrap();
    }
}

// musl refuses a library with the two symbols of a libc, which it looks up in the hash table. Here only
// the names of two other symbols lead to those texts, so musl loads the library.
#[test]
fn a_library_whose_names_past_the_string_table_look_like_a_libc_loads() {
    if !tool_available("musl-gcc") {
        skip_required("no musl-gcc");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let app = two_copies(&dir, musl_gcc::<String>, "-Wl,--enable-new-dtags");
    let at = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    let source = "int one_symbol = 1, two_symbol = 2;\n\
                  char one_text[] = \"@__libc_start_main\", two_text[] = \"@stdin\";\n\
                  int foo(void) { return 3; }";
    std::fs::write(at("a.c"), source).unwrap();
    let lib = at("a/libfoo.so");
    musl_gcc(&["-shared", "-fPIC", "-o", &lib, &at("a.c")]);
    let mut bytes = std::fs::read(&lib).unwrap();
    let table = usize::try_from(number(&bytes, header_at(&bytes, 2) + 8)).unwrap();
    let mut entries = (table..).step_by(16);
    let strings = entries.find(|at| number(&bytes, *at) == 5).unwrap(); // DT_STRTAB
    let strings = number(&bytes, strings + 8);
    let mut entries = (table..).step_by(16);
    let symbols = entries.find(|at| number(&bytes, *at) == 6).unwrap(); // DT_SYMTAB
    let symbols = usize::try_from(number(&bytes, symbols + 8)).unwrap();
    for (symbol, text) in [
        (&b"\0one_symbol\0"[..], &b"@__libc_start_main\0"[..]),
        (b"\0two_symbol\0", b"@stdin\0"),
    ] {
        // The string table is in the first segment, where the address is the offset.
        let old = u32::try_from(find(&bytes, symbol) as u64 + 1 - strings).unwrap();
        let mut entries = (symbols..).step_by(24);
        let entry = entries.find(|at| bytes[*at..][..4] == old.to_le_bytes());
        let new = address_of(&bytes, find(&bytes, text) + 1) - strings;
        let new = u32::try_from(new).unwrap().to_le_bytes();
        bytes[entry.unwrap()..][..4].copy_from_slice(&new);
    }
    let elf = scratchsmith::elf::Elf::parse(&bytes).unwrap();
    for name in [&b"__libc_start_main"[..], b"stdin"] {
        assert!(elf.symbols().any(|(_, found)| found == name));
    }
    std::fs::write(&lib, &bytes).unwrap();
    assert_eq!(foo_of(&app), (Some(dir.join("a/libfoo.so")), Some(3)));
}

#[test]
fn resolves_a_real_binary_via_origin_rpath_and_versioned_soname() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let app = build_fixture(tmp.path(), "app", "-Wl,--disable-new-dtags");

    // Resolve against the host so libc/loader are found; libfoo comes via $ORIGIN.
    let res = resolve(&app, &Sysroot::new("/")).unwrap();

    let foo = res
        .libs
        .iter()
        .find(|l| l.soname == "libfoo.so.1")
        .expect("libfoo.so.1 should resolve via $ORIGIN RPATH");
    assert!(
        foo.path.ends_with("libfoo.so.1.2.3"),
        "soname symlink should follow to the real versioned file, got {:?}",
        foo.path
    );
    assert!(
        res.libs.iter().any(|l| l.soname.contains("libc")),
        "libc should resolve from the host default paths"
    );
    assert!(
        res.missing.is_empty(),
        "unexpected missing: {:?}",
        res.missing
    );
}

// Build `dir/musl_app`, a dynamic musl program that prints 42 from `dir/libfoo.so.1`, which
// it finds through an `$ORIGIN` RUNPATH.
fn build_musl_app(dir: &Path) -> PathBuf {
    std::fs::write(dir.join("foo.c"), "int foo(void){return 42;}").unwrap();
    std::fs::write(
        dir.join("main.c"),
        "#include <stdio.h>\nextern int foo(void);\n\
         int main(void){printf(\"%d\\n\", foo());return foo()==42?0:1;}",
    )
    .unwrap();
    let lib = dir.join("libfoo.so.1");
    musl_gcc(&[
        "-shared",
        "-fPIC",
        "-Wl,-soname,libfoo.so.1",
        "-o",
        lib.to_str().unwrap(),
        dir.join("foo.c").to_str().unwrap(),
    ]);
    let app = dir.join("musl_app");
    musl_gcc(&[
        "-Wl,--enable-new-dtags",
        "-Wl,-rpath,$ORIGIN",
        dir.join("main.c").to_str().unwrap(),
        "-L",
        dir.to_str().unwrap(),
        "-l:libfoo.so.1",
        "-o",
        app.to_str().unwrap(),
    ]);
    app
}

// `app`, which exits 7, with these bytes in place of its loader path.
fn with_loader_path(app: &Path, compile: fn(&[String]), raw: &[u8]) {
    let source = app.with_extension("c");
    std::fs::write(&source, "int main(void) { return 7; }").unwrap();
    let room = format!("/{}", "x".repeat(raw.len() - 2));
    let [app_name, source] = [app, &source].map(|path| path.to_str().unwrap().to_owned());
    compile(&[
        format!("-Wl,--dynamic-linker={room}"),
        "-o".into(),
        app_name,
        source,
    ]);
    let mut bytes = std::fs::read(app).unwrap();
    let at = usize::try_from(number(&bytes, header_at(&bytes, 3) + 8)).unwrap();
    assert_eq!(&bytes[at..][..raw.len()], [room.as_bytes(), b"\0"].concat());
    bytes[at..][..raw.len()].copy_from_slice(raw);
    write_program(app, bytes);
}

fn json_of(command: &str, app: &Path) -> serde_json::Value {
    let mut run = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
    let out = run.args([command, "--format", "json"]).arg(app).output();
    let out = out.unwrap();
    assert_eq!(out.status.code(), Some(0), "{command}: {out:?}");
    serde_json::from_slice(&out.stdout).unwrap()
}

// `app` packs, alone and beside `other`, and starts in the image. Each command names the loader and libc.
fn check_loader(app: &Path, other: &Path, loader: &str, libc: &str) {
    assert_eq!(Command::new(app).status().unwrap().code(), Some(7));
    let graph = json_of("graph", app);
    assert_eq!(
        (&graph["interpreter"], &graph["libc"]),
        (&loader.into(), &libc.into())
    );
    let lint = json_of("lint", app);
    assert_eq!(lint["libc"], libc);
    assert_eq!(lint["fortify_detectable"], libc == "glibc");
    let rootfs = app.with_extension("rootfs");
    let add = |added: &Path| format!("--add-binary={}", added.display());
    for args in [
        vec![app.as_os_str().to_owned()],
        vec![add(app).into(), other.into()],
        vec![add(other).into(), app.into()],
    ] {
        let _ = std::fs::remove_dir_all(&rootfs);
        let args: Vec<_> = args.iter().map(AsRef::as_ref).collect();
        let report = pack_rootfs(&rootfs, &args).unwrap();
        assert_eq!(report["interpreter"], loader, "{args:?}");
        assert_eq!(report["libc"], libc, "{args:?}");
        if !chroot_available() {
            skip_required("no unprivileged user namespace for `unshare -r chroot`");
            return;
        }
        std::fs::create_dir_all(rootfs.join("proc")).unwrap();
        let status = in_rootfs(&rootfs, app).output().unwrap().status;
        assert_eq!(status.code(), Some(7), "{args:?}");
    }
}

// TASK-1093. The kernel opens the loader path up to its first NUL, whatever fills the rest of the entry.
#[test]
fn a_program_with_a_padded_loader_path_packs_and_starts() {
    let Some((_, glibc)) = glibc_fixture().filter(|_| cc_available()) else {
        skip_required("no C compiler, or no glibc host");
        return;
    };
    if !tool_available("musl-gcc") {
        skip_required("no musl-gcc");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let compilers = [cc::<String> as fn(&[String]), musl_gcc::<String>];
    let loaders = [&*glibc, "/lib/ld-musl-x86_64.so.1"];
    for ((compile, loader), libc) in compilers.into_iter().zip(loaders).zip(["glibc", "musl"]) {
        let (app, other) = (dir.join(libc), dir.join(format!("{libc}-other")));
        with_loader_path(&other, compile, format!("{loader}\0").as_bytes());
        for rest in [&b"\0\0\0\0"[..], b"ld-musl-\0", b"\xff\0"] {
            let raw = [loader.as_bytes(), b"\0", rest].concat();
            with_loader_path(&app, compile, &raw);
            check_loader(&app, &other, loader, libc);
        }
    }
}

// TASK-1093. The folder of a loader does not tell its libc.
#[test]
fn a_glibc_loader_in_a_folder_named_for_musl_is_glibc() {
    let Some((_, glibc)) = glibc_fixture().filter(|_| cc_available()) else {
        skip_required("no C compiler, or no glibc host");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap().join("ld-musl-tools");
    std::fs::create_dir(&dir).unwrap();
    let loader = dir.join(Path::new(&glibc).file_name().unwrap());
    std::fs::copy(&glibc, &loader).unwrap();
    let loader = loader.to_str().unwrap();
    let (app, other) = (dir.join("app"), dir.join("other"));
    for app in [&app, &other] {
        with_loader_path(app, cc::<String>, format!("{loader}\0").as_bytes());
    }
    check_loader(&app, &other, loader, "glibc");
}

// The kernel starts no program whose loader path has no NUL at its end. What 2.8.0 makes of one stays.
#[test]
fn a_loader_path_with_no_nul_at_its_end_reads_as_before() {
    let Some((_, glibc)) = glibc_fixture().filter(|_| cc_available()) else {
        skip_required("no C compiler, or no glibc host");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().canonicalize().unwrap().join("app");
    let rootfs = app.with_extension("rootfs");
    let short = &glibc[..glibc.len() - 1];
    let missing = |name: &str| Some(format!("cannot pack: unresolved dependencies: \"{name}\""));
    for (raw, error) in [
        (format!("{glibc}x"), None),
        (glibc.clone(), missing(short)),
        (format!("{glibc}\0\0x"), missing(&format!("{glibc}\\0\\0"))),
    ] {
        with_loader_path(&app, cc::<String>, raw.as_bytes());
        assert!(Command::new(&app).status().is_err(), "{raw:?}");
        let _ = std::fs::remove_dir_all(&rootfs);
        let pack = pack_rootfs(&rootfs, &[app.as_ref()]);
        let code = i32::from(error.is_some());
        assert_eq!(pack.err(), error, "{raw:?}");
        let mut graph = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
        let graph = graph.arg("graph").arg(&app).output().unwrap();
        assert_eq!(graph.status.code(), Some(code), "{raw:?}");
        assert_eq!(json_of("lint", &app)["libc"], "glibc", "{raw:?}");
    }

    // There, the folder of the loader still tells its libc.
    let dir = tmp.path().canonicalize().unwrap().join("ld-musl-tools");
    std::fs::create_dir(&dir).unwrap();
    let loader = dir.join("ld.so");
    std::fs::copy(&glibc, &loader).unwrap();
    with_loader_path(
        &app,
        cc::<String>,
        format!("{}x", loader.display()).as_bytes(),
    );
    let _ = std::fs::remove_dir_all(&rootfs);
    let error = pack_rootfs(&rootfs, &[app.as_ref()]).unwrap_err();
    assert!(error.contains("uses musl through the loader"), "{error}");
    let lint = json_of("lint", &app);
    assert_eq!(lint["libc"], "musl");
    assert_eq!(lint["fortify_detectable"], false);
}

// Nor one whose path is too long or ends like a folder. The walk of a root finds a file for each.
#[test]
fn a_loader_path_that_the_kernel_does_not_open_fails_as_before() {
    let Some((bin, glibc)) = glibc_fixture().filter(|_| cc_available()) else {
        skip_required("no C compiler, or no glibc host");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let root = base.join("root");
    pack_rootfs(&root, &[bin.as_ref()]).unwrap(); // has the loader and libc
    let folder = root.join("opt/ld-musl-tools");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::copy(&glibc, folder.join("ld.so")).unwrap();
    let (app, rootfs) = (base.join("app"), base.join("rootfs"));
    let sysroot = format!("--sysroot={}", root.display());
    let long = |size: usize| format!("/opt/ld-musl-tools/{}ld.so\0", "./".repeat((size - 25) / 2));
    assert_eq!([long(4095).len(), long(4097).len()], [4095, 4097]);
    for (raw, packs) in [
        ("/opt/ld-musl-tools/ld.so\0".into(), true),
        (long(4095), true),
        (long(4097), false),
        ("/opt/ld-musl-tools/ld.so/\0".into(), false),
        ("/opt/ld-musl-tools/ld.so/.\0".into(), false),
        (format!("{glibc}\0\0\0"), true),
        (format!("{glibc}/\0\0\0"), false),
        (format!("{glibc}/.\0\0\0"), false),
    ] {
        with_loader_path(&app, cc::<String>, raw.as_bytes());
        let shown = &raw[..raw.len().min(40)];
        let _ = std::fs::remove_dir_all(&rootfs);
        let pack = pack_rootfs(&rootfs, &[sysroot.as_ref(), app.as_ref()]);
        assert_eq!(pack.is_ok(), packs, "{shown:?}: {pack:?}");
        let mut graph = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
        let graph = graph.args(["graph", &sysroot]).arg(&app).output().unwrap();
        assert_eq!(graph.status.success(), packs, "{shown:?}: {graph:?}");
        if packs && chroot_available() {
            std::fs::create_dir_all(rootfs.join("proc")).unwrap();
            let status = in_rootfs(&rootfs, &app).output().unwrap().status;
            assert_eq!(status.code(), Some(7), "{shown:?}");
        }
    }
}

// The lines about a loader path of `graph` or `pack`, on standard error and in the JSON report.
fn loader_lines(args: &[&std::ffi::OsStr]) -> (Vec<String>, Vec<String>) {
    let mut run = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
    let out = run.args(args).args(["--format", "json"]).output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{args:?}: {out:?}");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let listed = report["warnings"].as_array().unwrap().iter();
    let listed = listed.map(|line| format!("warning: {}", line.as_str().unwrap()));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let is_about = |line: &String| line.contains("loader path");
    (
        stderr.lines().map(str::to_owned).filter(is_about).collect(),
        listed.filter(is_about).collect(),
    )
}

// `app` exits 7 in the image if it `starts` by itself, and if `loader` starts it.
fn check_starts(rootfs: &Path, app: &Path, starts: bool, loader: Option<&str>, case: &str) {
    if !chroot_available() {
        skip_required("no unprivileged user namespace for `unshare -r chroot`");
        return;
    }
    std::fs::create_dir_all(rootfs.join("proc")).unwrap();
    let code = |run: &mut Command| run.status().unwrap().code();
    let alone = code(&mut in_rootfs(rootfs, app));
    assert_eq!(alone == Some(7), starts, "{case:?}: {alone:?}");
    if let Some(loader) = loader {
        let through = code(in_rootfs(rootfs, loader.as_ref()).arg(app));
        assert_eq!(through, Some(7), "{case:?}");
    }
}

const NAMES_A_LOADER: &str =
    "leads to a file that names a loader itself, as a program does, so that is probably no loader";

// A linker gives this loader a PT_INTERP, which the kernel ignores. So the warning is only a doubt.
#[test]
fn a_custom_loader_that_names_a_loader_works() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let [source, loader, app, rootfs] =
        ["ld.c", "ld.so", "app", "rootfs"].map(|name| base.join(name));
    let code = "void _start(void) {\n\
                #ifdef __x86_64__\n\
                __asm__ volatile(\"syscall\" :: \"a\"(231), \"D\"(7));\n\
                #else\n\
                register long call __asm__(\"x8\") = 94, code __asm__(\"x0\") = 7;\n\
                __asm__ volatile(\"svc 0\" :: \"r\"(call), \"r\"(code));\n\
                #endif\n\
                for (;;); }";
    std::fs::write(&source, code).unwrap();
    let flags = ["-nostdlib", "-pie", "-fPIE", "-o"].map(std::ffi::OsStr::new);
    cc(&[&flags[..], &[loader.as_ref(), source.as_ref()]].concat());
    with_loader_path(
        &app,
        cc::<String>,
        format!("{}\0", loader.display()).as_bytes(),
    );
    let args = ["pack", "-n", "--packages=none", "-o"].map(std::ffi::OsStr::new);
    let lines = loader_lines(&[&args[..], &[rootfs.as_ref(), app.as_ref()]].concat()).0;
    let (shown, loader) = (app.display(), loader.display());
    let want = format!(
        "warning: {shown} may not start: its loader path `{loader}` {NAMES_A_LOADER}. Link it with the \
         absolute path of its loader"
    );
    assert_eq!(lines, [want]);
    check_starts(&rootfs, &app, true, None, "custom");
}

// TASK-1094. The kernel does not start such a program, and an image that starts the loader itself works.
#[test]
fn a_loader_path_that_the_kernel_cannot_use_warns() {
    let Some((bin, glibc)) = glibc_fixture().filter(|_| cc_available()) else {
        skip_required("no C compiler, or no glibc host");
        return;
    };
    if !tool_available("musl-gcc") {
        skip_required("no musl-gcc");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let root = base.join("root");
    pack_rootfs(&root, &[bin.as_ref()]).unwrap(); // has the loader and libc
    std::os::unix::fs::symlink(&glibc, root.join("link.so")).unwrap();
    let (app, good, rootfs) = (base.join("app"), base.join("good"), base.join("rootfs"));
    let [host, in_root] = ["/", root.to_str().unwrap()].map(|dir| format!("--sysroot={dir}"));
    let musl = "/lib/ld-musl-x86_64.so.1";
    let shown = app.display();
    let refused =
        "has a loader path (PT_INTERP) with no NUL at its end, so the kernel refuses to start it";
    let unread =
        "has a relative loader path (PT_INTERP) with bytes that are not UTF-8. Scratchsmith does \
                  not read it, and the kernel cannot start the file if the image lacks that loader";
    let slash = |end: &str| {
        format!(
            "has the loader path `{glibc}{end}`, which ends in `{end}`, so the kernel cannot open it and \
             cannot start the file"
        )
    };
    let link = "Link it with the absolute path of its loader";
    let old = format!("This is deprecated, and 3.0 will refuse such a program. {link}");
    let doubtful = format!("may not start: its loader path `{bin}` {NAMES_A_LOADER}. {link}");
    // The loader, what follows it in the entry, and what is wrong. The image has the loader if `has`.
    for (sysroot, loader, rest, why, has) in [
        (&host, &*glibc, &b"\0"[..], String::new(), true),
        (&in_root, "/link.so", b"\0", String::new(), true),
        (&host, &glibc, b"x", refused.into(), true),
        (&host, musl, b"x", refused.into(), true),
        (&in_root, &glibc, b"/x", refused.into(), true),
        (&host, "/lib", b"\xff.sox", refused.into(), false),
        (&host, "lib", b"\xff.so\0", unread.into(), false),
        (&host, &glibc[1..], b"\0\xff\0", unread.into(), false),
        (&in_root, &glibc, b"/\0", slash("/"), true),
        (&in_root, &glibc, b"/.\0", slash("/."), true),
        (&host, bin, b"\0", doubtful.clone(), false),
    ] {
        let raw = [loader.as_bytes(), rest].concat();
        let case = String::from_utf8_lossy(&raw).into_owned();
        let compile = if loader == musl {
            musl_gcc::<String>
        } else {
            cc::<String>
        };
        with_loader_path(&app, compile, &raw);
        // A plain warning is only in the report of `graph`.
        let plain = why == doubtful;
        let want = match (&*why, plain) {
            ("", _) => vec![],
            (_, true) => vec![format!("warning: {shown} {why}")],
            _ => vec![format!("warning: {shown} {why}. {old}")],
        };
        let args: [&std::ffi::OsStr; 3] = ["graph".as_ref(), sysroot.as_ref(), app.as_ref()];
        let on_stderr = if plain { vec![] } else { want.clone() };
        assert_eq!(loader_lines(&args), (on_stderr, want.clone()), "{case:?}");

        let _ = std::fs::remove_dir_all(&rootfs);
        let pack: Vec<&std::ffi::OsStr> = ["pack", "-n", "--packages=none", sysroot, "-o"]
            .map(AsRef::as_ref)
            .into_iter()
            .chain([rootfs.as_ref()])
            .collect();
        let alone = [&pack[..], &[app.as_ref()]].concat();
        assert_eq!(loader_lines(&alone).0, want, "{case:?}");
        let real = if loader == musl { musl } else { &glibc };
        check_starts(&rootfs, &app, why.is_empty(), has.then_some(real), &case);

        // The same file beside a program of the same loader, so that one has the slash too.
        if why.is_empty() || plain {
            continue;
        }
        let end = match rest {
            b"/\0" | b"/x" => "/",
            b"/.\0" => "/.",
            _ => "",
        };
        with_loader_path(&good, compile, [real, end, "\0"].concat().as_bytes());
        let mut want = vec![format!("warning: --add-binary {shown} {why}. {link}")];
        if !end.is_empty() {
            let why = slash(end);
            want.insert(0, format!("warning: {} {why}. {old}", good.display()));
        }
        let _ = std::fs::remove_dir_all(&rootfs);
        let add = format!("--add-binary={shown}:{shown}");
        let both = [&pack[..], &[add.as_ref(), good.as_ref()]].concat();
        assert_eq!(loader_lines(&both).0, want, "{case:?}");
        assert!(rootfs.join(app.strip_prefix("/").unwrap()).exists());
    }
}

// A dynamic musl program and its library, linked with an `$ORIGIN` RUNPATH, pack into a rootfs
// that runs with no NSS files and no ld.so.cache (plan 025, AC 1 and AC 2 without Docker).
#[test]
fn a_musl_program_packs_and_runs() {
    if !tool_available("musl-gcc") {
        skip_required("no musl-gcc");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let app = build_musl_app(&dir);
    let info = read_elf_info(&app).unwrap();
    assert!(info.is_musl(), "not a musl program: {:?}", info.interpreter);

    let rootfs = dir.join("rootfs");
    let report = pack_rootfs(&rootfs, &[app.as_ref()]).expect("a musl program packs");
    assert_eq!(report["libc"], "musl");

    // musl has no NSS and no cache: passwd and group only, and the loader as a real file at
    // its PT_INTERP path.
    let interp = info.interpreter.as_deref().unwrap();
    let loader = rootfs.join(interp.trim_start_matches('/'));
    assert!(
        loader.symlink_metadata().unwrap().file_type().is_file(),
        "the loader at {} is not a real file",
        loader.display()
    );
    for absent in ["etc/nsswitch.conf", "etc/ld.so.cache", "etc/ld.so.conf"] {
        assert!(!rootfs.join(absent).exists(), "{absent} was staged");
    }
    for present in ["etc/passwd", "etc/group"] {
        assert!(rootfs.join(present).is_file(), "{present} is missing");
    }

    if !chroot_available() {
        skip_required("no unprivileged user namespace for `unshare -r chroot`");
        return;
    }
    // A container engine mounts /proc over the image; the rootfs only needs the mount point.
    std::fs::create_dir_all(rootfs.join("proc")).unwrap();
    let out = in_rootfs(&rootfs, &app).output().expect("run unshare");
    assert!(
        out.status.success(),
        "the packed musl program failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "42\n");
}

#[test]
fn dlopen_use_is_detected() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    // A dlopen user imports the symbol; a plain binary does not.
    std::fs::write(
        tmp.path().join("dl.c"),
        "#include <dlfcn.h>\nint main(void){return dlopen(\"x\",2)?0:0;}",
    )
    .unwrap();
    let dl = tmp.path().join("dluser");
    cc(&[
        tmp.path().join("dl.c").to_str().unwrap(),
        "-o",
        dl.to_str().unwrap(),
        "-ldl",
    ]);
    assert!(
        read_elf_info(&dl).unwrap().uses_dlopen,
        "dlopen user should be flagged"
    );

    let plain = build_fixture(tmp.path(), "plain", "-Wl,--disable-new-dtags");
    assert!(
        !read_elf_info(&plain).unwrap().uses_dlopen,
        "plain binary is not a dlopen user"
    );
}

#[test]
fn pack_warns_about_dlopen_and_include_stages_extra_libs() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("dl.c"),
        "#include <dlfcn.h>\nint main(void){return dlopen(\"x\",2)?0:0;}",
    )
    .unwrap();
    // The extra library is built here, found through the RUNPATH, so no host library is needed.
    std::fs::write(tmp.path().join("extra.c"), "int extra(void){return 0;}").unwrap();
    cc(&[
        "-shared",
        "-fPIC",
        "-Wl,-soname,libextra.so.1",
        "-o",
        tmp.path().join("libextra.so.1").to_str().unwrap(),
        tmp.path().join("extra.c").to_str().unwrap(),
    ]);
    let dl = tmp.path().join("dluser");
    cc(&[
        tmp.path().join("dl.c").to_str().unwrap(),
        "-o",
        dl.to_str().unwrap(),
        "-ldl",
        "-Wl,--enable-new-dtags",
        &format!("-Wl,-rpath,{}", tmp.path().display()),
    ]);

    // The report warns about dlopen, and --include force-stages an extra library.
    let out = tmp.path().join("rootfs");
    let opts = PackOptions {
        includes: vec!["libextra.so.1".to_string()],
        ..Default::default()
    };
    let report = scratchsmith::pack::stage_only(&dl, &out, &opts).expect("stage dlopen user");
    assert!(
        report.warnings.iter().any(|w| w.contains("dlopen")),
        "expected a dlopen warning, got {:?}",
        report.warnings
    );
    assert!(
        walk_contains(&out, "libextra.so.1"),
        "--include libextra.so.1 should be staged"
    );
}

// TASK-672. A relative `--include` path starts at the binary's directory, so its link does too:
// beside the library it would be `plugins/plugins/libplugin.so.1`, a directory that is not there.
#[test]
fn an_include_path_with_a_directory_loads_in_the_image() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();
    for sub in ["real", "plugins"] {
        std::fs::create_dir(dir.join(sub)).unwrap();
    }
    std::os::unix::fs::symlink("plugins", dir.join("linkdir")).unwrap();
    std::fs::write(dir.join("plug.c"), "int plug(void){return 42;}").unwrap();
    // The program opens its one argument.
    std::fs::write(
        dir.join("main.c"),
        "#include <dlfcn.h>\n#include <stdio.h>\n\
         int main(int argc,char**argv){void*h=dlopen(argv[argc-1],RTLD_NOW);\
         if(!h){fprintf(stderr,\"%s\\n\",dlerror());return 2;}\
         return ((int(*)(void))dlsym(h,\"plug\"))()==42?0:1;}",
    )
    .unwrap();
    for lib in ["plugins/libplugin.so.1.2", "real/libother.so.1.0"] {
        cc(&["-shared", "-fPIC", "-o", &p(lib), &p("plug.c")]);
    }
    std::os::unix::fs::symlink("libplugin.so.1.2", dir.join("plugins/libplugin.so.1")).unwrap();
    std::os::unix::fs::symlink("../real/libother.so.1.0", dir.join("plugins/libother.so")).unwrap();
    cc(&["-o", &p("app"), &p("main.c"), "-ldl"]);

    let runs = chroot_available();
    for (i, include) in [
        "plugins/libplugin.so.1",
        "./plugins/libplugin.so.1.2",
        "plugins/libother.so",
        "linkdir/libplugin.so.1",
        "real/../plugins/libplugin.so.1",
    ]
    .into_iter()
    .enumerate()
    {
        let config = p(&format!("config{i}.toml"));
        std::fs::write(&config, format!("include = [\"{include}\"]\n")).unwrap();
        for (how, args) in [
            ("cli", ["--include", include]),
            ("config", ["--config", &config]),
        ] {
            let rootfs = dir.join(format!("rootfs-{how}{i}"));
            let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
                .args(["pack", "-n", "-o", rootfs.to_str().unwrap()])
                .args(args)
                .arg(dir.join("app"))
                .output()
                .expect("run scratchsmith");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{how} {include}: {stderr}");
            if !runs {
                continue;
            }
            std::fs::create_dir_all(rootfs.join("proc")).unwrap();
            let out = in_rootfs(&rootfs, &dir.join("app"))
                .arg(dir.join(include))
                .output()
                .expect("run unshare");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{how} {include}: {stderr}");
        }
    }
    if !runs {
        skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
}

// The loader opens a DT_NEEDED name with a directory in it from the working directory, so the
// image starts only with the right one.
#[test]
fn a_needed_relative_path_warns_unless_the_workdir_has_it() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let run = |cmd: &mut Command| {
        let out = cmd.current_dir(&dir).output().expect("run");
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{stderr}");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    std::fs::create_dir(dir.join("lib")).unwrap();
    std::fs::write(dir.join("foo.c"), "int foo(void){return 0;}").unwrap();
    std::fs::write(
        dir.join("main.c"),
        "int foo(void);int main(void){return foo();}",
    )
    .unwrap();
    std::fs::write(dir.join("plain.c"), "int main(void){return 0;}").unwrap();
    // With no DT_SONAME, the linker records the path as it was given.
    run(Command::new("cc").args(["-shared", "-fPIC", "-o", "lib/libfoo.so", "foo.c"]));
    run(Command::new("cc").args(["-o", "app", "main.c", "lib/libfoo.so"]));

    let here = dir.to_str().unwrap();
    let copy = format!("{here}/lib/libfoo.so:/lib/libfoo.so");
    let want = format!(
        "{here}/app needs `lib/libfoo.so`, a path that the loader opens from the working \
         directory, and the image has no such file under /. Set --workdir {here}"
    );
    for (args, warns) in [
        (vec![], true),
        // The program needs the path whatever `--include` says of it.
        (vec!["--include", "lib/libfoo.so"], true),
        (vec!["--workdir", here], false),
        (vec!["--add-file", &copy], false),
    ] {
        let report = run(Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--format", "json", "--oci-archive", "app.tar"])
            .args(&args)
            .arg("app"));
        let report: serde_json::Value = serde_json::from_str(&report).unwrap();
        let warnings = report["warnings"].as_array().unwrap();
        let shown = warnings.iter().filter(|w| **w == want.as_str()).count();
        assert_eq!(shown, usize::from(warns), "{args:?}: {warnings:?}");
    }
    // An `--include` path alone says nothing of how the program opens it.
    run(Command::new("cc").args(["-o", "plain", "plain.c"]));
    let report = run(Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--oci-archive", "app.tar"])
        .args(["--include", "lib/libfoo.so", "plain"]));
    assert!(!report.contains("working directory"), "{report}");
}

// TASK-678. glibc expands `$ORIGIN` in a DT_NEEDED name, so the loader opens the library beside
// the program from any working directory. The library keeps the DT_SONAME the name came from.
#[test]
fn a_needed_origin_path_opens_in_the_image() {
    if !chroot_available() {
        skip_required("no unprivileged user namespace for `unshare -r chroot`");
        return;
    }
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let run = |cmd: &mut Command| {
        let out = cmd.current_dir(&dir).output().expect("run");
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{stderr}");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    std::fs::write(dir.join("foo.c"), "int foo(void){return 0;}").unwrap();
    std::fs::write(
        dir.join("main.c"),
        "int foo(void);int main(void){return foo();}",
    )
    .unwrap();
    let soname = "-Wl,-soname,$ORIGIN/libfoo.so";
    run(Command::new("cc").args(["-shared", "-fPIC", soname, "-o", "libfoo.so", "foo.c"]));
    run(Command::new("cc").args(["-o", "app", "main.c", "libfoo.so"]));

    let scratchsmith = || Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
    run(scratchsmith().args(["pack", "-n", "-o", "rootfs", "app"]));
    std::fs::create_dir_all(dir.join("rootfs/proc")).unwrap();
    run(&mut in_rootfs(&dir.join("rootfs"), &dir.join("app")));
    // The loader does not read it from the working directory, so no --workdir is asked for.
    let report = run(scratchsmith().args(["pack", "--oci-archive", "app.tar", "app"]));
    assert!(!report.contains("working directory"), "{report}");
    let graph = run(scratchsmith().args(["graph", "app"]));
    assert!(!graph.contains("warning"), "{graph}");
}

// A `PATH` with a container engine, made in `dir`, that starts anything.
fn path_with_an_engine_that_starts_anything(dir: &Path) -> String {
    let bin = dir.join("bin");
    let engine = bin.join("docker");
    std::fs::create_dir(&bin).unwrap();
    write_program(&engine, "#!/bin/sh\n[ \"$1\" != load ] || cat >/dev/null\n");
    format!("{}:{}", bin.display(), std::env::var("PATH").unwrap())
}

// TASK-678. The resolver takes a file in a directory that is itself named `$ORIGIN`, which glibc
// never opens. So the pack says that the program will not start, unless the image has the file the
// loader does open.
#[test]
fn a_needed_origin_path_found_as_written_warns_unless_the_image_has_it() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let run = |cmd: &mut Command| {
        let out = cmd.current_dir(&dir).output().expect("run");
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{stderr}");
        (String::from_utf8_lossy(&out.stdout).into_owned(), stderr)
    };
    std::fs::create_dir(dir.join("$ORIGIN")).unwrap();
    std::fs::write(dir.join("foo.c"), "int foo(void){return 0;}").unwrap();
    std::fs::write(
        dir.join("main.c"),
        "int foo(void);int main(void){return foo();}",
    )
    .unwrap();
    let written = "$ORIGIN/libfoo.so";
    run(Command::new("cc").args(["-shared", "-fPIC", "-o", written, "foo.c"]));
    run(Command::new("cc").args(["-o", "app", "main.c", written]));
    let path = path_with_an_engine_that_starts_anything(&dir);

    let here = dir.to_str().unwrap();
    let copy = format!("{here}/{written}:{here}/libfoo.so");
    let want = format!(
        "{here}/app needs `$ORIGIN/libfoo.so`, which the loader opens as \"{here}/libfoo.so\", and \
         the image has no such file, so it will not start. Add the library with --add-file \
         SRC:DST, where DST is that path"
    );
    let deprecated = "a file will not start is deprecated, and 3.0 will fail the pack";
    let archive = ["--oci-archive", "app.tar"];
    for (sink, smokes) in [
        (&archive[..], false),
        (&["-n", "-o", "rootfs"], false),
        (&["--smoke"], true),
    ] {
        for (args, warns) in [
            (vec![], true),
            // The loader does not read it from the working directory.
            (vec!["--workdir", here], true),
            (vec!["--add-file", &copy], false),
        ] {
            let _ = std::fs::remove_dir_all(dir.join("rootfs"));
            let (report, stderr) = run(Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
                .env("PATH", &path)
                .args(["pack", "--format", "json"])
                .args(sink)
                .args(&args)
                .arg("app"));
            let report: serde_json::Value = serde_json::from_str(&report).unwrap();
            let warnings = report["warnings"].as_array().unwrap();
            let shown = warnings.iter().filter(|w| **w == want.as_str()).count();
            assert_eq!(shown, usize::from(warns), "{sink:?} {args:?}: {warnings:?}");
            let workdir = |w: &serde_json::Value| w.to_string().contains("working directory");
            assert!(!warnings.iter().any(workdir), "{warnings:?}");
            assert_eq!(stderr.contains(deprecated), warns && smokes, "{stderr}");
        }
    }
    // TASK-741. The graph lists the file found as written, so it says what the loader opens.
    let graph = |format: &str| {
        run(Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["graph", "--format", format, "app"]))
        .0
    };
    let want_graph = format!(
        "{here}/app needs `$ORIGIN/libfoo.so`, which the loader in the image opens as \
         \"{here}/libfoo.so\". The graph shows {here}/$ORIGIN/libfoo.so, found at the name as \
         written"
    );
    let report: serde_json::Value = serde_json::from_str(&graph("json")).unwrap();
    assert_eq!(report["warnings"], serde_json::json!([want_graph]));
    let text = graph("text");
    assert!(
        text.ends_with(&format!("\nwarning: {want_graph}\n")),
        "{text}"
    );
    // The program starts, and the added file would not.
    std::fs::write(dir.join("plain.c"), "int main(void){return 0;}").unwrap();
    run(Command::new("cc").args(["-o", "plain", "plain.c"]));
    let (report, stderr) = run(Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .env("PATH", &path)
        .args(["pack", "--format", "json", "--smoke"])
        .args(["--add-binary", &format!("{here}/app:{here}/app"), "plain"]));
    let report: serde_json::Value = serde_json::from_str(&report).unwrap();
    assert_eq!(report["warnings"], serde_json::json!([want]));
    assert!(stderr.contains(deprecated), "{stderr}");
    assert!(stderr.contains(&want), "{stderr}");
}

// TASK-737. The same for the other tokens and places. The program does not start in the image, and
// it starts once the image has the files that the warning names.
#[test]
fn a_needed_token_name_found_as_written_starts_with_the_files_the_warning_names() {
    if !chroot_available() {
        skip_required("no unprivileged user namespace for `unshare -r chroot`");
        return;
    }
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let absolute = format!("{}/abs/$LIB/libfoo.so", base.display());
    for (case, name) in [
        ("lib", "$LIB/libfoo.so"),
        ("platform", "${PLATFORM}/libfoo.so"),
        ("inside", "lib/$ORIGIN/libfoo.so"),
        ("two", "$ORIGIN/$LIB/libfoo.so"),
        ("glued", "$ORIGIN-x/libfoo.so"),
        ("absolute", &absolute),
        ("bare", "libfoo-$PLATFORM.so"),
    ] {
        let dir = base.join(case);
        std::fs::create_dir(&dir).unwrap();
        let run = |cmd: &mut Command| {
            let out = cmd.current_dir(&dir).output().expect("run");
            let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
            assert!(out.status.success(), "{case}: {stderr}");
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        std::fs::write(dir.join("foo.c"), "int foo(void){return 0;}").unwrap();
        std::fs::write(
            dir.join("main.c"),
            "int foo(void);int main(void){return foo();}",
        )
        .unwrap();
        let lib = dir.join(name);
        std::fs::create_dir_all(lib.parent().unwrap()).unwrap();
        let soname = format!("-Wl,-soname,{name}");
        run(Command::new("cc")
            .args(["-shared", "-fPIC", &soname, "-o"])
            .arg(&lib)
            .arg("foo.c"));
        run(Command::new("cc")
            .args(["-o", "app", "main.c", "-Wl,-rpath,$ORIGIN"])
            .arg(&lib));
        // The warnings of a pack, and whether the program starts in the image.
        let pack = |out: &str, added: &[String]| {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
            cmd.args(["pack", "--format", "json", "-n", "-o", out, "app"]);
            cmd.args(added.iter().flat_map(|file| ["--add-file", file]));
            let report: serde_json::Value = serde_json::from_str(&run(&mut cmd)).unwrap();
            let warnings = report["warnings"].as_array().unwrap().clone();
            std::fs::create_dir_all(dir.join(out).join("proc")).unwrap();
            let ran = in_rootfs(&dir.join(out), &dir.join("app")).output();
            (warnings, ran.unwrap().status.code())
        };
        let (warnings, code) = pack("without", &[]);
        assert_eq!(code, Some(127), "{case}: {warnings:?}");
        assert_eq!(warnings.len(), 1, "{case}: {warnings:?}");
        let warning = warnings[0].as_str().unwrap();
        let start = format!("{}/app needs `{name}`, which the loader ", dir.display());
        assert!(warning.starts_with(&start), "{warning}");
        assert!(warning.contains("so it will not start"), "{warning}");
        let place = if case == "bare" { "/usr/lib/" } else { "" };
        let added: Vec<_> = warning.split('"').skip(1).step_by(2).collect();
        let added: Vec<_> = added
            .iter()
            .map(|at| format!("{}:{place}{at}", lib.display()))
            .collect();
        let by_cpu = name.contains("PLATFORM") && cfg!(target_arch = "x86_64");
        assert_eq!(added.len(), if by_cpu { 3 } else { 1 }, "{warning}");
        assert_eq!(pack("with", &added), (vec![], Some(0)), "{case}");

        // The loader reads a relative path from the working directory, and no other directory helps.
        let args = ["pack", "--oci-archive", "app.tar", "--workdir", "/srv"];
        let report = run(Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(args)
            .arg("app"));
        assert!(!report.contains("Set --workdir"), "{case}: {report}");
        let relative = ["lib", "platform", "inside"].contains(&case);
        assert_eq!(report.contains("\"/srv/"), relative, "{case}: {report}");

        let graph = run(Command::new(env!("CARGO_BIN_EXE_scratchsmith")).args(["graph", "app"]));
        let verb = if case == "bare" { "looks for" } else { "opens" };
        let start = start.replace("the loader ", "the loader in the image ");
        let line = format!("\nwarning: {start}{verb} as \"");
        assert_eq!(graph.matches(&line).count(), 1, "{case}: {graph}");
    }
}

// TASK-737. A file that only another CPU opens is no fault of the program that the smoke run just
// started, so its warning adds no deprecation.
#[test]
#[cfg(target_arch = "x86_64")]
fn a_library_missing_for_some_cpus_warns_and_the_smoke_run_still_counts() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let path = path_with_an_engine_that_starts_anything(&dir);
    let run = |cmd: &mut Command| {
        let out = cmd.current_dir(&dir).output().expect("run");
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{stderr}");
        (String::from_utf8_lossy(&out.stdout).into_owned(), stderr)
    };
    let written = "$PLATFORM/libfoo.so";
    std::fs::create_dir(dir.join("$PLATFORM")).unwrap();
    std::fs::write(dir.join("foo.c"), "int foo(void){return 0;}").unwrap();
    let main = "int foo(void);int main(void){return foo();}";
    std::fs::write(dir.join("main.c"), main).unwrap();
    run(Command::new("cc").args(["-shared", "-fPIC", "-o", written, "foo.c"]));
    run(Command::new("cc").args(["-o", "app", "main.c", written]));
    let copy = format!("{}:/x86_64/libfoo.so", dir.join(written).display());
    for (added, some_cpus) in [(&[][..], false), (&["--add-file", &copy], true)] {
        let (report, stderr) = run(Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .env("PATH", &path)
            .args(["pack", "--smoke", "app"])
            .args(added));
        let there = "as \"/haswell/libfoo.so\" or \"/xeon_phi/libfoo.so\" on some CPUs, and the \
                     image has no such file, so it will not start there";
        assert_eq!(report.contains(there), some_cpus, "{report}");
        assert_eq!(stderr.contains("is deprecated"), !some_cpus, "{stderr}");
    }
}

// TASK-678. musl expands no token in a DT_NEEDED name: its loader opens the name as written.
#[test]
fn a_needed_origin_path_is_missing_for_musl() {
    if !tool_available("musl-gcc") {
        skip_required("no musl-gcc");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    std::fs::write(dir.join("foo.c"), "int foo(void){return 0;}").unwrap();
    std::fs::write(
        dir.join("main.c"),
        "int foo(void);int main(void){return foo();}",
    )
    .unwrap();
    let at = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    let soname = "-Wl,-soname,$ORIGIN/libfoo.so";
    let lib = at("libfoo.so");
    musl_gcc(&["-shared", "-fPIC", soname, "-o", &lib, &at("foo.c")]);
    musl_gcc(&["-o", &at("app"), &at("main.c"), &lib]);

    let fails = |cmd: &mut Command| {
        let out = cmd.current_dir(&dir).output().expect("run");
        assert!(!out.status.success());
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    let loader = fails(&mut Command::new(dir.join("app")));
    let want = "Error loading shared library $ORIGIN/libfoo.so";
    assert!(loader.contains(want), "{loader}");
    let pack = fails(
        Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "-n", "-o", "rootfs", "app"]),
    );
    let want = "unresolved dependencies: \"$ORIGIN/libfoo.so\"";
    assert!(pack.contains(want), "{pack}");
    assert!(pack.contains("musl expands no `$` token"), "{pack}");
}

// TASK-701. A stand-in for a C++ program and a libstdc++ older than its own: the same soname and
// version names. The pack warns only for the pair that ld.so refuses, and the library that the
// warning asks for makes the image start.
#[test]
fn a_libstdcxx_too_old_for_the_program_warns_and_the_image_does_not_start() {
    if !cc_available() || glibc_fixture().is_none() {
        skip_required("no C compiler, or no glibc host");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();
    let source = |name: &str, text: &str| std::fs::write(dir.join(name), text).unwrap();
    source(
        "cxx.c",
        "int f(void){return 1;} int g(void){return 2;} int h(void){return 3;}",
    );
    source(
        "main.c",
        "int f(void);int g(void);int h(void);int main(void){return f()+g()+h()-6;}",
    );
    source(
        "old.map",
        "GLIBCXX_3.4.9{global:f;}; CXXABI_1.3{global:g;h;};",
    );
    source(
        "new.map",
        "GLIBCXX_3.4.9{}; GLIBCXX_3.4.32{global:f;}; CXXABI_1.3{global:g;}; \
         CXXABI_FLOAT128{global:h;};",
    );
    std::fs::create_dir(dir.join("lib")).unwrap();
    let library = |map: &str| {
        cc(&[
            "-shared",
            "-fPIC",
            "-Wl,-soname,libstdc++.so.6",
            &format!("-Wl,--version-script={}", p(map)),
            "-o",
            &p("lib/libstdc++.so.6"),
            &p("cxx.c"),
        ]);
    };
    library("new.map");
    cc(&[
        "-Wl,-rpath,$ORIGIN/lib",
        "-o",
        &p("app"),
        &p("main.c"),
        &p("lib/libstdc++.so.6"),
    ]);

    let runs = chroot_available();
    let app = p("app");
    let missing = [
        format!(
            "{app} needs GLIBCXX_3.4.32 from libstdc++.so.6, which the staged libstdc++.so.6 does \
             not define (the newest version the staged libstdc++.so.6 defines is GLIBCXX_3.4.9), \
             so it will not start. Pack on a host whose libstdc++.so.6 defines GLIBCXX_3.4.32"
        ),
        format!(
            "{app} needs CXXABI_FLOAT128 from libstdc++.so.6, which the staged libstdc++.so.6 \
             does not define (the newest version the staged libstdc++.so.6 defines is CXXABI_1.3), \
             so it will not start. Pack on a host whose libstdc++.so.6 defines CXXABI_FLOAT128"
        ),
    ];
    for (map, expected) in [("old.map", &missing[..]), ("new.map", &[])] {
        library(map);
        let rootfs = dir.join(map).with_extension("rootfs");
        let report = pack_rootfs(&rootfs, &[app.as_ref()]).unwrap();
        let warnings = report["warnings"].as_array().into_iter().flatten();
        let mut warnings: Vec<_> = warnings.map(|w| w.as_str().unwrap()).collect();
        warnings.retain(|w| w.contains("will not start"));
        assert_eq!(warnings, expected, "{map}");
        if !runs {
            continue;
        }
        std::fs::create_dir_all(rootfs.join("proc")).unwrap();
        let out = in_rootfs(&rootfs, Path::new(&app)).output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.success(), expected.is_empty(), "{map}: {stderr}");
        for version in ["GLIBCXX_3.4.32", "CXXABI_FLOAT128"] {
            let refused = stderr.contains(&format!("version `{version}' not found"));
            assert_eq!(refused, !expected.is_empty(), "{map}: {stderr}");
        }
    }
    if !runs {
        skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
}

// One file with several names, each of which the loader looks for. `libs` keeps the first one: a
// path here (the program needs `a/libfoo.so`, and its library needs the bare `libfoo.so`), and one
// of two bare `--include` names (TASK-677).
#[test]
fn every_name_of_one_file_opens_in_the_image() {
    if !chroot_available() {
        skip_required("no unprivileged user namespace for `unshare -r chroot`");
        return;
    }
    for (compiler, available) in [
        ("cc", cc_available()),
        ("musl-gcc", tool_available("musl-gcc")),
    ] {
        if !available {
            skip_required(&format!("no {compiler}"));
            continue;
        }
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().canonicalize().unwrap();
        let p = |name: &str| dir.join(name).to_str().unwrap().to_string();
        let build = |args: &[&str]| {
            let out = Command::new(compiler).args(args).output().expect("run");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{compiler} {args:?}: {stderr}");
        };
        for (file, body) in [
            ("foo.c", "int foo(void){return 21;}"),
            ("bar.c", "int foo(void);int bar(void){return foo();}"),
            (
                "main.c",
                "int foo(void);int bar(void);int main(void){return foo()+bar()!=42;}",
            ),
            (
                "open.c",
                "#include <dlfcn.h>\nint main(int argc,char**argv){\
                 for(int i=1;i<argc;i++)if(!dlopen(argv[i],RTLD_NOW))return i;return 0;}",
            ),
        ] {
            std::fs::write(dir.join(file), body).unwrap();
        }
        for sub in ["real", "a", "b"] {
            std::fs::create_dir(dir.join(sub)).unwrap();
        }
        // No DT_SONAME, so ldconfig makes no link of its own.
        build(&[
            "-shared",
            "-fPIC",
            "-o",
            &p("real/libfoo.so.1.2"),
            &p("foo.c"),
        ]);
        for (value, link) in [
            ("../real/libfoo.so.1.2", "a/libfoo.so"),
            ("../real/libfoo.so.1.2", "b/libfoo.so"),
            ("libfoo.so.1.2", "real/libfoo.so"),
            ("libfoo.so.1.2", "real/libfoo.so.1"),
        ] {
            std::os::unix::fs::symlink(value, dir.join(link)).unwrap();
        }
        let packs = |app: &str, includes: &[&str], names: &[&str]| {
            let rootfs = dir.join(format!("rootfs-{app}{}", includes.join("-")));
            let mut pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
            pack.args(["pack", "-n", "-o"]).arg(&rootfs);
            for include in includes {
                pack.args(["--include", include]);
            }
            let out = pack.arg(dir.join(app)).output().expect("run scratchsmith");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{compiler} {app}: {stderr}");
            std::fs::create_dir_all(rootfs.join("proc")).unwrap();
            let out = in_rootfs(&rootfs, &dir.join(app))
                .args(names)
                .output()
                .expect("run unshare");
            let stderr = String::from_utf8_lossy(&out.stderr);
            let ok = out.status.success();
            assert!(
                ok,
                "{compiler} {app} {includes:?}: {:?} {stderr}",
                out.status
            );
        };
        // The bare name is found in the file's own directory, then through a link in another one.
        for sub in ["real", "b"] {
            let (bar, app) = (p(&format!("lib{sub}bar.so")), format!("app-{sub}"));
            let rpath = format!("-Wl,-rpath,{}", p(sub));
            let (dirs, foo) = (format!("-L{}", p(sub)), p("a/libfoo.so"));
            build(&[
                "-shared",
                "-fPIC",
                "-o",
                &bar,
                &p("bar.c"),
                &rpath,
                &dirs,
                "-lfoo",
            ]);
            build(&["-o", &p(&app), &p("main.c"), &foo, &bar]);
            packs(&app, &[], &[]);
        }
        let rpath = format!("-Wl,-rpath,{}", p("real"));
        build(&["-o", &p("open"), &p("open.c"), &rpath, "-ldl"]);
        let names = ["libfoo.so", "libfoo.so.1"];
        packs("open", &names, &names);
        packs("open", &["libfoo.so.1", "libfoo.so"], &names);
    }
}

#[test]
fn a_missing_library_shows_in_the_graph_and_stops_the_pack() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let app = build_fixture(tmp.path(), "app", "-Wl,--enable-new-dtags");
    std::fs::remove_file(tmp.path().join("libfoo.so.1")).unwrap();
    std::fs::remove_file(tmp.path().join("libfoo.so.1.2.3")).unwrap();

    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    let graph = Command::new(bin)
        .args(["graph", "--format", "json", app.to_str().unwrap()])
        .output()
        .expect("run");
    assert!(!graph.status.success(), "an incomplete graph must fail");
    let report: serde_json::Value = serde_json::from_slice(&graph.stdout).unwrap();
    let missing: Vec<&str> = report["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|n| n["missing"].as_array().unwrap())
        .filter_map(|s| s.as_str())
        .collect();
    assert_eq!(missing, ["libfoo.so.1"], "{report}");

    let rootfs = tmp.path().join("rootfs");
    let pack = Command::new(bin)
        .args([
            "pack",
            "-n",
            "-o",
            rootfs.to_str().unwrap(),
            app.to_str().unwrap(),
        ])
        .output()
        .expect("run");
    let stderr = String::from_utf8_lossy(&pack.stderr);
    assert!(!pack.status.success(), "pack must refuse: {stderr}");
    assert!(
        stderr.contains("cannot pack: unresolved dependencies: \"libfoo.so.1\""),
        "{stderr}"
    );
}

// TASK-686. A relative path starts at the directory of the object's real file, so a file that is
// there from the current directory, or beside the link that names the binary, is not found.
#[test]
fn a_missing_path_names_what_was_read() {
    for (compiler, available) in [
        ("cc", cc_available()),
        ("musl-gcc", tool_available("musl-gcc")),
    ] {
        if !available {
            skip_required(&format!("no {compiler}"));
            continue;
        }
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().canonicalize().unwrap();
        let build = |args: &[&str]| {
            let out = Command::new(compiler).args(args).current_dir(&dir).output();
            let out = out.expect("run");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{compiler} {args:?}: {stderr}");
        };
        for sub in ["lib", "proj", "proj/bin"] {
            std::fs::create_dir(dir.join(sub)).unwrap();
        }
        std::fs::write(dir.join("foo.c"), "int foo(void){return 0;}").unwrap();
        std::fs::write(
            dir.join("main.c"),
            "int foo(void);int main(void){return foo();}",
        )
        .unwrap();
        std::fs::write(dir.join("plain.c"), "int main(void){return 0;}").unwrap();
        build(&["-shared", "-fPIC", "-o", "lib/libcwd.so", "foo.c"]);
        build(&["-o", "proj/bin/plain", "plain.c"]);
        // With no DT_SONAME, the linker records the path as it was given.
        build(&["-o", "proj/bin/needs", "main.c", "lib/libcwd.so"]);
        std::os::unix::fs::symlink("proj/bin/plain", dir.join("link")).unwrap();

        let here = dir.to_str().unwrap();
        let read = |app: &str| {
            format!(
                "\"lib/libcwd.so\" (read as \"{here}/proj/bin/lib/libcwd.so\", from the \
                 directory of \"{here}/proj/bin/{app}\")"
            )
        };
        let include: &[&str] = &["--include", "libgone.so", "--include", "lib/libcwd.so"];
        for (app, args, want) in [
            (
                "link",
                include,
                format!("\"libgone.so\", {}", read("plain")),
            ),
            ("proj/bin/needs", &[], read("needs")),
        ] {
            for (command, prefix) in [
                (&["graph", "--format", "json"][..], "error: "),
                (&["pack", "-n", "-o", "rootfs"], "error: cannot pack: "),
            ] {
                let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
                    .args(command)
                    .args(args)
                    .arg(app)
                    .current_dir(&dir)
                    .output()
                    .expect("run scratchsmith");
                let stderr = String::from_utf8_lossy(&out.stderr);
                assert_eq!(out.status.code(), Some(1), "{compiler} {app}: {stderr}");
                let line = format!("{prefix}unresolved dependencies: {want}");
                assert!(stderr.lines().any(|l| l == line), "{line}\n{stderr}");
                if command[0] == "graph" {
                    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
                    let missing = report["missing"].as_array().unwrap();
                    assert_eq!(missing.last().unwrap(), "lib/libcwd.so", "{report}");
                }
            }
        }
    }
}

#[test]
fn a_truncated_library_fails_both_graph_and_pack() {
    // A resolved library that claims to be an ELF and will not parse has unknown DT_NEEDED
    // entries, so `graph` and `pack` refuse it alike, and nothing stages.
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let app = build_fixture(tmp.path(), "app", "-Wl,--enable-new-dtags");
    let lib = tmp.path().join("libfoo.so.1.2.3");
    std::fs::write(&lib, b"\x7fELF and then the file ends").unwrap();

    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    let rootfs = tmp.path().join("rootfs");
    let runs: [Vec<&str>; 2] = [
        vec!["graph", "--format", "json", app.to_str().unwrap()],
        vec![
            "pack",
            "--format",
            "json",
            "-n",
            "-o",
            rootfs.to_str().unwrap(),
            app.to_str().unwrap(),
        ],
    ];
    for args in runs {
        let out = Command::new(bin).args(&args).output().expect("run");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{args:?} must fail: {stderr}");
        assert!(
            stderr.contains("libfoo.so.1.2.3 starts like an ELF and cannot be parsed")
                && stderr.contains(": not a valid ELF binary: ")
                && stderr.ends_with(
                    ". Replace it with an intact copy: reinstall the package that owns it, or rebuild it\n"
                )
                && !stderr.contains("warning: "),
            "{args:?}: the error must name the file, the cause and then the fix: {stderr}"
        );
        assert!(out.stdout.is_empty(), "{args:?}: no report on a failure");
    }
    assert!(
        !walk_contains(&rootfs, "libfoo.so.1.2.3"),
        "the damaged file must not stage"
    );
}

#[test]
fn a_library_with_runpath_resolves_like_the_loader_not_through_an_inherited_rpath() {
    // Built with a real linker, because the two dynamic tags are the whole point: the exe
    // carries DT_RPATH, and libmid carries DT_RUNPATH. glibc then ignores the exe's RPATH when
    // it looks for what libmid needs.
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let libs = dir.join("libs");
    std::fs::create_dir(&libs).unwrap();
    let write = |name: &str, body: &str| std::fs::write(dir.join(name), body).unwrap();
    write("leaf.c", "int leaf(void){return 7;}");
    write(
        "mid.c",
        "extern int leaf(void); int mid(void){return leaf();}",
    );
    write(
        "main.c",
        "extern int mid(void); int main(void){return mid()==7?0:1;}",
    );
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();
    let lib = |name: &str| libs.join(name).to_str().unwrap().to_string();
    let l = format!("-L{}", libs.display());

    cc(&[
        "-shared",
        "-fPIC",
        "-Wl,-soname,libleaf.so",
        "-o",
        &lib("libleaf.so"),
        &p("leaf.c"),
    ]);
    cc(&[
        "-shared",
        "-fPIC",
        "-Wl,-soname,libmid.so",
        "-Wl,--enable-new-dtags",
        "-Wl,-rpath,/nonexistent-runpath",
        "-o",
        &lib("libmid.so"),
        &p("mid.c"),
        &l,
        "-lleaf",
    ]);
    cc(&[
        "-Wl,--disable-new-dtags",
        &format!("-Wl,-rpath,{}", libs.display()),
        &format!("-Wl,-rpath-link,{}", libs.display()),
        "-o",
        &p("app"),
        &p("main.c"),
        &l,
        "-lmid",
    ]);
    let app = dir.join("app");

    // The ground truth: the real loader cannot start this program.
    let ran = Command::new(&app).output().expect("run the fixture");
    assert!(
        !ran.status.success(),
        "the fixture is wrong: the loader must NOT find libleaf through the inherited RPATH"
    );

    // scratchsmith agrees with the loader: libleaf is unresolved, and graph and pack fail.
    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    let out = Command::new(bin)
        .args(["graph", "--format", "json"])
        .arg(&app)
        .output()
        .expect("run");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "an incomplete graph must fail");
    // Both commands name the cause and the fix, not only "missing".
    let real_libs = std::fs::canonicalize(&libs).unwrap();
    let hint = format!(
        "note: `libleaf.so` is in {}, an RPATH that {} inherits from a parent.",
        real_libs.display(),
        real_libs.join("libmid.so").display()
    );
    let fix = format!("a RUNPATH that lists {}.", real_libs.display());
    assert!(stderr.contains(&hint) && stderr.contains(&fix), "{stderr}");
    let graph: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let missing: Vec<&str> = graph["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|n| n["missing"].as_array().unwrap())
        .filter_map(|s| s.as_str())
        .collect();
    assert_eq!(missing, ["libleaf.so"], "{graph}");
    // The reason for a missing library is on stderr only, although it starts with `note: ` too.
    assert_eq!(graph["notes"], serde_json::json!([]), "{graph}");

    let rootfs = dir.join("rootfs");
    let pack = Command::new(bin)
        .args(["pack", "-n", "-o", rootfs.to_str().unwrap()])
        .arg(&app)
        .output()
        .expect("run");
    let stderr = String::from_utf8_lossy(&pack.stderr);
    assert!(!pack.status.success(), "pack must refuse: {stderr}");
    assert!(
        stderr.contains("cannot pack: unresolved dependencies: \"libleaf.so\""),
        "{stderr}"
    );
    assert!(stderr.contains(&hint) && stderr.contains(&fix), "{stderr}");
}

#[test]
fn a_truncated_top_level_binary_gives_graph_and_pack_the_same_error() {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("app");
    let full = std::fs::read(std::env::current_exe().unwrap()).unwrap();
    std::fs::write(&app, &full[..600]).unwrap();

    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    let rootfs = tmp.path().join("rootfs");
    let mut msgs = Vec::new();
    for args in [
        vec!["graph", app.to_str().unwrap()],
        vec![
            "pack",
            "-n",
            "-o",
            rootfs.to_str().unwrap(),
            app.to_str().unwrap(),
        ],
    ] {
        let out = Command::new(bin).args(&args).output().expect("run");
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(1), "{args:?}: {stderr}");
        assert!(
            stderr.contains("starts like an ELF and cannot be parsed")
                && stderr.contains(": not a valid ELF binary: ")
                && stderr.ends_with(". Rebuild the binary or replace it with an intact copy\n")
                && !stderr.contains("reinstall"),
            "{args:?}: {stderr}"
        );
        msgs.push(stderr);
    }
    assert_eq!(msgs[0], msgs[1], "graph and pack must print the same error");
}

#[test]
fn a_platform_search_path_on_an_unnamed_arch_fails_both_graph_and_pack() {
    // A real RUNPATH of `$ORIGIN/$PLATFORM`, on an ELF relabelled as RISC-V, an arch with no
    // `$PLATFORM` value. The token would expand to nothing, so libfoo beside the app would
    // stage in place of an arch-specific copy.
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    foo_app(
        dir,
        "libfoo.so",
        None,
        "app",
        "-Wl,--enable-new-dtags",
        "$ORIGIN/$PLATFORM",
    );
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();
    // e_machine is the little-endian u16 at offset 18 of the ELF header.
    let mut bytes = std::fs::read(dir.join("app")).unwrap();
    bytes[18..20].copy_from_slice(&243u16.to_le_bytes()); // EM_RISCV
    std::fs::write(dir.join("app"), bytes).unwrap();

    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    let rootfs = dir.join("rootfs");
    let app = p("app");
    let runs: [Vec<&str>; 3] = [
        vec!["graph", &app],
        vec!["graph", "--format", "json", &app],
        vec![
            "pack",
            "--format",
            "json",
            "-n",
            "-o",
            rootfs.to_str().unwrap(),
            &app,
        ],
    ];
    let real_app = std::fs::canonicalize(dir.join("app")).unwrap();
    for args in runs {
        let out = Command::new(bin).args(&args).output().expect("run");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{args:?} must fail: {stderr}");
        assert!(
            stderr.contains("`$PLATFORM` has no value for this architecture (RISCV)")
                && stderr.contains("`$ORIGIN/$PLATFORM`")
                && stderr.contains(&real_app.display().to_string())
                && stderr.contains("Write the directory name")
                && !stderr.contains("warning: "),
            "{args:?}: the error must name the entry, the file and the fix: {stderr}"
        );
        assert!(out.stdout.is_empty(), "{args:?}: no report on a failure");
    }
    assert!(
        !walk_contains(&rootfs, "libfoo.so"),
        "the library from the wrong directory must not stage"
    );
}

#[test]
fn a_colon_separated_search_path_resolves_like_the_loader() {
    // ld joins several -rpath flags into one RPATH or RUNPATH string, and ld.so searches
    // each ':' entry in order. A missing first entry must not hide `$ORIGIN`.
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    for dtags in ["-Wl,--enable-new-dtags", "-Wl,--disable-new-dtags"] {
        for list in ["/opt/none:$ORIGIN", "$ORIGIN:/opt/none"] {
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path();
            foo_app(dir, "libfoo.so", None, "app", dtags, list);
            let p = |name: &str| dir.join(name).to_str().unwrap().to_string();
            // The real loader is the reference: the program starts, from another directory.
            let run = Command::new(p("app"))
                .current_dir("/")
                .env_remove("LD_LIBRARY_PATH")
                .output()
                .unwrap();
            assert!(run.status.success(), "{dtags} {list}: the loader runs it");

            let graph = Command::new(bin)
                .args(["graph", "--format", "json", &p("app")])
                .output()
                .expect("run");
            let stderr = String::from_utf8_lossy(&graph.stderr);
            assert!(graph.status.success(), "{dtags} {list}: graph: {stderr}");
            let report: serde_json::Value = serde_json::from_slice(&graph.stdout).unwrap();
            assert!(report.to_string().contains("libfoo.so"), "{report}");

            let rootfs = dir.join("rootfs");
            let pack = Command::new(bin)
                .args(["pack", "-n", "-o", rootfs.to_str().unwrap(), &p("app")])
                .output()
                .expect("run");
            let stderr = String::from_utf8_lossy(&pack.stderr);
            assert!(pack.status.success(), "{dtags} {list}: pack: {stderr}");
            assert!(walk_contains(&rootfs, "libfoo.so"), "{dtags} {list}");
        }
    }
}

#[test]
fn lib_token_in_a_search_path_resolves_like_the_loader() {
    // RUNPATH `$ORIGIN/../$LIB`, with libfoo only in the directory the host glibc names by
    // `$LIB`: `lib/x86_64-linux-gnu` on Debian and Ubuntu, `lib64` on Fedora. The rule under
    // test reads that name from where libc.so.6 sits, so the test reads it the same way, and
    // the real loader checks it.
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let defaults = [
        "/lib64",
        "/usr/lib64",
        "/lib",
        "/usr/lib",
        "/lib/x86_64-linux-gnu",
        "/usr/lib/x86_64-linux-gnu",
        "/lib/aarch64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
    ];
    let libc = defaults
        .iter()
        .map(|d| Path::new(d).join("libc.so.6"))
        .find(|libc| libc.is_file())
        .expect("a glibc host has libc.so.6 in a default dir");
    let real = std::fs::canonicalize(libc).unwrap();
    let parent = real.parent().unwrap().strip_prefix("/").unwrap();
    let lib_dir = parent.strip_prefix("usr").unwrap_or(parent);

    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let lib = format!("app/{}/libfoo.so", lib_dir.display());
    let app = foo_app(
        dir,
        &lib,
        None,
        "app/bin/app",
        "-Wl,--enable-new-dtags",
        "$ORIGIN/../$LIB",
    );
    let p = |path: &Path| path.to_str().unwrap().to_string();
    // The real loader is the reference: if this fails, the rule read the wrong `$LIB`.
    let run = Command::new(&app)
        .current_dir("/")
        .env_remove("LD_LIBRARY_PATH")
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "the loader runs it with `$LIB` = {}",
        lib_dir.display()
    );

    let graph = Command::new(bin)
        .args(["graph", &p(&app)])
        .output()
        .expect("run");
    let stderr = String::from_utf8_lossy(&graph.stderr);
    assert!(graph.status.success(), "graph: {stderr}");

    let rootfs = dir.join("rootfs");
    let pack = Command::new(bin)
        .args(["pack", "-n", "-o", &p(&rootfs), &p(&app)])
        .output()
        .expect("run");
    let stderr = String::from_utf8_lossy(&pack.stderr);
    assert!(pack.status.success(), "pack: {stderr}");
    assert!(walk_contains(&rootfs, "libfoo.so"));
}

#[test]
fn a_library_in_a_directory_named_with_a_colon_still_packs() {
    // RUNPATH `$ORIGIN/x:y` with libfoo in a directory literally named `x:y`. ld.so splits the
    // string and misses it, but the staged ld.so.cache lists `x:y`, so a 1.9 image of this
    // program starts. The split must not turn that pack into a failure.
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let libdir = dir.join("x:y");
    foo_app(
        dir,
        "x:y/libfoo.so",
        None,
        "app",
        "-Wl,--enable-new-dtags",
        "$ORIGIN/x:y",
    );
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();

    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    let rootfs = dir.join("rootfs");
    let pack = Command::new(bin)
        .args(["pack", "-n", "-o", rootfs.to_str().unwrap(), &p("app")])
        .output()
        .expect("run");
    let stderr = String::from_utf8_lossy(&pack.stderr);
    assert!(pack.status.success(), "pack: {stderr}");
    let staged = rootfs.join(libdir.canonicalize().unwrap().strip_prefix("/").unwrap());
    assert!(staged.join("libfoo.so").is_file(), "{stderr}");
}

#[test]
fn a_library_that_ldconfig_does_not_cache_in_a_colon_directory_is_missing() {
    // NEEDED `foo.so` in `x:y`, reached by RUNPATH `$ORIGIN/x:y`. ld.so splits the string, and
    // ldconfig caches no `foo.so`, because the name does not start with `lib`. Measured on
    // glibc 2.41: the 1.x image of this program exits 127. So `pack` and `graph` fail now.
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let libdir = dir.join("x:y");
    foo_app(
        dir,
        "x:y/foo.so",
        Some("foo.so"),
        "app",
        "-Wl,--enable-new-dtags",
        "$ORIGIN/x:y",
    );
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();

    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    let rootfs = dir.join("rootfs");
    let shown = libdir.canonicalize().unwrap().display().to_string();
    for args in [
        vec!["graph".to_string(), p("app")],
        vec![
            "pack".to_string(),
            "-n".to_string(),
            "-o".to_string(),
            rootfs.display().to_string(),
            p("app"),
        ],
    ] {
        let out = Command::new(bin).args(&args).output().expect("run");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {stderr}");
        assert!(
            stderr.contains(&format!("note: `foo.so` is in {shown}, a directory"))
                && stderr.contains("unresolved dependencies: \"foo.so\""),
            "{args:?}: {stderr}"
        );
    }
    assert!(!walk_contains(&rootfs, "foo.so"), "nothing stages");
}

// TASK-806. ldconfig caches a `.so` link by its own name if that name starts the DT_SONAME, and a
// library by its DT_SONAME whatever the name of a link to it. So the image loads both libraries, from a
// directory that only the cache leads to.
#[test]
fn a_library_that_the_cache_finds_by_another_rule_ships() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    for (file, soname, needed) in [
        ("libfoo.so.1", "libfoo.so.1", "libfoo.so"),
        ("libfoo.so.1", "foo", "foo"),
    ] {
        for (dir, entry) in [("x:y", "$ORIGIN/x:y"), ("lib", "lib")] {
            let tmp = tempfile::tempdir().unwrap();
            let base = tmp.path().canonicalize().unwrap();
            let p = |name: &str| base.join(name).to_str().unwrap().to_string();
            let tags = "-Wl,--enable-new-dtags";
            foo_app(
                &base,
                &format!("{dir}/{file}"),
                Some(needed),
                "app",
                tags,
                entry,
            );
            // Linked by the needed name, and then given its own.
            let own = format!("-Wl,-soname,{soname}");
            let (lib, src) = (p(&format!("{dir}/{file}")), p("foo.c"));
            cc(&["-shared", "-fPIC", &own, "-o", &lib, &src]);
            std::os::unix::fs::symlink(file, base.join(dir).join(needed)).unwrap();
            let rootfs = base.join("rootfs");
            let pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
                .args(["pack", "-n", "-o", rootfs.to_str().unwrap(), &p("app")])
                .output()
                .expect("run");
            let stderr = String::from_utf8_lossy(&pack.stderr);
            assert!(pack.status.success(), "{dir} {needed}: {stderr}");
            assert!(
                !stderr.contains("does not cache"),
                "{dir} {needed}: {stderr}"
            );
            if !chroot_available() {
                skip_required("no unprivileged user namespace for `unshare -r chroot`");
                continue;
            }
            std::fs::create_dir_all(rootfs.join("proc")).unwrap();
            let ran = in_rootfs(&rootfs, &base.join("app")).output().unwrap();
            assert!(ran.status.success(), "{dir} {needed}: {ran:?}");
        }
    }
}

// Pack a program that needs 40 libraries whose names hold a number past a C `int`, with `extra` as
// more arguments, and give the image's cache and what the packed program gives. glibc's loader
// compares such a number as a C `int`, which wraps, and searches the cache by that order. In the order
// in which ldconfig puts these names, the loader missed several of them. The program finds each library
// over a link in RUNPATH that the image lacks, so only through the cache. `None` without the tools.
fn run_with_long_numbers(base: &Path, extra: &[&str]) -> Option<(PathBuf, std::process::Output)> {
    if !cc_available() {
        skip_required("no C compiler");
        return None;
    }
    let p = |name: &str| base.join(name).to_str().unwrap().to_string();
    std::fs::create_dir_all(base.join("zz")).unwrap();
    std::os::unix::fs::symlink("zz", base.join("lib64")).unwrap();
    std::fs::write(base.join("empty.c"), "").unwrap();
    std::fs::write(base.join("main.c"), "int main(void){return 0;}").unwrap();
    let mut args = ["-Wl,--no-as-needed", "-Wl,--enable-new-dtags"]
        .map(String::from)
        .to_vec();
    args.extend(["-Wl,-rpath,$ORIGIN/lib64", "-o"].map(String::from));
    args.extend([p("app"), p("main.c")]);
    for i in 0..40u64 {
        let name = format!("libq{}.so", 1_000_000_000 + i * 220_000_000);
        let lib = p(&format!("zz/{name}"));
        let own = format!("-Wl,-soname,{name}");
        cc(&["-shared", "-nostdlib", &own, "-o", &lib, &p("empty.c")]);
        args.push(lib);
    }
    cc(&args);
    let rootfs = base.join("rootfs");
    let pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "-n", "-o", rootfs.to_str().unwrap()])
        .args(extra)
        .arg(base.join("app"))
        .output()
        .unwrap();
    assert!(pack.status.success(), "{pack:?}");
    // The text report on stdout holds the warnings.
    assert!(!text(&pack).contains("the loader "), "{pack:?}");
    if !chroot_available() {
        skip_required("no unprivileged user namespace for `unshare -r chroot`");
        return None;
    }
    std::fs::create_dir_all(rootfs.join("proc")).unwrap();
    let ran = in_rootfs(&rootfs, &base.join("app")).output().unwrap();
    Some((rootfs.join("etc/ld.so.cache"), ran))
}

// TASK-1116. Beside libc and its modules, these names have no order in which the loader finds each
// one, so an entry is in the cache three times.
#[test]
fn the_loader_finds_each_library_with_a_number_past_int_in_the_cache_of_the_host() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    if let Some((_, ran)) = run_with_long_numbers(&base, &[]) {
        assert!(ran.status.success(), "{ran:?}");
    }
}

// The extension of the cache names the hwcaps by their places in the file, and the copies move those.
// `ldconfig -p` reads the extension as the loader does.
#[cfg(target_arch = "x86_64")]
#[test]
fn a_glibc_hwcaps_library_beside_long_numbers_keeps_its_hwcap() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let dir = base.join("zz/glibc-hwcaps/x86-64-v3");
    std::fs::create_dir_all(&dir).unwrap();
    let lib = dir.join("libhx.so");
    if cc_available() {
        std::fs::write(base.join("empty.c"), "").unwrap();
        let (lib, source) = (lib.to_str().unwrap(), base.join("empty.c"));
        let source = source.to_str().unwrap();
        cc(&[
            "-shared",
            "-nostdlib",
            "-Wl,-soname,libhx.so",
            "-o",
            lib,
            source,
        ]);
    }
    let include = ["--include", lib.to_str().unwrap()];
    let Some((cache, ran)) = run_with_long_numbers(&base, &include) else {
        return;
    };
    assert!(ran.status.success(), "{ran:?}");
    let listed = Command::new("/sbin/ldconfig")
        .args(["-p", "-C", cache.to_str().unwrap()])
        .output()
        .unwrap();
    let listed = String::from_utf8_lossy(&listed.stdout);
    let own = listed.lines().find(|line| line.contains("libhx.so"));
    let own = own.unwrap_or_else(|| panic!("{listed}"));
    assert!(
        own.contains("x86-64-v3\"") && own.ends_with(lib.to_str().unwrap()),
        "{own}"
    );
}

#[test]
fn an_include_in_a_colon_directory_stages_as_in_1x() {
    // The ldconfig rule is for DT_NEEDED names. An --include file is the operator's: a data
    // file, a plugin the program opens by path, or a dev name whose SONAME differs. Each one
    // in `x:y`, reached by RUNPATH `$ORIGIN/x:y`, stages from there as before.
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let libdir = dir.join("x:y");
    std::fs::create_dir(&libdir).unwrap();
    std::fs::write(dir.join("foo.c"), "int foo(void){return 42;}").unwrap();
    std::fs::write(dir.join("main.c"), "int main(void){return 0;}").unwrap();
    std::fs::write(libdir.join("app.conf"), "key = value\n").unwrap();
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();
    cc(&["-shared", "-fPIC", "-o", &p("x:y/plugin.so"), &p("foo.c")]);
    cc(&[
        "-shared",
        "-fPIC",
        "-Wl,-soname,libfoo.so.1",
        "-o",
        &p("x:y/libfoo.so.1.2"),
        &p("foo.c"),
    ]);
    std::os::unix::fs::symlink("libfoo.so.1.2", libdir.join("libfoo.so")).unwrap();
    cc(&[
        "-Wl,--enable-new-dtags",
        "-Wl,-rpath,$ORIGIN/x:y",
        "-o",
        &p("app"),
        &p("main.c"),
    ]);

    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    let staged_dir = libdir.canonicalize().unwrap();
    // Check every shape before failing, so one report names each one that broke.
    let mut broken = Vec::new();
    for (include, file) in [
        ("app.conf", "app.conf"),
        ("plugin.so", "plugin.so"),
        ("libfoo.so", "libfoo.so.1.2"),
    ] {
        let rootfs = dir.join(format!("rootfs-{include}"));
        let out = Command::new(bin)
            .args(["pack", "-n", "-o", rootfs.to_str().unwrap()])
            .args(["--include", include, &p("app")])
            .output()
            .expect("run");
        let stderr = String::from_utf8_lossy(&out.stderr);
        let staged = rootfs
            .join(staged_dir.strip_prefix("/").unwrap())
            .join(file);
        if !out.status.success() || !staged.is_file() {
            broken.push(format!("--include {include}: {:?}: {stderr}", out.status));
        }
    }
    assert!(broken.is_empty(), "{broken:#?}");
}

#[test]
fn a_library_needed_by_two_objects_packs_when_only_the_program_has_runpath() {
    // app (RUNPATH $ORIGIN/../lib) needs libbar and libfoo; libbar needs libfoo and has no
    // search path. ld.so finds libfoo already loaded for libbar, so the host runs app.
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    for sub in ["c1/bin", "c1/lib"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    std::fs::write(dir.join("foo.c"), "int foo(void){return 1;}").unwrap();
    std::fs::write(
        dir.join("bar.c"),
        "int foo(void); int bar(void){return foo();}",
    )
    .unwrap();
    std::fs::write(
        dir.join("main.c"),
        "int bar(void); int foo(void); int main(void){return bar()+foo()-2;}",
    )
    .unwrap();
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();
    let libdir = format!("-L{}", p("c1/lib"));
    cc(&[
        "-shared",
        "-fPIC",
        "-Wl,-soname,libfoo.so.1",
        "-o",
        &p("c1/lib/libfoo.so.1"),
        &p("foo.c"),
    ]);
    cc(&[
        "-shared",
        "-fPIC",
        "-Wl,-soname,libbar.so.1",
        "-o",
        &p("c1/lib/libbar.so.1"),
        &p("bar.c"),
        &libdir,
        "-l:libfoo.so.1",
    ]);
    cc(&[
        "-o",
        &p("c1/bin/app"),
        &p("main.c"),
        &libdir,
        "-l:libbar.so.1",
        "-l:libfoo.so.1",
        "-Wl,--enable-new-dtags",
        "-Wl,-rpath,$ORIGIN/../lib",
    ]);

    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    let rootfs = dir.join("rootfs");
    let pack = Command::new(bin)
        .args([
            "pack",
            "-n",
            "-o",
            rootfs.to_str().unwrap(),
            &p("c1/bin/app"),
        ])
        .output()
        .expect("run pack");
    assert!(
        pack.status.success(),
        "pack: {}",
        String::from_utf8_lossy(&pack.stderr)
    );
    let graph = Command::new(bin)
        .args(["graph", &p("c1/bin/app")])
        .output()
        .expect("run graph");
    assert!(
        graph.status.success(),
        "graph: {}",
        String::from_utf8_lossy(&graph.stderr)
    );
    // One libfoo in the whole image, in the staged lib directory.
    let foos: Vec<PathBuf> = walkdir::WalkDir::new(&rootfs)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_name() == "libfoo.so.1")
        .map(|e| e.path().to_path_buf())
        .collect();
    let lib = dir.join("c1/lib").canonicalize().unwrap();
    let staged = rootfs
        .join(lib.strip_prefix("/").unwrap())
        .join("libfoo.so.1");
    assert_eq!(foos, vec![staged]);
}

// TASK-691. The kernel reads a relative PT_INTERP from the working directory, and scratchsmith from
// its own. 2.x still packs such a program, says that 3.0 will not, and names the folder.
#[test]
fn a_relative_loader_path_is_deprecated_and_names_the_folder_it_was_read_from() {
    let Some((_, glibc)) = glibc_fixture().filter(|_| cc_available()) else {
        skip_required("no C compiler, or no glibc host");
        return;
    };
    if !tool_available("musl-gcc") {
        skip_required("no musl-gcc");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    // The folder's name must not start a line of its own.
    let (here, empty) = (base.join("a\nwarning: b"), base.join("empty"));
    std::fs::create_dir_all(here.join("lib")).unwrap();
    std::fs::create_dir(&empty).unwrap();
    std::fs::write(base.join("main.c"), "int main(void){return 0;}").unwrap();
    let main = base.join("main.c");
    let scratchsmith = |dir: &Path, args: &[&str], app: &Path| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
        let out = cmd.args(args).arg(app).current_dir(dir).output().unwrap();
        let text = |bytes| String::from_utf8_lossy(bytes).into_owned();
        (out.status.code(), text(&out.stdout), text(&out.stderr))
    };
    for (cc, name) in [
        ("cc", glibc.as_str()),
        ("musl-gcc", "/lib/ld-musl-x86_64.so.1"),
    ] {
        let file = Path::new(name).file_name().unwrap().to_str().unwrap();
        let (loader, app) = (format!("lib/{file}"), here.join(cc));
        write_program(&here.join(&loader), std::fs::read(name).unwrap());
        let built = Command::new(cc)
            .arg(format!("-Wl,--dynamic-linker={loader}"))
            .args([Path::new("-o"), &app, &main])
            .status();
        assert!(built.unwrap().success());
        // The kernel's reading, from both folders.
        assert!(Command::new(&app)
            .current_dir(&here)
            .status()
            .unwrap()
            .success());
        assert!(Command::new(&app).current_dir(&empty).status().is_err());

        let want = format!(
            "warning: the loader path (PT_INTERP) `{loader}` is relative, so it was read from the \
             current directory, {}/a\\nwarning: b. This is deprecated, and 3.0 will refuse such a \
             program. Link it with an absolute loader path\n",
            base.display()
        );
        let pack = ["pack", "--format", "json", "--oci-archive", "app.tar"];
        for args in [&["graph"][..], &pack] {
            let (code, _, stderr) = scratchsmith(&here, args, &app);
            // A glibc `pack` also leaves the directory out of the image's ld.so.conf (TASK-915).
            let broken = format!(
                "warning: a library directory whose name holds a line break is deprecated, and 3.0 \
                 will refuse it. Rename the directory {}/a\\nwarning: b/lib\n",
                base.display()
            );
            let leaves_out = args[0] == "pack" && !loader.contains("musl");
            let broken = if leaves_out { &*broken } else { "" };
            assert_eq!(
                (code, stderr),
                (Some(0), format!("{want}{broken}")),
                "{args:?}"
            );
            let (code, _, stderr) = scratchsmith(&empty, args, &app);
            let read = format!(
                "\"{loader}\" (read from the current directory as \"{}/{loader}\")",
                empty.display()
            );
            assert_eq!(code, Some(1), "{stderr}");
            assert!(stderr.contains(&read), "{stderr}");
            assert!(!stderr.contains("deprecated"), "{stderr}");
        }
        // The image has the loader under `/`, so another working directory does not reach it.
        for (workdir, warns) in [("/", false), ("/srv", true)] {
            let args = [&pack[..], &["--workdir", workdir]].concat();
            let (code, report, stderr) = scratchsmith(&here, &args, &app);
            assert_eq!(code, Some(0), "{stderr}");
            let shown = report.contains("so the kernel reads it from the working directory");
            assert_eq!(
                report.contains("no such file under /srv. Drop --workdir"),
                warns
            );
            assert_eq!(shown, warns, "{report}");
        }
    }
}

#[test]
fn a_truncated_program_interpreter_gives_graph_and_pack_the_same_error() {
    // libc.so.6 lists the host loader as DT_NEEDED, not this copy, so only PT_INTERP reaches it.
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let Some((_, host_loader)) = glibc_fixture() else {
        skip_required("no dynamic glibc fixture with a PT_INTERP");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let full = std::fs::read(&host_loader).unwrap();
    let loader = dir.join("ld-damaged.so.2");
    std::fs::write(&loader, &full[..600]).unwrap();
    std::fs::write(dir.join("main.c"), "int main(void){return 0;}").unwrap();
    let app = dir.join("app");
    cc(&[
        &format!("-Wl,--dynamic-linker={}", loader.display()),
        "-o",
        app.to_str().unwrap(),
        dir.join("main.c").to_str().unwrap(),
    ]);

    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    let rootfs = dir.join("rootfs");
    let app = app.to_str().unwrap();
    let rootfs = rootfs.to_str().unwrap();
    let mut msgs = Vec::new();
    for args in [
        vec!["graph", app],
        vec!["graph", "--format", "json", app],
        vec!["pack", "-n", "-o", rootfs, app],
        vec!["pack", "--format", "json", "-n", "-o", rootfs, app],
    ] {
        let out = Command::new(bin).args(&args).output().expect("run");
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(1), "{args:?} must fail: {stderr}");
        assert!(
            stderr.contains("the program interpreter (PT_INTERP)")
                && stderr.contains("ld-damaged.so.2 starts like an ELF and cannot be parsed")
                && stderr.contains(": not a valid ELF binary: ")
                && stderr.contains(". Replace it with an intact copy")
                && !stderr.contains("warning: "),
            "{args:?}: the error must name the file, the fix and the cause: {stderr}"
        );
        assert!(out.stdout.is_empty(), "{args:?}: no report on a failure");
        msgs.push(stderr);
    }
    assert!(
        msgs.iter().all(|m| m == &msgs[0]),
        "graph and pack must print the same error: {msgs:?}"
    );
    assert!(
        !walk_contains(Path::new(rootfs), "ld-damaged.so.2"),
        "the damaged loader must not stage"
    );
}

#[test]
fn a_search_path_entry_that_ld_so_skips_packs_as_before_with_one_note() {
    // decision-019: an empty string, a relative entry, and `$ORIGINX`-style names keep
    // resolving as they always have (the image's ld.so.cache finds the library), and pack
    // says once that ld.so does not search the entry. `${ORIGIN}x` is no such entry.
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    let rpath = "-Wl,--disable-new-dtags";
    let runpath = "-Wl,--enable-new-dtags";
    // (dtags, entry, the directory the library sits in, relative to the app's own, and the
    // start of the note, or None when ld.so searches the entry.)
    let cases = [
        (rpath, "", "app", Some("has an empty RPATH string")),
        (runpath, "", "app", Some("has an empty RUNPATH string")),
        (rpath, "lib", "app/lib", Some("RPATH entry `lib` of")),
        (runpath, "lib", "app/lib", Some("RUNPATH entry `lib` of")),
        (
            runpath,
            "$ORIGINX",
            "appX",
            Some("RUNPATH entry `$ORIGINX` of"),
        ),
        (
            runpath,
            "$ORIGIN_x",
            "app_x",
            Some("RUNPATH entry `$ORIGIN_x` of"),
        ),
        (runpath, "${ORIGIN}x", "appx", None),
    ];
    for (dtags, entry, lib_dir, note) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().canonicalize().unwrap();
        let lib = format!("{lib_dir}/libfoo.so");
        foo_app(&dir, &lib, None, "app/app", dtags, entry);
        let lib = dir.join(lib);
        let p = |name: &str| dir.join(name).to_str().unwrap().to_string();
        // The real loader is the reference: from `/`, it finds the library only where it
        // searches the entry.
        let run = Command::new(p("app/app"))
            .current_dir("/")
            .env_remove("LD_LIBRARY_PATH")
            .output()
            .unwrap();
        assert_eq!(
            run.status.success(),
            note.is_none(),
            "{dtags} {entry:?}: loader"
        );

        let rootfs = dir.join("rootfs");
        let pack = Command::new(bin)
            .args(["pack", "-n", "-o", rootfs.to_str().unwrap(), &p("app/app")])
            .output()
            .expect("run");
        let stderr = String::from_utf8_lossy(&pack.stderr);
        assert_eq!(pack.status.code(), Some(0), "{dtags} {entry:?}: {stderr}");
        // Staged where the resolver always found it.
        let staged = rootfs.join(lib.strip_prefix("/").unwrap());
        assert!(staged.is_file(), "{dtags} {entry:?}: {}", staged.display());
        let notes: Vec<&str> = stderr
            .lines()
            .filter(|l| l.contains("ld.so does not search this entry"))
            .collect();
        // TASK-783, TASK-1022. `graph` prints the same line on stderr. Its JSON report has the line
        // in `notes`, and its text report has nothing of it.
        for format in ["text", "json"] {
            let graph = Command::new(bin)
                .args(["graph", "--format", format, &p("app/app")])
                .output()
                .expect("run");
            let (out, err) = (
                String::from_utf8_lossy(&graph.stdout),
                String::from_utf8_lossy(&graph.stderr),
            );
            assert!(graph.status.success(), "{dtags} {entry:?}: {err}");
            let printed: Vec<&str> = err.lines().collect();
            assert_eq!(printed, notes, "{dtags} {entry:?} {format}");
            if format == "text" {
                assert!(!out.contains("does not search"), "{dtags} {entry:?}: {out}");
                continue;
            }
            let report: serde_json::Value = serde_json::from_str(&out).unwrap();
            let bare = notes.iter().map(|n| n.strip_prefix("note: ").unwrap());
            let bare: Vec<&str> = bare.collect();
            assert_eq!(report["notes"], serde_json::json!(bare), "{entry:?}");
            assert_eq!(report["warnings"], serde_json::json!([]), "{entry:?}");
        }
        match note {
            None => assert!(notes.is_empty(), "{dtags} {entry:?}: {stderr}"),
            Some(start) => {
                assert_eq!(notes.len(), 1, "{dtags} {entry:?}: {stderr}");
                let line = notes[0];
                let app = p("app/app");
                assert!(
                    line.starts_with(&format!("note: {app} {start}"))
                        || line.starts_with(&format!("note: {start} {app}")),
                    "{dtags} {entry:?}: {line}"
                );
                assert!(
                    line.ends_with("so `libfoo.so` loads only through the image's ld.so.cache"),
                    "{dtags} {entry:?}: {line}"
                );
            }
        }
    }
}

#[test]
fn a_cpu_platform_copy_gets_a_note_or_a_hint_and_packs_as_before() {
    // decision-018: `$PLATFORM` is read as `x86_64`, so the same library stages, or the same
    // pack fails, as before. A copy under a name glibc picks on some Intel CPUs earns one line.
    if !cfg!(target_arch = "x86_64") {
        skip_optional("glibc swaps `$PLATFORM` for a CPU name only on x86_64");
        return;
    }
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    // (the directories that hold a copy of the library, the pack's exit code, the line.)
    let cases: [(&[&str], i32, &str); 2] = [
        (&["x86_64", "haswell"], 0, "note: `libfoo.so` ships from "),
        (&["haswell"], 1, "note: `libfoo.so` is in "),
    ];
    for (copies, code, start) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().canonicalize().unwrap();
        let p = |name: &str| dir.join(name).to_str().unwrap().to_string();
        for copy in copies {
            let lib = format!("app/{copy}/libfoo.so");
            foo_app(
                &dir,
                &lib,
                None,
                "app/app",
                "-Wl,--enable-new-dtags",
                "$ORIGIN/$PLATFORM",
            );
        }

        let rootfs = dir.join("rootfs");
        let pack = Command::new(bin)
            .args(["pack", "-n", "-o", rootfs.to_str().unwrap(), &p("app/app")])
            .output()
            .expect("run");
        let stderr = String::from_utf8_lossy(&pack.stderr);
        assert_eq!(pack.status.code(), Some(code), "{copies:?}: {stderr}");
        let lines: Vec<&str> = stderr.lines().filter(|l| l.starts_with(start)).collect();
        assert_eq!(lines.len(), 1, "{copies:?}: {stderr}");
        let haswell = p("app/haswell");
        if code == 0 {
            // Staged where it always was, and only that copy.
            let staged = |copy: &str| {
                rootfs.join(
                    dir.strip_prefix("/")
                        .unwrap()
                        .join(format!("app/{copy}/libfoo.so")),
                )
            };
            assert!(staged("x86_64").is_file(), "{stderr}");
            assert!(!staged("haswell").exists(), "{stderr}");
            assert!(
                lines[0].contains(&format!("loads the copy in {haswell} instead")),
                "{}",
                lines[0]
            );
        } else {
            assert!(
                lines[0].starts_with(&format!("{start}{haswell}, which RUNPATH entry")),
                "{}",
                lines[0]
            );
            assert!(
                stderr.contains("cannot pack: unresolved dependencies: \"libfoo.so\""),
                "{stderr}"
            );
        }
    }
}

// A glibc library added to a musl image names no loader, so only what it loads shows its libc. It
// would stage `libc.so.6` beside musl's loader and never load, so the pack fails (plan 025, D9).
#[test]
fn a_glibc_library_added_to_a_musl_image_is_refused() {
    if !tool_available("musl-gcc") {
        skip_required("no musl-gcc");
        return;
    }
    if !tool_available("cc") {
        skip_required("no cc");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let app = build_musl_app(&dir);
    std::fs::write(
        dir.join("bar.c"),
        "#include <stdio.h>\nvoid bar(void){puts(\"bar\");}",
    )
    .unwrap();
    let lib = dir.join("libbar.so");
    cc(&[
        "-shared",
        "-fPIC",
        "-o",
        lib.to_str().unwrap(),
        dir.join("bar.c").to_str().unwrap(),
    ]);
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "-n", "-o"])
        .arg(dir.join("out"))
        .arg("--add-binary")
        .arg(&lib)
        .arg(&app)
        .output()
        .expect("run scratchsmith");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains(&format!(
            "--add-binary {} loads glibc: it needs `GLIBC_",
            lib.display()
        )) && stderr.contains(&format!(
            "and {} uses musl. Pack programs and libraries of one libc in one image.",
            app.display()
        )),
        "{stderr}"
    );
}

// TASK-971. Each program of a musl image can open an added library, and musl then searches the search
// path of that program too. Checked by musl's own loader, in the image.
#[test]
fn an_added_musl_library_gets_what_each_program_leads_it_to() {
    if !tool_available("musl-gcc") {
        skip_required("no musl-gcc");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let at = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    for sub in ["own", "tools"] {
        std::fs::create_dir(at(sub)).unwrap();
    }
    std::fs::write(at("dep.c"), "int dep(void){return DEP;}").unwrap();
    std::fs::write(
        at("plugin.c"),
        "int dep(void);int plugin(void){return dep();}",
    )
    .unwrap();
    std::fs::write(
        at("main.c"),
        "#include <dlfcn.h>\n#include <stdio.h>\n\
         int main(int c,char**v){void*h=dlopen(v[1],RTLD_NOW);if(!h){puts(dlerror());return 9;}\
         return ((int(*)(void))dlsym(h,\"plugin\"))();}",
    )
    .unwrap();
    for (sub, value) in [("own", 1), ("tools", 2)] {
        let value = format!("-DDEP={value}");
        let lib = at(&format!("{sub}/libdep.so"));
        let soname = "-Wl,-soname,libdep.so";
        musl_gcc(&["-shared", "-fPIC", soname, &value, "-o", &lib, &at("dep.c")]);
    }
    let (plugin, dep) = (at("plugin.so"), at("own/libdep.so"));
    musl_gcc(&["-shared", "-fPIC", "-o", &plugin, &at("plugin.c"), &dep]);
    let program = |name: &str, sub: &str| {
        let rpath = format!("-Wl,-rpath,{}", at(sub));
        musl_gcc(&["-o", &at(name), &at("main.c"), &rpath]);
        dir.join(name)
    };
    let (none, own) = (program("none", "no"), program("own/app", "own"));
    let tool = program("tools/app", "tools");
    let pack = |app: &Path, more: &[&str]| {
        let rootfs = dir.join("rootfs");
        let _ = std::fs::remove_dir_all(&rootfs);
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "-n", "-o"])
            .arg(&rootfs)
            .args(["--add-binary", &plugin, "--add-binary"])
            .arg(&tool)
            .args(more)
            .arg(app)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(0), "{stderr}");
        std::fs::create_dir_all(rootfs.join("proc")).unwrap();
        let has = |sub: &str| {
            let lib = dir.join(sub).join("libdep.so");
            rootfs.join(lib.strip_prefix("/").unwrap()).exists()
        };
        let runs = |app: &Path| {
            let out = in_rootfs(&rootfs, app).arg(&plugin).output().unwrap();
            chroot_available().then(|| out.status.code().unwrap())
        };
        ((has("own"), has("tools")), runs(app), runs(&tool))
    };
    if !chroot_available() {
        skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    let ran = |code| chroot_available().then_some(code);
    // Only the added program leads to a copy. Through 2.7.5, the pack failed.
    assert_eq!(pack(&none, &[]), ((false, true), ran(9), ran(2)));
    // The two programs lead to two copies.
    assert_eq!(pack(&own, &[]), ((true, true), ran(1), ran(2)));
    // The copy for the added program must not refuse what packs without it.
    let other = format!("{}:{}", at("dep.c"), at("tools/libdep.so"));
    let (_, packed, _) = pack(&own, &["--add-file", &other]);
    assert_eq!(packed, ran(1));
    // Nor a link to it.
    std::fs::rename(at("tools/libdep.so"), at("libdep.so.1")).unwrap();
    std::os::unix::fs::symlink("../libdep.so.1", at("tools/libdep.so")).unwrap();
    assert_eq!(pack(&own, &[]), ((true, true), ran(1), ran(2)));
    let (_, packed, _) = pack(&own, &["--add-file", &other]);
    assert_eq!(packed, ran(1));
}

// TASK-1198. No CPU has the level `none`, so the loader of each image must take the baseline, and a
// copy with no baseline still loads. The holder of `glibc-hwcaps` is listed for `ldconfig` to mark the
// copies.
#[test]
#[allow(clippy::too_many_lines)] // one table
fn the_loader_takes_the_baseline_and_not_a_hwcaps_copy_of_another_level() {
    if !cc_available() {
        return skip_required("no C compiler");
    }
    if !chroot_available() {
        return skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let at = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    std::fs::create_dir_all(at("a/glibc-hwcaps/none")).unwrap();
    for sub in [
        "aa",
        "b",
        "e/glibc-hwcaps/none",
        "h/glibc-hwcaps",
        "k/glibc-hwcaps/none",
    ] {
        std::fs::create_dir_all(at(sub)).unwrap();
    }
    std::fs::write(at("lib.c"), "int value(void){return VALUE;}").unwrap();
    std::fs::write(
        at("main.c"),
        "#include <dlfcn.h>\nint main(void){void*h=dlopen(\"libv.so\",RTLD_NOW);\
         return h?((int(*)(void))dlsym(h,\"value\"))():9;}",
    )
    .unwrap();
    let (copy, baseline) = (at("a/glibc-hwcaps/none/libv.so"), at("b/libv.so"));
    let (target, own) = (at("aa/libv.so"), at("k/libv.so"));
    for (lib, value) in [(&copy, 3), (&target, 3), (&baseline, 4), (&own, 4)] {
        let (soname, value) = ("-Wl,-soname,libv.so", format!("-DVALUE={value}"));
        cc(&["-shared", "-fPIC", soname, &value, "-o", lib, &at("lib.c")]);
    }
    let link = |to: &str, name: &str| {
        std::os::unix::fs::symlink(to, at(name)).unwrap();
        at(name)
    };
    let linked = link("../../../aa/libv.so", "e/glibc-hwcaps/none/libv.so");
    let linked_dir = link("../../aa", "h/glibc-hwcaps/none") + "/libv.so";
    let to_own = link("../../libv.so", "k/glibc-hwcaps/none/libv.so");
    // The image lacks this link, so the library behind it comes from the cache.
    link("b", "l");
    let program =
        |name: &str, more: &[&str]| cc(&[&["-o", &at(name), &at("main.c")], more].concat());
    let rpath = |sub: &str| format!("-Wl,-rpath,{}", at(sub));
    program("app", &["-ldl"]);
    program("bare", &[&rpath("l"), "-ldl"]);
    let needs = "-Wl,--no-as-needed";
    program("tool", &[&rpath("b"), needs, &baseline, "-ldl"]);
    program(
        "level",
        &[&rpath("a/glibc-hwcaps/none"), needs, &copy, "-ldl"],
    );
    let pack_with = |app: &str, includes: &[&str], added: Option<&str>, holder: &str| {
        let rootfs = dir.join("rootfs");
        let _ = std::fs::remove_dir_all(&rootfs);
        let opts = PackOptions {
            includes: includes.iter().map(ToString::to_string).collect(),
            add_binaries: added
                .map(|path| scratchsmith::stager::AddFile::parse(path).unwrap())
                .into_iter()
                .collect(),
            ..Default::default()
        };
        let app = dir.join(app);
        let report = scratchsmith::pack::stage_only(&app, &rootfs, &opts).unwrap();
        let warned = report
            .warnings
            .iter()
            .any(|w| w.contains(r#" for "libv.so""#));
        std::fs::create_dir_all(rootfs.join("proc")).unwrap();
        let ran = in_rootfs(&rootfs, &app).output().unwrap();
        let conf = std::fs::read_to_string(rootfs.join("etc/ld.so.conf")).unwrap();
        let marks = conf.lines().any(|line| line == at(holder));
        (ran.status.code(), warned, marks)
    };
    let pack = |includes: &[&str], holder| pack_with("app", includes, None, holder);
    let (first, alone) = ((Some(4), false, true), (Some(3), true, false));
    assert_eq!(pack(&[&copy, &baseline], "a"), first);
    assert_eq!(pack(&[&copy], "a"), alone);
    // The copy is a link, or its level directory is one.
    assert_eq!(pack(&[&linked, &baseline], "e"), first);
    assert_eq!(pack(&[&linked], "e"), alone);
    assert_eq!(pack(&[&linked_dir, &baseline], "h"), first);
    assert_eq!(pack(&[&linked_dir], "h"), alone);
    // Without a soname, the cache holds the name of each file and link.
    for sub in ["n/glibc-hwcaps/none", "o", "p/glibc-hwcaps/none"] {
        std::fs::create_dir_all(at(sub)).unwrap();
    }
    for (lib, value) in [
        ("n/glibc-hwcaps/none/libv.so.1.2", 3),
        ("aa/libv-none.so", 3),
        ("o/libv.so.1.0", 4),
    ] {
        let value = format!("-DVALUE={value}");
        cc(&["-shared", "-fPIC", &value, "-o", &at(lib), &at("lib.c")]);
    }
    let versioned = link("libv.so.1.2", "n/glibc-hwcaps/none/libv.so");
    let other_name = link("../../../aa/libv-none.so", "p/glibc-hwcaps/none/libv.so");
    let no_soname = link("libv.so.1.0", "o/libv.so");
    let unmarked = (Some(4), false, false);
    assert_eq!(pack(&[&versioned, &no_soname], "n"), unmarked);
    assert_eq!(pack(&[&other_name, &no_soname], "p"), unmarked);
    // A link to the baseline itself is no copy.
    assert_eq!(pack(&[&to_own], "k"), (Some(4), false, true));
    // The program finds a bare name through the cache, so each CPU gets the baseline.
    let bare = pack_with("bare", &[&copy, "libv.so"], None, "a");
    assert_eq!(bare, (Some(4), false, false));
    // A copy that a program needs by its own RUNPATH.
    assert_eq!(pack_with("level", &[], None, "a"), alone);
    // An added file does not count as the baseline, but a library that it needs does.
    assert_eq!(pack_with("app", &[&copy], Some(&baseline), "a"), alone);
    assert_eq!(pack_with("app", &[&copy], Some(&at("tool")), "a"), first);
}

// TASK-985. musl finds a loaded library again by its file, so the image needs the path that leads there.
#[test]
fn a_musl_library_that_is_needed_back_is_found_at_its_other_path() {
    if !tool_available("musl-gcc") {
        skip_required("no musl-gcc");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let at = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    for sub in ["plugins", "deps"] {
        std::fs::create_dir(at(sub)).unwrap();
    }
    std::os::unix::fs::symlink("plugins", at("link")).unwrap();
    let write = |name: &str, code: &str| std::fs::write(at(name), code).unwrap();
    write("empty.c", "");
    write("dep.c", "int dep(void){return 6;}");
    write("plugin.c", "int dep(void);int plugin(void){return dep();}");
    write(
        "main.c",
        "#include <dlfcn.h>\n#include <stdio.h>\n\
         int main(int c,char**v){void*h=dlopen(v[1],RTLD_NOW);if(!h){puts(dlerror());return 9;}\
         return ((int(*)(void))dlsym(h,\"plugin\"))();}",
    );
    let (plugin, dep, app) = (at("plugins/libplugin.so"), at("deps/libdep.so"), at("app"));
    let rpath = |sub: &str| format!("-Wl,-rpath,{}", at(sub));
    let shared = ["-shared", "-fPIC", "-Wl,--no-as-needed", "-o"];
    let soname = "-Wl,-soname,libplugin.so";
    let lib = |out: &str, more: &[&str]| musl_gcc(&[&shared[..], &[out], more].concat());
    lib(&plugin, &[soname, &at("empty.c")]);
    lib(&dep, &[&at("dep.c"), &plugin, &rpath("plugins")]);
    lib(&plugin, &[soname, &at("plugin.c"), &dep, &rpath("deps")]);
    musl_gcc(&["-o", &app, &at("main.c")]);
    let runs = chroot_available();
    if !runs {
        skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    let pack = |added: &str| {
        let rootfs = dir.join("rootfs");
        let _ = std::fs::remove_dir_all(&rootfs);
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "-n", "-o"])
            .arg(&rootfs)
            .args(["--add-binary", added, &app])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{stderr}");
        let back = rootfs.join(&plugin[1..]);
        assert!(back.symlink_metadata().unwrap().is_symlink());
        if runs {
            std::fs::create_dir_all(rootfs.join("proc")).unwrap();
            let mut ran = in_rootfs(&rootfs, Path::new(&app));
            let ran = ran.arg(added).output().unwrap();
            let stdout = String::from_utf8_lossy(&ran.stdout);
            assert_eq!(ran.status.code(), Some(6), "{stdout}");
        }
    };
    // Through a link to its directory.
    pack(&at("link/libplugin.so"));
    // The link cannot be made.
    let file = format!("{}:{}", at("main.c"), at("plugins"));
    let added = at("link/libplugin.so");
    let start = format!(
        "a library that {added} loads needs it back from {plugin}. Another file or link is in the way"
    );
    // The second one is a link that leads to nothing.
    std::os::unix::fs::symlink("/nowhere", at("dangling")).unwrap();
    for (i, file) in [file, format!("{}:{plugin}", at("dangling"))]
        .iter()
        .enumerate()
    {
        let mode = ["--symlinks", "preserve", "--add-binary"];
        let args = [&mode[..], &[&added, "--add-file", file, &app]].concat();
        let args: Vec<_> = args.iter().map(AsRef::as_ref).collect();
        let report = pack_rootfs(&dir.join(format!("blocked{i}")), &args).unwrap();
        let warnings = report["warnings"].as_array().unwrap().iter();
        let mut warnings = warnings.map(|w| w.as_str().unwrap());
        assert!(warnings.any(|w| w.starts_with(&start)), "{report}");
    }
    // Through a link in another directory.
    let versioned = at("libplugin-1.so");
    std::fs::rename(&plugin, &versioned).unwrap();
    std::os::unix::fs::symlink("../libplugin-1.so", &plugin).unwrap();
    pack(&versioned);
}

// TASK-1015, TASK-1012. The image can have an added library as a library of a program too.
#[test]
fn a_musl_library_that_a_program_loads_too_is_there_once_or_warned_of() {
    if !tool_available("musl-gcc") {
        skip_required("no musl-gcc");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let at = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    std::fs::create_dir(at("lib")).unwrap();
    std::os::unix::fs::symlink("lib", at("link")).unwrap();
    std::fs::write(at("dep.c"), "int dep(void){return 6;}").unwrap();
    std::fs::write(at("empty.c"), "int main(void){return 0;}").unwrap();
    std::fs::write(
        at("tool.c"),
        "#include <dlfcn.h>\nint dep(void);\
         int main(int c,char**v){return c>1&&!dlopen(v[1],RTLD_NOW)?9:dep();}",
    )
    .unwrap();
    let (lib, app) = (at("lib/libdep.so"), at("app"));
    let soname = "-Wl,-soname,libdep.so";
    musl_gcc(&["-shared", "-fPIC", soname, "-o", &lib, &at("dep.c")]);
    musl_gcc(&["-o", &app, &at("empty.c")]);
    let tool = |sub: &str| {
        let rpath = format!("-Wl,-rpath,{}", at(sub));
        musl_gcc(&["-o", &at("tool"), &at("tool.c"), &lib, &rpath]);
    };
    let runs = chroot_available();
    if !runs {
        skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    let pack = |added: &str| {
        let rootfs = dir.join("rootfs");
        let _ = std::fs::remove_dir_all(&rootfs);
        let args = ["--add-binary", &at("tool"), "--add-binary", added, &app];
        let report = pack_rootfs(&rootfs, &args.map(AsRef::as_ref)).unwrap();
        if runs {
            std::fs::create_dir_all(rootfs.join("proc")).unwrap();
            let mut ran = in_rootfs(&rootfs, Path::new(&at("tool")));
            assert_eq!(ran.arg(added).output().unwrap().status.code(), Some(6));
        }
        let warnings = report["warnings"].as_array().unwrap().iter();
        let warnings: Vec<_> = warnings.map(|w| w.as_str().unwrap().to_owned()).collect();
        warnings
    };
    tool("lib");
    assert_eq!(pack(&lib), [] as [&str; 0]);
    let linked = at("link/libdep.so");
    let start = format!("the image has {lib} a second time at {linked}, ");
    let warnings = pack(&linked);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].starts_with(&start), "{warnings:?}");
    // musl knows a file by its device and inode, so a hard link is the same one (TASK-1030).
    let hard = at("hard.so");
    std::fs::hard_link(&lib, &hard).unwrap();
    let warnings = pack(&hard);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    let start_hard = start.replace(&linked, &hard);
    assert!(warnings[0].starts_with(&start_hard), "{warnings:?}");
    // The program finds the library at the added path.
    tool("link");
    assert_eq!(pack(&linked), [] as [&str; 0]);
    // Only another added library needs it, and the program opens both.
    std::fs::write(
        at("opener.c"),
        "#include <dlfcn.h>\n\
         int main(int c,char**v){void*a=dlopen(v[1],RTLD_NOW),*b=dlopen(v[2],RTLD_NOW);\
         return !a||!b?9:dlsym(a,\"dep\")==dlsym(b,\"dep\");}",
    )
    .unwrap();
    std::fs::write(at("plugin.c"), "int dep(void);int p(void){return dep();}").unwrap();
    let (plugin, opener) = (at("plugin.so"), at("opener"));
    let rpath = format!("-Wl,-rpath,{}", at("lib"));
    musl_gcc(&[
        "-shared",
        "-fPIC",
        "-o",
        &plugin,
        &at("plugin.c"),
        &lib,
        &rpath,
    ]);
    musl_gcc(&["-o", &opener, &at("opener.c")]);
    for (added, same) in [(&linked, false), (&lib, true)] {
        let rootfs = dir.join(format!("plugin-{same}"));
        let args = ["--add-binary", &plugin, "--add-binary", added, &opener];
        let report = pack_rootfs(&rootfs, &args.map(AsRef::as_ref)).unwrap();
        let mut warnings = report["warnings"].as_array().unwrap().iter();
        let is_twin = |w: &serde_json::Value| w.as_str().unwrap().starts_with(&start);
        assert_eq!(warnings.any(is_twin), !same, "{report}");
        if runs {
            std::fs::create_dir_all(rootfs.join("proc")).unwrap();
            let mut ran = in_rootfs(&rootfs, Path::new(&opener));
            let ran = ran.args([&plugin, added]).output().unwrap();
            assert_eq!(ran.status.code(), Some(same.into()));
        }
    }
}

// musl hands on the RUNPATH of each object to all below, after LD_LIBRARY_PATH, and never looks at a
// DT_SONAME.
#[test]
fn a_second_copy_is_warned_of_as_musl_searches() {
    if !tool_available("musl-gcc") {
        skip_required("no musl-gcc");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let at = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    std::fs::create_dir(at("lib")).unwrap();
    std::os::unix::fs::symlink("lib", at("link")).unwrap();
    let build = |name: &str, code: &str, args: &[&str]| {
        let source = at("source.c");
        std::fs::write(&source, code).unwrap();
        let out = at(name);
        musl_gcc(&[&["-o", &out, &source, "-Wl,--no-as-needed"], args].concat());
        out
    };
    let shared = ["-shared", "-fPIC", "-Wl,--allow-shlib-undefined"];
    let library = |name: &str, code: &str, args: &[&str]| {
        let soname = format!("-Wl,-soname,{}", name.rsplit('/').next().unwrap());
        build(name, code, &[&shared[..], &[&soname], args].concat())
    };
    let dep = library("lib/libdep.so", "int dep(void){return 1;}", &[]);
    let mid = library(
        "lib/libmid.so",
        "int dep(void);int mid(void){return dep();}",
        &[&dep],
    );
    let linked = at("link/libdep.so");
    // Opens each file, and tells whether the last one brings a second `dep`.
    let opens = "#include <dlfcn.h>\n\
                 int main(int c,char**v){void*h=dlopen(0,RTLD_NOW),*a=dlsym(h,\"dep\");\
                 for(int i=1;i<c;i++){if(!(h=dlopen(v[i],RTLD_NOW)))return 9;if(!a)a=dlsym(h,\"dep\");}\
                 return a!=dlsym(h,\"dep\");}";
    let allow = "-Wl,--allow-shlib-undefined";
    let (new, old) = ("-Wl,--enable-new-dtags", "-Wl,--disable-new-dtags");
    let to = |sub: &str| format!("-Wl,-rpath,{}", at(sub));
    let runs = chroot_available();
    if !runs {
        skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    // The warnings of a pack, with whether `program` has two copies once it has opened the files.
    let check = |args: &[&str], program: &str, opened: &[&str], env: &str, twice: bool| {
        let rootfs = dir.join("rootfs");
        let _ = std::fs::remove_dir_all(&rootfs);
        let args: Vec<_> = args.iter().map(AsRef::as_ref).collect();
        let report = pack_rootfs(&rootfs, &args).unwrap();
        let start = format!(
            "the image has {dep} a second time at {linked}, which leads to the same file on the host. \
             So {program} can load both copies, by opening {linked}."
        );
        let mut warnings = report["warnings"].as_array().unwrap().iter();
        let warned = warnings.any(|w| w.as_str().unwrap().starts_with(&start));
        assert_eq!(warned, twice, "{report}");
        if runs {
            std::fs::create_dir_all(rootfs.join("proc")).unwrap();
            let mut ran = in_rootfs(&rootfs, Path::new(program));
            if !env.is_empty() {
                ran.env("LD_LIBRARY_PATH", env);
            }
            let ran = ran.args(opened).output().unwrap();
            assert_eq!(ran.status.code(), Some(twice.into()), "{ran:?}");
        }
    };
    let app = |sub: &str, tags: &str| build("app", opens, &[&mid, allow, tags, &to(sub)]);
    for tags in [new, old] {
        let app = app("lib", tags);
        check(&["--add-binary", &linked, &app], &app, &[&linked], "", true);
    }
    // LD_LIBRARY_PATH leads to the added copy first, so there is no other one.
    let program = app("lib", new);
    let env = format!("LD_LIBRARY_PATH=:{}", at("link"));
    let args = ["--env", &env, "--add-binary", &linked, &program];
    check(&args, &program, &[&linked], &at("link"), false);
    // An empty entry is not the working directory.
    let here = format!("{dep}:/libdep.so");
    let args = ["--env", "LD_LIBRARY_PATH=:", "--add-file", &here];
    let args = [&args[..], &["--add-binary", &linked, &program]].concat();
    check(&args, &program, &[&linked], ":", true);
    // musl ignores a RUNPATH with another token, and goes on with those above.
    let odd = format!("-Wl,-rpath,/$LIB:{}", at("link"));
    let odd = library("lib/libodd.so", "", &[&dep, new, &odd]);
    let program = build("app", opens, &[&odd, allow, new, &to("lib")]);
    let args = ["--add-binary", &linked, &program];
    check(&args, &program, &[&linked], "", true);
    // Another added program leads the plugin to the library, and the packed one opens nothing.
    let plugin = library("plugin.so", "", &[&mid]);
    let packed = build("empty", "int main(void){return 0;}", &[]);
    let tool = build("tool", opens, &[&to("lib")]);
    let added = ["--add-binary", &plugin, "--add-binary", &linked];
    let args = [&added[..], &["--add-binary", &tool, &packed]].concat();
    check(&args, &tool, &[&plugin, &linked], "", true);
    // The plugin can name a loader.
    let loader =
        "const char i[] __attribute__((section(\".interp\")))=\"/lib/ld-musl-x86_64.so.1\";";
    library("plugin.so", loader, &[&mid, &to("lib")]);
    let args = [&added[..], &[&tool]].concat();
    check(&args, &tool, &[&plugin, &linked], "", true);
    // A library with the DT_SONAME `libdep.so` under another name does not answer to it.
    let named = library("lib/libnamed.so", "", &[]);
    let program = build("app", opens, &[&named, &mid, allow, &to("lib")]);
    library("lib/libnamed.so", "", &["-Wl,-soname,libdep.so"]);
    check(
        &["--add-binary", &linked, &program],
        &program,
        &[&linked],
        "",
        true,
    );
}

// A library that names a loader must also find all that it needs as a program, whatever a program that
// opens it finds.
#[test]
fn an_added_musl_library_that_starts_must_find_its_libraries_alone() {
    if !tool_available("musl-gcc") {
        skip_required("no musl-gcc");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let at = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    std::fs::write(at("dep.c"), "int dep(void){return 1;}").unwrap();
    std::fs::write(
        at("both.c"),
        "const char i[] __attribute__((section(\".interp\")))=\"/lib/ld-musl-x86_64.so.1\";\
         int dep(void);int both(void){return dep();}",
    )
    .unwrap();
    std::fs::write(at("main.c"), "int main(void){return 0;}").unwrap();
    for sub in ["own", "alone"] {
        std::fs::create_dir(at(sub)).unwrap();
        let lib = at(&format!("{sub}/libdep.so"));
        let soname = "-Wl,-soname,libdep.so";
        musl_gcc(&["-shared", "-fPIC", soname, "-o", &lib, &at("dep.c")]);
    }
    let rpath = |sub: &str| format!("-Wl,-rpath,{}", at(sub));
    let app = at("app");
    musl_gcc(&["-o", &app, &at("main.c"), &rpath("own")]);
    let pack = |sub: &str| {
        let (both, dep) = (at("both.so"), at("own/libdep.so"));
        let (source, rpath) = (at("both.c"), rpath(sub));
        musl_gcc(&["-shared", "-fPIC", "-o", &both, &source, &dep, &rpath]);
        let info = read_elf_info(Path::new(&both)).unwrap();
        assert!(info.is_musl() && !info.pie, "{info:?}");
        let rootfs = dir.join(format!("rootfs-{sub}"));
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "-n", "-o"])
            .arg(&rootfs)
            .args(["--add-binary", &both, &app])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        let lib = rootfs.join(&at(sub)[1..]).join("libdep.so");
        (out.status.code(), stderr, lib.exists())
    };
    let (code, stderr, ..) = pack("no");
    assert_eq!(code, Some(1), "{stderr}");
    let missing = "unresolved dependencies: \"libdep.so\"";
    assert!(stderr.contains(missing), "{stderr}");
    let (code, stderr, has_dep) = pack("alone");
    assert_eq!((code, has_dep), (Some(0), true), "{stderr}");
}

// TASK-705: the other direction. A musl library needs `libc.so`, which on a glibc host is a linker
// script or missing, so the resolver's own error names neither libc.
#[test]
fn a_musl_library_added_to_a_glibc_image_is_refused() {
    if !tool_available("musl-gcc") {
        skip_required("no musl-gcc");
        return;
    }
    if !tool_available("cc") {
        skip_required("no cc");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    std::fs::write(
        dir.join("bar.c"),
        "#include <stdio.h>\nvoid bar(void){puts(\"bar\");}",
    )
    .unwrap();
    std::fs::write(dir.join("main.c"), "int main(void){return 0;}").unwrap();
    let lib = dir.join("libbar.so");
    musl_gcc(&[
        "-shared",
        "-fPIC",
        "-o",
        lib.to_str().unwrap(),
        dir.join("bar.c").to_str().unwrap(),
    ]);
    let app = dir.join("app");
    cc(&[
        dir.join("main.c").to_str().unwrap(),
        "-o",
        app.to_str().unwrap(),
    ]);
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "-n", "-o"])
        .arg(dir.join("out"))
        .arg("--add-binary")
        .arg(&lib)
        .arg(&app)
        .output()
        .expect("run scratchsmith");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains(&format!(
            "--add-binary {} needs `libc.so`, the name of musl's C library, and {} uses glibc. \
             Pack programs and libraries of one libc in one image",
            lib.display(),
            app.display()
        )),
        "{stderr}"
    );
    assert!(!stderr.contains("Rebuild the binary"), "{stderr}");
}

// TASK-278 (decision-045, Option A): a shared library added to a musl image resolves by musl's
// rules, as the program that dlopen's it sees them. Its dependency is reached only through the
// program's RUNPATH, which musl passes down to a dlopen'd library and glibc's walk of the library
// alone never searches. The packed image dlopen's it and calls through to the dependency.
#[test]
fn a_library_added_to_a_musl_image_resolves_by_musl_rules_and_loads() {
    if !tool_available("musl-gcc") {
        skip_required("no musl-gcc");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let deps = dir.join("deps");
    let plug_dir = dir.join("plug");
    std::fs::create_dir(&deps).unwrap();
    std::fs::create_dir(&plug_dir).unwrap();
    std::fs::write(dir.join("dep.c"), "int dep(void){return 7;}").unwrap();
    std::fs::write(
        dir.join("plug.c"),
        "extern int dep(void);int plug(void){return dep()+2;}",
    )
    .unwrap();
    std::fs::write(
        dir.join("main.c"),
        "#include <dlfcn.h>\n#include <stdio.h>\n\
         int main(void){void*h=dlopen(\"/plugins/libplug.so\",RTLD_NOW);\
         if(!h){fprintf(stderr,\"%s\\n\",dlerror());return 2;}\
         int(*f)(void)=(int(*)(void))dlsym(h,\"plug\");\
         printf(\"%d\\n\",f());return f()==9?0:1;}",
    )
    .unwrap();
    musl_gcc(&[
        "-shared",
        "-fPIC",
        "-Wl,-soname,libdep.so.1",
        "-o",
        deps.join("libdep.so.1").to_str().unwrap(),
        dir.join("dep.c").to_str().unwrap(),
    ]);
    let plug = plug_dir.join("libplug.so");
    musl_gcc(&[
        "-shared",
        "-fPIC",
        "-o",
        plug.to_str().unwrap(),
        dir.join("plug.c").to_str().unwrap(),
        "-L",
        deps.to_str().unwrap(),
        "-l:libdep.so.1",
    ]);
    let app = dir.join("app");
    let rpath = format!("-Wl,-rpath,{}", deps.display());
    musl_gcc(&[
        "-Wl,--enable-new-dtags",
        &rpath,
        dir.join("main.c").to_str().unwrap(),
        "-o",
        app.to_str().unwrap(),
    ]);

    let rootfs = dir.join("rootfs");
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "-n", "-o"])
        .arg(&rootfs)
        .arg("--add-binary")
        .arg(format!("{}:/plugins/libplug.so", plug.display()))
        .arg(&app)
        .output()
        .expect("run scratchsmith");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    // The 2.3.0 note about glibc's rules is gone.
    assert!(!stderr.contains("glibc's search rules"), "{stderr}");
    assert!(
        walk_contains(&rootfs, "libdep.so.1"),
        "the added library's dependency should be staged"
    );

    if !chroot_available() {
        skip_required("no unprivileged user namespace for `unshare -r chroot`");
        return;
    }
    std::fs::create_dir_all(rootfs.join("proc")).unwrap();
    let out = in_rootfs(&rootfs, &app).output().expect("run unshare");
    assert!(
        out.status.success(),
        "the packed musl program could not load its plugin: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "9\n");
}

// A glibc-only option is a usage refusal (exit 2) for a musl binary, from the command line, the
// config's base or a selected profile, and each message says where to remove it (plan 025, D5
// and D6). A musl pack never runs ldconfig: a failing one on PATH does not stop it (D7).
#[test]
fn a_musl_pack_refuses_glibc_only_options_and_runs_no_ldconfig() {
    if !tool_available("musl-gcc") {
        skip_required("no musl-gcc");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let app = build_musl_app(&dir);
    let app_arg = app.to_str().unwrap();
    let config = dir.join("scratchsmith.toml");
    std::fs::write(
        &config,
        "nss = [\"files\"]\n[profile.loc]\nlocale = [\"en_US.UTF-8\"]\n",
    )
    .unwrap();
    let cfg = config.to_str().unwrap();
    let path = fake_tools(&dir, &[("ldconfig", "echo fake ldconfig ran >&2\nexit 1")]);
    let mut n = 0;
    let mut pack = |extra: &[&str]| {
        n += 1;
        let out_dir = dir.join(format!("out{n}"));
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .env("PATH", &path)
            .arg("pack")
            .args(extra)
            .args(["-n", "-o", out_dir.to_str().unwrap(), app_arg])
            .output()
            .expect("run scratchsmith");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let bin = app.display().to_string();
    for (extra, want) in [
        (
            vec!["--nss", "files"],
            format!(
                "--nss selects glibc NSS modules, and {bin} uses musl, which has no NSS. \
                 Drop --nss."
            ),
        ),
        (
            vec!["--locale", "C.UTF-8"],
            format!(
                "--locale compiles glibc locales, and {bin} uses musl, which does not read \
                 them. musl has a built-in C.UTF-8. Drop --locale."
            ),
        ),
        (
            vec!["--config", cfg],
            format!("The `nss` key is set in {cfg}: remove it there."),
        ),
        (
            vec!["--config", cfg, "--profile", "loc", "--nss", "files,dns"],
            "Drop --nss.".to_string(),
        ),
    ] {
        let (code, err) = pack(&extra);
        assert_eq!(code, Some(2), "{extra:?}: {err}");
        assert!(err.contains(&want), "{extra:?}: {err}");
    }
    // A key set only in the selected profile names the profile.
    std::fs::write(&config, "[profile.loc]\nlocale = [\"en_US.UTF-8\"]\n").unwrap();
    let (code, err) = pack(&["--config", cfg, "--profile", "loc"]);
    assert_eq!(code, Some(2), "{err}");
    assert!(
        err.contains(&format!(
            "The `locale` key is set in {cfg} [profile.loc]: remove it there."
        )),
        "{err}"
    );
    // With no glibc-only value, the pack works, and the failing ldconfig never ran.
    let (code, err) = pack(&[]);
    assert_eq!(code, Some(0), "{err}");
    assert!(!err.contains("fake ldconfig ran"), "{err}");
    // The fake is the ldconfig a pack finds: a glibc pack runs it and fails.
    let Some((glibc, _)) = glibc_fixture() else {
        skip_required("no dynamic glibc fixture to pack");
        return;
    };
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .env("PATH", &path)
        .args([
            "pack",
            "-n",
            "-o",
            dir.join("glibc").to_str().unwrap(),
            glibc,
        ])
        .output()
        .expect("run scratchsmith");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && err.contains("fake ldconfig ran"),
        "{err}"
    );
}

// TASK-742. `graph` reports a library of another arch in the words of `pack`, and still exits 0.
#[test]
fn graph_warns_about_a_library_of_another_arch_as_pack_does() {
    if !tool_available("musl-gcc") {
        skip_required("no musl-gcc");
        return;
    }
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(args)
            .output()
            .expect("run scratchsmith");
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{args:?}: {stderr}");
        (String::from_utf8_lossy(&out.stdout).into_owned(), stderr)
    };
    for musl in [true, false] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        // Not at the top of the root, where musl's `$ORIGIN` is empty.
        let dir = root.join("bin");
        std::fs::create_dir(&dir).unwrap();
        let app = if musl {
            build_musl_app(&dir)
        } else {
            build_fixture(&dir, "app", "-Wl,--enable-new-dtags")
        };
        let lib = dir.join("libfoo.so.1");
        let mut bytes = std::fs::read(&lib).unwrap();
        // e_machine is the little-endian u16 at offset 18 of the ELF header.
        bytes[18..20].copy_from_slice(&243u16.to_le_bytes()); // EM_RISCV
        std::fs::write(&lib, bytes).unwrap();
        let app = app.to_str().unwrap();

        let rootfs = dir.join("rootfs");
        let (_, stderr) = run(&["pack", "-n", "-o", rootfs.to_str().unwrap(), app]);
        let of_pack: Vec<_> = stderr
            .lines()
            .filter_map(|line| line.strip_prefix("warning: "))
            .filter(|line| line.contains("which is a 64-bit RISCV library"))
            .collect();
        assert_eq!(of_pack.len(), 1, "musl {musl}: {stderr}");
        let effect = if musl {
            "musl does not check the machine of a library, so the program can fail to start"
        } else {
            "the loader will not load it and the program cannot start"
        };
        assert!(of_pack[0].contains(effect), "{}", of_pack[0]);
        let notice = "This is deprecated, and 3.0 will refuse the library";
        assert!(of_pack[0].contains(notice), "{}", of_pack[0]);

        let mut graphs = vec![vec!["graph", app]];
        if musl {
            let interp = read_elf_info(Path::new(app)).unwrap().interpreter.unwrap();
            let loader = root.join(interp.trim_start_matches('/'));
            std::fs::create_dir_all(loader.parent().unwrap()).unwrap();
            std::fs::copy(&interp, loader).unwrap();
            let root = root.to_str().unwrap();
            graphs.push(vec!["graph", "--sysroot", root, app]);
            let rooted = dir.join("rooted");
            let args = ["pack", "-n", "--sysroot", root, "-o"];
            let (_, err) = run(&[&args[..], &[rooted.to_str().unwrap(), app]].concat());
            assert!(err.contains(&format!("warning: {}\n", of_pack[0])), "{err}");
        }
        for args in graphs {
            let (text, err) = run(&args);
            let line = format!("\nwarning: {}\n", of_pack[0]);
            assert!(text.ends_with(&line), "{args:?}: {text}");
            let deprecated = format!("warning: {}\n", of_pack[0]);
            assert_eq!(err.matches(&deprecated).count(), 1, "{args:?}: {err}");
            let (json, err) = run(&[&args[..], &["--format", "json"]].concat());
            assert_eq!(err.matches(&deprecated).count(), 1, "{args:?}: {err}");
            let report: serde_json::Value = serde_json::from_str(&json).unwrap();
            assert_eq!(report["warnings"], serde_json::json!(of_pack), "{args:?}");
        }
    }
}

// An x86_64 host has no loader for it.
#[test]
fn an_arm64_musl_program_on_an_x86_64_host_says_where_to_pack_it() {
    let loader = "/lib/ld-musl-aarch64.so.1";
    if host_machine() != goblin::elf::header::EM_X86_64 || Path::new(loader).exists() {
        skip_optional("the host has to be x86_64, without musl's loader for arm64");
        return;
    }
    if !tool_available("musl-gcc") {
        skip_required("no musl-gcc");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (source, app) = (tmp.path().join("main.c"), tmp.path().join("app"));
    std::fs::write(&source, "int main(void){return 0;}").unwrap();
    musl_gcc(&[
        &format!("-Wl,--dynamic-linker={loader},-z,max-page-size=65536"),
        "-o",
        app.to_str().unwrap(),
        source.to_str().unwrap(),
    ]);
    let mut bytes = std::fs::read(&app).unwrap();
    bytes[18..20].copy_from_slice(&goblin::elf::header::EM_AARCH64.to_le_bytes());
    std::fs::write(&app, bytes).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "-n", "-o"])
        .args([&tmp.path().join("rootfs"), &app])
        .output()
        .expect("run scratchsmith");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("or name a root of that architecture with --sysroot"),
        "{stderr}"
    );
    assert!(stderr.contains(loader), "{stderr}");
}

// An arm64 library whose DT_NEEDED musl reads and scratchsmith does not, because it has no DT_STRTAB.
// 2.10.0 packed it for an x86_64 musl program with the warning on its machine.
#[test]
fn an_arm64_library_that_musl_reads_in_another_way_only_warns_for_an_x86_64_program() {
    if host_machine() != goblin::elf::header::EM_X86_64 {
        skip_optional("the program has to be an x86_64 one");
        return;
    }
    if !tool_available("musl-gcc") {
        skip_required("no musl-gcc");
        return;
    }
    let mut odd = vec![0u8; 0x300];
    let mut put = |at: usize, bytes: &[u8]| odd[at..at + bytes.len()].copy_from_slice(bytes);
    put(0, b"\x7fELF\x02\x01\x01");
    put(16, &[3, 0, 183, 0, 1]); // ET_DYN, EM_AARCH64
    put(32, &[64]); // e_phoff
    put(52, &[64, 0, 56, 0, 2]); // e_ehsize, e_phentsize, e_phnum
    for (at, head, [offset, size]) in [(64, [1, 6], [0, 0x300]), (120, [2, 6], [0x100, 32])] {
        let head: [u32; 2] = head; // PT_LOAD and PT_DYNAMIC, writable
        put(at, &head.map(u32::to_le_bytes).concat());
        let places: [u64; 6] = [offset, offset, offset, size, size, 8];
        put(at + 8, &places.map(u64::to_le_bytes).concat());
    }
    put(0x100, &[1]); // DT_NEEDED, and then a DT_NULL
    put(0x108, &0x200u64.to_le_bytes());
    put(0x200, b"libgone.so\0");

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let app = build_musl_app(&dir);
    let (lib, plug) = (dir.join("libfoo.so.1"), dir.join("plug.so"));
    std::fs::write(&plug, &odd).unwrap();
    assert!(read_elf_info(&plug).unwrap().musl_fault.is_some());
    let pack = |more: &[&Path]| {
        let rootfs = tempfile::tempdir_in(&dir).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "-n", "-o"])
            .arg(rootfs.path().join("rootfs"))
            .args(more)
            .arg(&app)
            .output()
            .expect("run scratchsmith");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{more:?}: {stderr}");
        let warned = stderr.matches("which is a 64-bit AARCH64 library").count();
        assert_eq!(warned, 1, "{more:?}: {stderr}");
    };
    pack(&[Path::new("--include"), &plug]);
    std::fs::write(&lib, &odd).unwrap();
    pack(&[]);
}

// TASK-1106, TASK-1145. `graph` searches the host's directories beside a musl program outside the root in their
// place, and the same paths under the root last.
#[test]
fn verbose_names_the_directories_beside_a_musl_program_outside_the_root() {
    if !tool_available("musl-gcc") {
        skip_required("no musl-gcc");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let (root, host) = (base.join("root"), base.join("host"));
    let inside = root.join("app");
    for dir in [&host.join("lib"), &inside.join("lib")] {
        std::fs::create_dir_all(dir).unwrap();
    }
    let at = |path: &str| host.join(path).display().to_string();
    let (lib_c, main_c, lib, exe) = (at("lib.c"), at("main.c"), at("lib/libone.so"), at("exe"));
    std::fs::write(&lib_c, "int f(void){return 0;}").unwrap();
    std::fs::write(&main_c, "int main(void){return 0;}").unwrap();
    musl_gcc(&[
        "-shared",
        "-fPIC",
        "-Wl,-soname,libone.so",
        "-o",
        &lib,
        &lib_c,
    ]);
    let runpath = "-Wl,--no-as-needed,-rpath,/opt/x:$ORIGIN/lib:/y/$ORIGIN";
    musl_gcc(&["-o", &exe, &main_c, runpath, &lib]);
    let interp = read_elf_info(Path::new(&exe)).unwrap().interpreter.unwrap();
    let loader = root.join(interp.trim_start_matches('/'));
    std::fs::create_dir_all(loader.parent().unwrap()).unwrap();
    std::fs::copy(&interp, loader).unwrap();
    std::fs::copy(&exe, inside.join("exe")).unwrap();
    std::fs::copy(&lib, inside.join("lib/libone.so")).unwrap();
    // The program's `searches` line: the directories before the system ones, and the end.
    let searches = |exe: &Path, args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["graph", "--verbose"])
            .args(args)
            .arg(exe)
            .output()
            .expect("run scratchsmith");
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{err}");
        let start = format!("verbose: {} searches ", exe.display());
        let line = err.lines().find_map(|line| line.strip_prefix(&start));
        let line = line.unwrap().split_once(" before the system dirs");
        let (before, after) = line.unwrap();
        (before.to_owned(), after.to_owned())
    };
    let sysroot = ["--sysroot", root.to_str().unwrap()];
    // Only the entry that starts with `$ORIGIN`.
    let under = |path: &Path| {
        let under = root.join(path.strip_prefix("/").unwrap());
        under.display().to_string()
    };
    let before = format!(
        "{0}/opt/x, {1}/lib, {0}/y/{1}",
        root.display(),
        host.display()
    );
    let last = format!(", and {} after them", under(&host.join("lib")));
    assert_eq!(searches(Path::new(&exe), &sysroot), (before, last));
    assert_eq!(searches(Path::new(&exe), &[]).1, "");
    assert_eq!(searches(&inside.join("exe"), &sysroot).1, "");
}

// TASK-1145. With a copy beside a musl program outside the root and one in a system dir of the root, `graph`
// shows the one that musl's loader takes. The image has the root, and the program at its own path.
#[test]
fn graph_shows_the_copy_that_musl_takes_for_a_program_outside_the_root() {
    if !tool_available("musl-gcc") {
        return skip_required("no musl-gcc");
    }
    if !chroot_available() {
        return skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let (root, host, image) = (base.join("root"), base.join("host"), base.join("image"));
    let at = |path: &str| base.join(path).display().to_string();
    let copy = |from: &Path, to: &Path| {
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        write_program(to, std::fs::read(from).unwrap());
    };
    let (beside, system) = (host.join("lib/libone.so"), root.join("usr/lib/libone.so"));
    for (lib, code) in [(&beside, 5), (&system, 3)] {
        std::fs::create_dir_all(lib.parent().unwrap()).unwrap();
        std::fs::write(at("f.c"), format!("int f(void){{return {code};}}")).unwrap();
        let soname = "-Wl,-soname,libone.so";
        let lib = lib.to_str().unwrap();
        musl_gcc(&["-shared", "-fPIC", soname, "-o", lib, &at("f.c")]);
    }
    std::fs::write(at("main.c"), "int f(void);int main(void){return f();}").unwrap();
    let under = |path: &Path| image.join(path.strip_prefix("/").unwrap());
    for (search, code) in [
        ("$ORIGIN/lib", 5),
        ("$ORIGIN/lib:/usr/lib", 5),
        ("/none:$ORIGIN/lib", 5),
        ("/usr/lib:$ORIGIN/lib", 3),
        ("$ORIGIN/none", 3),
    ] {
        let exe = host.join("exe");
        let runpath = format!("-Wl,-rpath,{search}");
        let (main, one) = (at("main.c"), beside.to_str().unwrap());
        musl_gcc(&["-o", exe.to_str().unwrap(), &main, &runpath, one]);
        let interp = read_elf_info(&exe).unwrap().interpreter.unwrap();
        let interp = Path::new(&interp);
        for root in [&root, &image] {
            copy(interp, &root.join(interp.strip_prefix("/").unwrap()));
        }
        copy(&system, &image.join("usr/lib/libone.so"));
        copy(&beside, &under(&beside));
        copy(&exe, &under(&exe));
        std::fs::create_dir_all(image.join("proc")).unwrap();
        let ran = in_rootfs(&image, &exe).output().unwrap();
        assert_eq!(ran.status.code(), Some(code), "{search}: {}", text(&ran));
        let graph = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["graph", "--format", "json", "--sysroot"])
            .args([&root, &exe])
            .output()
            .unwrap();
        assert_eq!(graph.status.code(), Some(0), "{}", text(&graph));
        let report: serde_json::Value = serde_json::from_slice(&graph.stdout).unwrap();
        let mut nodes = report["nodes"].as_array().unwrap().iter();
        let node = nodes.find(|node| node["name"] == "libone.so").unwrap();
        let want = if code == 5 { &beside } else { &system };
        assert_eq!(node["id"], want.to_str().unwrap(), "{search}");
        assert_eq!(report["warnings"], serde_json::json!([]), "{search}");
    }
}

// TASK-851. musl's `$ORIGIN` is the text before the last `/` of the path that it opened: empty for
// `/app`, and `/deps/` for a library that the entry `/deps/` finds.
#[test]
fn a_library_through_an_origin_that_musl_reads_as_another_directory_warns() {
    if !tool_available("musl-gcc") {
        skip_required("no musl-gcc");
        return;
    }
    let loader = "/lib/ld-musl-x86_64.so.1";
    if !Path::new(loader).exists() {
        skip_required("no musl loader at /lib/ld-musl-x86_64.so.1");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap().display().to_string();
    let at = |name: &str| format!("{root}/{name}");
    for dir in ["lib", "deps", "deps-x", "sub", "s"] {
        std::fs::create_dir(at(dir)).unwrap();
    }
    std::fs::copy(loader, at("lib/ld-musl-x86_64.so.1")).unwrap();
    std::fs::write(at("lib.c"), "int f(void){return 0;}").unwrap();
    std::fs::write(at("main.c"), "int main(void){return 0;}").unwrap();
    // `out`, which needs the library `needs`.
    let link = |out: &str, needs: Option<&str>, runpath: &str| {
        let runpath = format!("-Wl,--no-as-needed,--allow-shlib-undefined,-rpath,{runpath}");
        let (out, lib, main) = (at(out), at("lib.c"), at("main.c"));
        let mut args = vec!["-o", &out, &runpath];
        args.extend(if out.contains(".so") {
            vec!["-shared", "-fPIC", &lib]
        } else {
            vec![&*main]
        });
        let soname = format!("-Wl,-soname,{}", out.rsplit('/').next().unwrap());
        args.push(&soname);
        let needs = needs.map(at);
        args.extend(needs.as_deref());
        musl_gcc(&args);
        out
    };
    for dir in ["", "sub/", "deps-x/"] {
        link(&format!("{dir}liba.so"), None, "/none");
    }
    let mid = link("deps/libmid.so", Some("deps-x/liba.so"), "$ORIGIN-x");
    let deps = at("deps/");
    let plug = link("plug.so", Some("deps/libmid.so"), &deps);
    let chained = link("chained", Some("deps/libmid.so"), &deps);
    let top = link("top", Some("liba.so"), "$ORIGIN");
    let twice = link("twice", Some("liba.so"), "$ORIGIN:/");
    let below = link("sub/below", Some("sub/liba.so"), "$ORIGIN");
    let heir = link("s/libheir.so", Some("liba.so"), "/none");
    let inherited = link("inherited", Some("s/libheir.so"), "/s:$ORIGIN");
    let plain = link("plain", None, "/none");
    // Read with the prefix of the root, which its loader does not do.
    let prefixed = at(&format!("x/{root}/sub"));
    std::fs::create_dir_all(&prefixed).unwrap();
    std::fs::copy(at("sub/liba.so"), format!("{prefixed}/liba.so")).unwrap();
    let second = link("sub/second", Some("sub/liba.so"), "/x/$ORIGIN");

    let of = |from: &str, dir: &str, reads: &str| {
        format!(
            "warning: {from} needs `liba.so`, found in {dir} through `$ORIGIN`, but musl's loader \
             {reads}. So the program can fail to load it. This is deprecated, and 3.0 will fail if \
             musl's own search finds no copy. Write an absolute directory in place of `$ORIGIN` in \
             the search path that has it."
        )
    };
    // The image gets no other link to a library, and no path file for one found through `$ORIGIN`.
    std::os::unix::fs::symlink("../liba.so", at("lib/liba.so")).unwrap();
    std::fs::create_dir(at("etc")).unwrap();
    std::fs::write(at("etc/ld-musl-x86_64.path"), "/").unwrap();
    let skips = "skips that entry, because `$ORIGIN` is empty there";
    let empty = of(&top, &root, skips);
    let from_program = of(&heir, &root, skips);
    let text = of(
        &mid,
        &at("deps-x"),
        &format!("reads that entry as {deps}-x"),
    );
    let prefix = of(&second, &prefixed, "reads that entry as /x//sub");
    let (one, two) = (at("one"), at("two"));
    let added = format!("{plug}:/plugins/plug.so");
    let cases: [(&[&str], &[&String]); 9] = [
        (&["graph", "--sysroot", &root, &top], &[&empty]),
        (&["graph", "--sysroot", &root, &twice], &[]),
        (&["graph", "--sysroot", &root, &inherited], &[&from_program]),
        (&["graph", "--sysroot", &root, &below], &[]),
        (&["graph", "--sysroot", &root, &second], &[&prefix]),
        (&["graph", &below], &[]),
        (&["graph", &chained], &[&text]),
        (&["pack", "-n", "-o", &one, &chained], &[&text]),
        (
            &["pack", "-n", "-o", &two, "--add-binary", &added, &plain],
            &[&text],
        ),
    ];
    for (args, want) in cases {
        check_loader_warnings(args, want);
    }
}

// `args` exits 0 with the lines `want` on standard error. The text report of `graph` has them too.
fn check_loader_warnings(args: &[&str], want: &[&String]) {
    let warned = |text: &str| -> Vec<String> {
        let lines = text.lines().filter(|l| l.contains("musl's loader"));
        lines.map(ToString::to_string).collect()
    };
    let want: Vec<String> = want.iter().map(ToString::to_string).collect();
    let (_, stderr) = json_and_stderr(args);
    assert_eq!(warned(&stderr), want, "{args:?}");
    // The output directory of a pack takes one run.
    if args[0] == "graph" {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(args)
            .output()
            .unwrap();
        let [stdout, stderr] = [out.stdout, out.stderr].map(|b| String::from_utf8(b).unwrap());
        assert_eq!(out.status.code(), Some(0), "{args:?}: {stdout}{stderr}");
        assert_eq!(
            [warned(&stdout), warned(&stderr)],
            [&want[..]; 2],
            "{args:?}"
        );
    }
}

// Whether the host has the compiler of `build_for`. Skips the test if not.
fn can_build_for(libc: &str) -> bool {
    let compiler = if libc == "musl" { "musl-gcc" } else { "cc" };
    let found = tool_available(compiler);
    if !found {
        skip_required(&format!("no {compiler}"));
    }
    found
}

fn build_for(libc: &str, args: &[&str]) {
    if libc == "musl" {
        musl_gcc(args);
    } else {
        cc(args);
    }
}

// Compile `dir/<file>`: a library, or a program if it is `app`, that defines `body` and needs each
// of `needs`, a path under `dir`, by its file name. It searches `rpath`, as DT_RPATH, which a glibc
// object passes on, as each musl object does.
fn build_object(libc: &str, dir: &Path, file: &str, body: &str, needs: &[&str], rpath: &str) {
    let out = dir.join(file);
    std::fs::create_dir_all(out.parent().unwrap()).unwrap();
    let src = dir.join("object.c");
    std::fs::write(&src, body).unwrap();
    let mut args = vec!["-o".to_string(), out.display().to_string()];
    if file != "app" {
        args.extend(["-shared".to_string(), "-fPIC".to_string()]);
    }
    args.push(src.display().to_string());
    for need in needs {
        let need = dir.join(need);
        args.push(format!("-L{}", need.parent().unwrap().display()));
        let name = need.file_name().unwrap().to_str().unwrap();
        args.push(format!("-l:{name}"));
    }
    args.push("-Wl,--disable-new-dtags,--allow-shlib-undefined".to_string());
    if !rpath.is_empty() {
        args.push(format!("-Wl,-rpath,{rpath}"));
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    build_for(libc, &args);
}

// The program calls `start`, if it has one, then opens each argument and calls its `run`. It exits
// with the first result that is not 0.
fn opener(start: &str) -> String {
    let (declare, call) = if start.is_empty() {
        (String::new(), "0".to_string())
    } else {
        (format!("int {start}(void);"), format!("{start}()"))
    };
    format!(
        "#include <dlfcn.h>\n{declare}\nint main(int argc,char**argv){{int r={call};\
         for(int i=1;i<argc&&!r;i++){{void*h=dlopen(argv[i],RTLD_NOW);if(!h)return 99;\
         r=((int(*)(void))dlsym(h,\"run\"))();}}return r;}}"
    )
}

// Pack `dir/app` with each of `plugins` as an `--include`. Then run it on the host and in the image,
// with each list of plugins to open, and compare the exit codes: the real loader is the judge.
fn image_runs_as_the_host(libc: &str, dir: &Path, plugins: &[&str], runs: &[(&[&str], i32)]) {
    let rootfs = dir.join("rootfs");
    let mut pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
    pack.args(["pack", "-n", "-o"]).arg(&rootfs);
    for plugin in plugins {
        pack.arg("--include").arg(dir.join(plugin));
    }
    let out = pack
        .arg(dir.join("app"))
        .output()
        .expect("run scratchsmith");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{libc}: {stderr}");
    if !chroot_available() {
        skip_required("no unprivileged user namespace for `unshare -r chroot`");
        return;
    }
    std::fs::create_dir_all(rootfs.join("proc")).unwrap();
    for (open, want) in runs {
        let app = dir.join("app");
        let open: Vec<_> = open.iter().map(|plugin| dir.join(plugin)).collect();
        let host = Command::new(&app).args(&open).output().expect("run app");
        assert_eq!(host.status.code(), Some(*want), "{libc} host: {open:?}");
        let image = in_rootfs(&rootfs, &app).args(&open).output().unwrap();
        let stderr = String::from_utf8_lossy(&image.stderr);
        assert_eq!(
            image.status.code(),
            Some(*want),
            "{libc} {open:?}: {stderr}"
        );
    }
}

// TASK-785. The loader loads all that the program needs before the program opens a plugin. So a
// library of both is searched through the program's chain, also when the plugin is nearer to it.
#[test]
fn a_library_that_a_plugin_needs_too_is_searched_as_the_program_loads_it() {
    for libc in ["glibc", "musl"] {
        if !can_build_for(libc) {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let dir = &tmp.path().canonicalize().unwrap();
        let object = |file: &str, body: &str, needs: &[&str], rpath: &str| {
            build_object(libc, dir, file, body, needs, rpath);
        };
        object("lib/libx.so", "int x(void){return 0;}", &[], "");
        object("plug/other/libx.so", "int x(void){return 7;}", &[], "");
        object("plug/other/libown.so", "int own(void){return 0;}", &[], "");
        let calls = |name: &str, needs: &str| {
            format!("int {needs}(void);int {name}(void){{return {needs}();}}")
        };
        object("lib/libdep.so", &calls("dep", "x"), &["lib/libx.so"], "");
        object("lib/libb.so", &calls("b", "dep"), &["lib/libdep.so"], "");
        object("lib/liba.so", &calls("a", "b"), &["lib/libb.so"], "");
        object(
            "plug/plugin.so",
            "int dep(void);int own(void);int run(void){return dep()+own();}",
            &["lib/libdep.so", "plug/other/libown.so"],
            "$ORIGIN/other:$ORIGIN/../lib",
        );
        object("app", &opener("a"), &["lib/liba.so"], "$ORIGIN/lib");
        let runs: [(&[&str], i32); 2] = [(&[], 0), (&["plug/plugin.so"], 0)];
        image_runs_as_the_host(libc, dir, &["plug/plugin.so"], &runs);
    }
}

// TASK-785. The program can open one plugin and not the other, so a library of both needs what each
// one's chain finds.
#[test]
fn a_library_of_two_plugins_is_searched_through_the_chain_of_each() {
    for libc in ["glibc", "musl"] {
        if !can_build_for(libc) {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let dir = &tmp.path().canonicalize().unwrap();
        let object = |file: &str, body: &str, needs: &[&str], rpath: &str| {
            build_object(libc, dir, file, body, needs, rpath);
        };
        object("one/liby.so", "int y(void){return 11;}", &[], "");
        object("two/liby.so", "int y(void){return 22;}", &[], "");
        let shared = "int y(void);int shared(void){return y();}";
        object("lib/libshared.so", shared, &["one/liby.so"], "");
        for plugin in ["one/plugin.so", "two/plugin.so"] {
            let body = "int shared(void);int run(void){return shared();}";
            object(
                plugin,
                body,
                &["lib/libshared.so"],
                "$ORIGIN:$ORIGIN/../lib",
            );
        }
        object("app", &opener(""), &[], "");
        let plugins = ["one/plugin.so", "two/plugin.so"];
        let runs: [(&[&str], i32); 2] = [(&["one/plugin.so"], 11), (&["two/plugin.so"], 22)];
        image_runs_as_the_host(libc, dir, &plugins, &runs);
    }
}

// `dir/app`, and two plugins that both lead to a library which needs `x`. The search path of
// `one/plugin.so` finds it. `own` says what the program's own directory holds under that name, or
// how ldconfig sees the copies.
fn build_plugin_that_finds(libc: &str, dir: &Path, x: &str, own: &str, at_start: bool) {
    let object = |file: &str, body: &str, needs: &[&str], rpath: &str| {
        build_object(libc, dir, file, body, needs, rpath);
    };
    let (own_x, one_x) = (format!("lib/{x}"), format!("one/{x}"));
    object(&one_x, "int x(void){return 0;}", &[], "");
    object(
        "lib/libdep.so",
        "int x(void);int dep(void){return x();}",
        &[&one_x],
        "",
    );
    object(
        "lib/libb.so",
        "int dep(void);int b(void){return dep();}",
        &["lib/libdep.so"],
        "",
    );
    object(
        "lib/liba.so",
        "int b(void);int a(void){return b();}",
        &["lib/libb.so"],
        "",
    );
    match own {
        "text" => std::fs::write(dir.join(&own_x), "no library").unwrap(),
        "library" => object(&own_x, "int x(void){return 0;}", &[], ""),
        _ => {}
    }
    let run = "int dep(void);int run(void){return dep();}";
    object(
        "one/plugin.so",
        run,
        &["lib/libdep.so"],
        "$ORIGIN:$ORIGIN/../lib",
    );
    object("two/plugin.so", run, &["lib/libdep.so"], "$ORIGIN/../lib");
    if at_start {
        object("app", &opener("a"), &["lib/liba.so"], "$ORIGIN/lib");
    } else {
        object("app", &opener(""), &[], "");
    }
    set_up_copies(libc, dir, x, own);
}

// The rest of `build_plugin_that_finds`, for an `own` that is about the copies.
fn set_up_copies(libc: &str, dir: &Path, x: &str, own: &str) {
    let object = |file: &str, body: &str, needs: &[&str], rpath: &str| {
        build_object(libc, dir, file, body, needs, rpath);
    };
    let one_x = format!("one/{x}");
    // After the links, which would record the DT_SONAME.
    let with_soname = |file: &str, soname: &str| {
        let (out, src) = (dir.join(file), dir.join("object.c"));
        std::fs::write(&src, "int x(void){return 0;}").unwrap();
        let soname = format!("-Wl,-soname,{soname}");
        let (out, src) = (out.to_str().unwrap(), src.to_str().unwrap());
        build_for(libc, &["-shared", "-fPIC", &soname, "-o", out, src]);
    };
    let third = |name: &str| {
        let need = format!("three/{name}");
        object(&need, "int x(void){return 0;}", &[], "");
        let run = "int x(void);int run(void){return x();}";
        object("three/plugin.so", run, &[&need], "$ORIGIN");
    };
    // A need with no DT_SONAME yet is the path as given.
    let needs_by_path = |needs: &[&str]| {
        let (out, src) = (dir.join("three/plugin.so"), dir.join("object.c"));
        std::fs::create_dir_all(dir.join("three")).unwrap();
        std::fs::write(&src, "int x(void);int run(void){return x();}").unwrap();
        let needs = needs.iter().map(|need| format!("{}/{need}", dir.display()));
        let needs: Vec<String> = needs.collect();
        let mut args = vec!["-shared", "-fPIC", "-Wl,--no-as-needed", "-o"];
        args.extend([out.to_str().unwrap(), src.to_str().unwrap()]);
        args.extend(needs.iter().map(String::as_str));
        build_for(libc, &args);
    };
    match own {
        "soname" => with_soname(&one_x, "libother.so"),
        "soname, and a third plugin's copy" => {
            third(x);
            with_soname(&one_x, "libother.so");
        }
        "a third plugin's library with the soname" => {
            third("libthird.so");
            with_soname("three/libthird.so", x);
        }
        "link" => {
            let file = format!("{one_x}.1");
            with_soname(&file, &format!("{x}.1"));
            std::fs::remove_file(dir.join(&one_x)).unwrap();
            std::os::unix::fs::symlink(format!("{x}.1"), dir.join(&one_x)).unwrap();
        }
        "a link beside the real file" | "that link's name on another library" => {
            std::fs::create_dir(dir.join("real")).unwrap();
            if own == "that link's name on another library" {
                let other = format!("real/{x}");
                object(&other, "int x(void){return 0;}", &[], "");
                needs_by_path(&[&other]);
                with_soname(&other, "libthird.so");
            }
            with_soname(&format!("real/{x}.1"), &format!("{x}.1"));
            std::os::unix::fs::symlink(format!("real/{x}.1"), dir.join(x)).unwrap();
            with_soname(&one_x, "libother.so");
        }
        "a library that lacks one" => {
            object("lib/libgone.so", "int gone(void){return 0;}", &[], "");
            let body = "int gone(void);int x(void){return gone();}";
            object(&format!("lib/{x}"), body, &["lib/libgone.so"], "");
            std::fs::remove_file(dir.join("lib/libgone.so")).unwrap();
        }
        "a link by path" | "a link by path beside a library" => {
            object("other/libo.so", "int o(void){return 0;}", &[], "");
            std::os::unix::fs::symlink(format!("../{one_x}"), dir.join("other").join(x)).unwrap();
            let by_path = format!("lib/../other/{x}");
            if own == "a link by path" {
                needs_by_path(&[&by_path]);
            } else {
                needs_by_path(&[&by_path, "other/libo.so"]);
            }
            with_soname(&one_x, &format!("{x}.1"));
        }
        _ => {}
    }
}

const FROM_CACHE: &str = "only through the image's /etc/ld.so.cache";
const NO_START: &str = "the program cannot start";
const NO_OPEN: &str = "the program cannot open an --include";
const REFUSED: &str = "leads past a file that Scratchsmith refuses";

// The name of the library, `own` of `build_plugin_that_finds`, whether the program needs it at its
// start, then the warning and the exit code on glibc and on musl. ldconfig caches no file
// named `x.so`.
type PluginFindsCase = (&'static str, &'static str, bool, [(&'static str, i32); 2]);
const OTHER_COPY: &str = "The program can load another copy of a library";
const PLUGIN_FINDS: [PluginFindsCase; 15] = [
    ("libx.so", "none", true, [(FROM_CACHE, 0), (NO_START, 127)]),
    ("x.so", "none", true, [(NO_START, 127), (NO_START, 127)]),
    ("libx.so", "text", true, [(REFUSED, 0), (REFUSED, 127)]),
    ("libx.so", "none", false, [(FROM_CACHE, 0), (NO_OPEN, 99)]),
    ("x.so", "none", false, [(NO_OPEN, 99), (NO_OPEN, 99)]),
    ("libx.so", "library", true, [("", 0), ("", 0)]),
    (
        "libx.so",
        "soname",
        true,
        [(NO_START, 127), (NO_START, 127)],
    ),
    ("libx.so", "link", true, [(FROM_CACHE, 0), (NO_START, 127)]),
    (
        "libx.so",
        "soname, and a third plugin's copy",
        true,
        [(FROM_CACHE, 0), (NO_START, 127)],
    ),
    (
        "x.so",
        "a third plugin's library with the soname",
        true,
        [(FROM_CACHE, 0), (NO_START, 127)],
    ),
    // The image of 2.7.0 lacked the program's own copy, so glibc started it.
    (
        "libx.so",
        "a library that lacks one",
        true,
        [(OTHER_COPY, 0), (OTHER_COPY, 127)],
    ),
    // The third `--include` is `./libx.so`, so the stager links that name beside the real file.
    (
        "libx.so",
        "a link beside the real file",
        true,
        [(FROM_CACHE, 0), (NO_START, 127)],
    ),
    (
        "libx.so",
        "that link's name on another library",
        true,
        [(NO_START, 127), (NO_START, 127)],
    ),
    // ld.so.conf lists the directory of the link only if a library or the loader is staged there.
    (
        "libx.so",
        "a link by path",
        true,
        [(NO_START, 127), (NO_START, 127)],
    ),
    (
        "libx.so",
        "a link by path beside a library",
        true,
        [(FROM_CACHE, 0), (NO_START, 127)],
    ),
];

// TASK-785. A library that only a plugin's search path finds still packs, and the warning says what
// the loader does with the image.
#[test]
fn a_library_that_only_a_plugin_finds_warns_of_what_the_image_does() {
    for (i, libc) in ["glibc", "musl"].into_iter().enumerate() {
        if !can_build_for(libc) {
            return;
        }
        for (x, own, at_start, effects) in PLUGIN_FINDS {
            let (warning, exit) = effects[i];
            let case = format!("{libc} {x} {own} {at_start}");
            let tmp = tempfile::tempdir().unwrap();
            let dir = &tmp.path().canonicalize().unwrap();
            build_plugin_that_finds(libc, dir, x, own, at_start);
            let at = |file: &str| dir.join(file).to_str().unwrap().to_string();
            let (app, one, two, three, rootfs) = (
                at("app"),
                at("one/plugin.so"),
                at("two/plugin.so"),
                at("three/plugin.so"),
                at("rootfs"),
            );
            let scratchsmith = |args: &[&str]| {
                let mut includes = vec!["--include", &one, "--include", &two];
                let relative = format!("./{x}");
                if dir.join(x).exists() {
                    includes.extend(["--include", &relative]);
                }
                if Path::new(&three).exists() {
                    includes.extend(["--include", &three]);
                }
                let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
                    .args(args)
                    .args(includes)
                    .arg(&app)
                    .output()
                    .expect("run scratchsmith");
                let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
                assert!(out.status.success(), "{case}: {stderr}");
                (String::from_utf8_lossy(&out.stdout).into_owned(), stderr)
            };
            let (_, stderr) = scratchsmith(&["--verbose", "pack", "-n", "-o", &rootfs]);
            let lines = |start: &str| -> Vec<&str> {
                stderr
                    .lines()
                    .filter_map(|l| l.strip_prefix(start))
                    .collect()
            };
            let warnings = lines("warning: ");
            let (graph, _) = scratchsmith(&["graph", "--format", "json"]);
            let graph: serde_json::Value = serde_json::from_str(&graph).unwrap();
            assert_eq!(graph["warnings"], serde_json::json!(warnings), "{case}");
            // TASK-806. An added program changes nothing of it.
            if libc == "glibc" {
                build_object(libc, dir, "second", &opener(""), &[], "");
                let (second, other) = (at("second"), at("with-added"));
                let args = ["pack", "-n", "-o", &other, "--add-binary", &second];
                let (_, with_added) = scratchsmith(&args);
                let mut with_added = with_added.lines();
                let same = |l: &str| l.strip_prefix("warning: ") == warnings.first().copied();
                assert!(warnings.is_empty() || with_added.any(same), "{case}");
            }
            let mut walks = lines("verbose: ");
            walks.retain(|l| {
                l.ends_with("walk the --include libraries together with the program too")
            });
            if own == "library" {
                assert!(warnings.is_empty() && walks.is_empty(), "{case}: {stderr}");
            } else {
                assert_eq!((warnings.len(), walks.len()), (1, 1), "{case}: {stderr}");
                assert!(warnings[0].contains(warning), "{case}: {stderr}");
                assert!(warnings[0].contains(x), "{case}: {stderr}");
                let why = if own == "text" {
                    "the walk failed ("
                } else {
                    "a library is missing in"
                };
                assert!(walks[0].starts_with(why), "{case}: {}", walks[0]);
            }
            if !chroot_available() {
                skip_required("no unprivileged user namespace for `unshare -r chroot`");
                continue;
            }
            std::fs::create_dir_all(dir.join("rootfs/proc")).unwrap();
            let image = |open: &[&str]| {
                let out = in_rootfs(Path::new(&rootfs), Path::new(&app))
                    .args(open)
                    .output();
                out.unwrap().status.code()
            };
            assert_eq!(image(&[&two]), Some(exit), "{case}");
            if !at_start {
                assert_eq!(image(&[&one, &two]), Some(0), "{case}");
            }
        }
    }
}

// Each tree is `(file, body, needs, search path)` for `build_object`, then the plugins of the pack.
// Then the names that the loader can miss, and what each start exits with on glibc and on musl. All
// of it is what the image of 2.7.0 does.
type OldImageCase = (
    &'static str,
    &'static [(
        &'static str,
        &'static str,
        &'static [&'static str],
        &'static str,
    )],
    &'static [&'static str],
    &'static [&'static str],
    &'static [(&'static [&'static str], [i32; 2])],
);
const OLD_IMAGES: [OldImageCase; 3] = [
    // The program starts because `one/libx.so` loads `g.so`. Its own `lib/libx.so` does not.
    (
        "a",
        &[
            ("one/g.so", "int g(void){return 0;}", &[], ""),
            (
                "one/libx.so",
                "int g(void);int x(void){return g();}",
                &["one/g.so"],
                "$ORIGIN",
            ),
            ("lib/libx.so", "int x(void){return 0;}", &[], ""),
            (
                "lib/libfrom.so",
                "int g(void);int from(void){return g();}",
                &["one/g.so"],
                "",
            ),
            (
                "lib/libdep.so",
                "int x(void);int from(void);int dep(void){return x()+from();}",
                &["lib/libx.so", "lib/libfrom.so"],
                "",
            ),
            (
                "lib/libb.so",
                "int dep(void);int b(void){return dep();}",
                &["lib/libdep.so"],
                "",
            ),
            (
                "lib/liba.so",
                "int b(void);int a(void){return b();}",
                &["lib/libb.so"],
                "",
            ),
            (
                "one/plugin.so",
                "int dep(void);int run(void){return dep();}",
                &["lib/libdep.so"],
                "$ORIGIN:$ORIGIN/../lib",
            ),
            ("app", "", &["lib/liba.so"], "$ORIGIN/lib"),
        ],
        &["one/plugin.so"],
        &["g.so"],
        &[(&[], [0, 127]), (&["one/plugin.so"], [0, 127])],
    ),
    // `b/B.so` opens because the image has only the `libmid.so` of `a/A.so`, which finds `y.so`.
    (
        "",
        &[
            ("a/y.so", "int y(void){return 0;}", &[], ""),
            (
                "c/libshared.so",
                "int y(void);int shared(void){return y();}",
                &["a/y.so"],
                "",
            ),
            (
                "a/libmid.so",
                "int shared(void);int mid(void){return shared();}",
                &["c/libshared.so"],
                "$ORIGIN",
            ),
            (
                "b/libmid.so",
                "int shared(void);int mid(void){return shared();}",
                &["c/libshared.so"],
                "",
            ),
            (
                "c/libq.so",
                "int mid(void);int q(void){return mid();}",
                &["a/libmid.so"],
                "",
            ),
            (
                "a/A.so",
                "int q(void);int run(void){return q();}",
                &["c/libq.so"],
                "$ORIGIN:$ORIGIN/../c",
            ),
            (
                "b/B.so",
                "int q(void);int run(void){return q();}",
                &["c/libq.so"],
                "$ORIGIN:$ORIGIN/../c",
            ),
            ("app", "", &[], ""),
        ],
        &["a/A.so", "b/B.so"],
        &["y.so"],
        &[(&["a/A.so"], [0, 0]), (&["b/B.so"], [0, 99])],
    ),
    // The search path of `a/A.so` finds `liby.so`. No search finds `libgone.so`.
    (
        "",
        &[
            ("a/liby.so", "int y(void){return 0;}", &[], ""),
            (
                "c/libshared.so",
                "int y(void);int shared(void){return y();}",
                &["a/liby.so"],
                "",
            ),
            (
                "a/A.so",
                "int shared(void);int run(void){return shared();}",
                &["c/libshared.so"],
                "$ORIGIN:$ORIGIN/../c",
            ),
            (
                "b/B.so",
                "int shared(void);int run(void){return shared();}",
                &["c/libshared.so"],
                "$ORIGIN/../c",
            ),
            ("u/libgone.so", "int gone(void){return 0;}", &[], ""),
            ("t/libz.so", "int z(void){return 0;}", &[], ""),
            (
                "u/libz.so",
                "int gone(void);int z(void){return gone();}",
                &["u/libgone.so"],
                "",
            ),
            (
                "c2/libq2.so",
                "int z(void);int q2(void){return z();}",
                &["t/libz.so"],
                "",
            ),
            (
                "t/T.so",
                "int q2(void);int run(void){return q2();}",
                &["c2/libq2.so"],
                "$ORIGIN:$ORIGIN/../c2",
            ),
            (
                "u/U.so",
                "int q2(void);int run(void){return q2();}",
                &["c2/libq2.so"],
                "$ORIGIN:$ORIGIN/../c2",
            ),
            ("app", "", &[], ""),
        ],
        &["a/A.so", "b/B.so", "t/T.so", "u/U.so"],
        &["liby.so", "libgone.so"],
        &[
            (&["a/A.so"], [0, 0]),
            (&["b/B.so"], [0, 99]),
            (&["t/T.so"], [0, 0]),
            (&["u/U.so"], [0, 99]),
        ],
    ),
];

// TASK-785. If the loader can miss a library that 2.7.0 staged, the image starts what the image of
// 2.7.0 started. A file that 2.7.0 left out does not join it, and no warning denies a copy that the
// search path of a plugin finds.
#[test]
fn an_image_with_a_library_that_the_loader_can_miss_starts_what_it_started_before() {
    for (i, libc) in ["glibc", "musl"].into_iter().enumerate() {
        if !can_build_for(libc) {
            return;
        }
        for (start, objects, plugins, missed, runs) in OLD_IMAGES {
            let tmp = tempfile::tempdir().unwrap();
            let dir = &tmp.path().canonicalize().unwrap();
            for (file, body, needs, rpath) in objects {
                let opener = opener(start);
                let body = if *file == "app" { &opener } else { *body };
                build_object(libc, dir, file, body, needs, rpath);
            }
            let gone = dir.join("u/libgone.so");
            if gone.exists() {
                std::fs::remove_file(gone).unwrap();
            }
            let (app, rootfs) = (dir.join("app"), dir.join("rootfs"));
            let mut pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
            pack.args(["pack", "-n", "-o"]).arg(&rootfs);
            for plugin in plugins {
                pack.arg("--include").arg(dir.join(plugin));
            }
            let out = pack.arg(&app).output().expect("run scratchsmith");
            let stderr = String::from_utf8_lossy(&out.stderr);
            let case = format!("{libc} {missed:?}: {stderr}");
            assert!(out.status.success(), "{case}");
            let warnings: Vec<_> = stderr
                .lines()
                .filter(|l| l.starts_with("warning: "))
                .collect();
            assert_eq!(warnings.len(), missed.len(), "{case}");
            for name in missed {
                let text = format!(" needs `{name}`, which the loader's search can fail to find");
                assert!(warnings.iter().any(|w| w.contains(&text)), "{case}");
            }
            let notice = "deprecated, and 3.0 will refuse it";
            assert!(warnings.iter().all(|w| w.contains(notice)), "{case}");
            if !chroot_available() {
                skip_required("no unprivileged user namespace for `unshare -r chroot`");
                continue;
            }
            std::fs::create_dir_all(rootfs.join("proc")).unwrap();
            for (open, exits) in runs {
                let open: Vec<_> = open.iter().map(|plugin| dir.join(plugin)).collect();
                let image = in_rootfs(&rootfs, &app).args(&open).output().unwrap();
                assert_eq!(image.status.code(), Some(exits[i]), "{open:?} {case}");
            }
        }
    }
}

// The report and standard error of a run that exits 0 with `--format json`.
fn json_and_stderr(args: &[&str]) -> (serde_json::Value, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(args)
        .args(["--format", "json"])
        .output()
        .expect("run scratchsmith");
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(0), "{args:?}: {stderr}");
    (serde_json::from_slice(&out.stdout).unwrap(), stderr)
}

// TASK-800. `pack` and `graph` name 3.0 only if the program cannot start without the library: not if
// the image's ld.so.cache leads to it, and not if the program finds a copy.
#[test]
fn a_start_that_needs_a_library_only_an_include_finds_warns_of_3_0() {
    for libc in ["glibc", "musl"] {
        if !can_build_for(libc) {
            return;
        }
        // ldconfig caches no file named `x.so`.
        for (x, own_copy, refused) in [
            ("x.so", false, true),
            ("libx.so", false, libc == "musl"),
            ("x.so", true, false),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let dir = &tmp.path().canonicalize().unwrap();
            let plug_x = format!("plug/{x}");
            let dep = "int x(void);int dep(void){return x();}";
            let plugin = "int dep(void);int run(void){return dep();}";
            let k = "int l(void);int k(void){return l();}";
            let l = "int dep(void);int l(void){return dep();}";
            let app = "int k(void);int main(void){return k();}";
            for (file, body, need, rpath) in [
                (&*plug_x, "int x(void){return 0;}", None, ""),
                ("own/libdep.so", dep, Some(&*plug_x), ""),
                (
                    "plug/plugin.so",
                    plugin,
                    Some("own/libdep.so"),
                    "$ORIGIN:$ORIGIN/../own",
                ),
                // Far enough from the program that the plugin leads to `x` first.
                ("own/libl.so", l, Some("own/libdep.so"), ""),
                ("own/libk.so", k, Some("own/libl.so"), ""),
                ("app", app, Some("own/libk.so"), "$ORIGIN/own"),
            ] {
                build_object(libc, dir, file, body, need.as_slice(), rpath);
            }
            if own_copy {
                std::fs::copy(dir.join(&plug_x), dir.join("own").join(x)).unwrap();
            }
            let at = |name: &str| dir.join(name).display().to_string();
            let (app, plugin, out) = (at("app"), at("plug/plugin.so"), at("rootfs"));
            for command in [&["pack", "-n", "-o", &out][..], &["graph"]] {
                let args = [command, &["--include", &plugin, &app]].concat();
                let (_, stderr) = json_and_stderr(&args);
                let named: Vec<_> = stderr.lines().filter(|l| l.contains("3.0")).collect();
                let case = format!("{libc} {x} {args:?}: {stderr}");
                assert_eq!(named.len(), usize::from(refused), "{case}");
                let start = format!("warning: {} needs `{x}`, which only", at("own/libdep.so"));
                let notice =
                    "the program cannot start. This is deprecated, and 3.0 will refuse such \
                              a pack. Put a copy in";
                let is_notice = |l: &&str| l.starts_with(&start) && l.contains(notice);
                assert!(named.iter().all(is_notice), "{case}");
            }
        }
    }
}

// TASK-915. The pack goes on, and names 3.0 on standard error.
#[test]
fn a_library_directory_with_a_line_break_in_its_name_warns_of_3_0() {
    if !can_build_for("glibc") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = &tmp.path().canonicalize().unwrap();
    let lib = "int foo(void){return 0;}";
    build_object("glibc", dir, "libfoo.so", lib, &[], "");
    let main = "int foo(void);int main(void){return foo();}";
    build_object("glibc", dir, "app", main, &["libfoo.so"], "$ORIGIN");
    for (name, broken) in [("a b", false), ("a\nb", true)] {
        let odd = dir.join(name);
        std::fs::create_dir(&odd).unwrap();
        for file in ["app", "libfoo.so"] {
            std::fs::copy(dir.join(file), odd.join(file)).unwrap();
        }
        let (app, out) = (odd.join("app"), dir.join(format!("out-{broken}")));
        let (app, out) = (app.to_str().unwrap(), out.to_str().unwrap());
        let (report, stderr) = json_and_stderr(&["pack", "-n", "-o", out, app]);
        let named: Vec<_> = stderr.lines().filter(|l| l.contains("3.0")).collect();
        let want = format!(
            "warning: a library directory whose name holds a line break is deprecated, and 3.0 will \
             refuse it. Rename the directory {}/a\\nb",
            dir.display()
        );
        let want = if broken { vec![&*want] } else { vec![] };
        assert_eq!(named, want, "{stderr}");
        let reported = report["warnings"]
            .to_string()
            .contains("holds a line break");
        assert_eq!(reported, broken, "{report}");
    }
}

// TASK-784. A library of another arch that only an `--include` or an `--add-binary` file needs does
// not stop the packed program, and the warning says what it stops.
#[test]
fn a_library_of_another_arch_that_the_program_does_not_need_warns_and_the_image_starts() {
    let effects = [
        (
            "glibc",
            "the loader will not load it and the program cannot start",
            "the loader will not load it and the program cannot open it",
        ),
        (
            "musl",
            "so the program can fail to start, or crash",
            "so the program can fail to open it, or crash",
        ),
    ];
    for (libc, no_start, no_open) in effects {
        if !can_build_for(libc) {
            return;
        }
        let build = |args: &[&str]| build_for(libc, args);
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().canonicalize().unwrap();
        let p = |name: &str| dir.join(name).to_str().unwrap().to_string();
        std::fs::write(dir.join("dep.c"), "int dep(void){return 0;}").unwrap();
        std::fs::write(
            dir.join("lib.c"),
            "int dep(void); int lib(void){return dep();}",
        )
        .unwrap();
        std::fs::write(dir.join("app.c"), "int main(void){return 0;}").unwrap();
        std::fs::write(
            dir.join("tool.c"),
            "int dep(void); int main(void){return dep();}",
        )
        .unwrap();
        build(&["-o", &p("app"), &p("app.c")]);
        for (file, src, dep, shared) in [
            ("plugin.so", "lib.c", "libofplugin.so", true),
            ("libadded.so", "lib.c", "libofadded.so", true),
            ("tool", "tool.c", "liboftool.so", false),
        ] {
            build(&["-shared", "-fPIC", "-o", &p(dep), &p("dep.c")]);
            let kind: &[&str] = if shared { &["-shared", "-fPIC"] } else { &[] };
            let (out, src, by_name) = (p(file), p(src), format!("-l:{dep}"));
            let link = [
                "-o",
                &out,
                &src,
                "-L",
                &p(""),
                &by_name,
                "-Wl,-rpath,$ORIGIN",
            ];
            build(&[kind, &link].concat());
            let mut bytes = std::fs::read(p(dep)).unwrap();
            // e_machine is the little-endian u16 at offset 18 of the ELF header.
            bytes[18..20].copy_from_slice(&243u16.to_le_bytes()); // EM_RISCV
            std::fs::write(p(dep), bytes).unwrap();
        }
        let rootfs = dir.join("rootfs");
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "-n", "-o", rootfs.to_str().unwrap()])
            .args(["--include", &p("plugin.so"), "--add-binary", &p("tool")])
            .args(["--add-binary", &p("libadded.so"), &p("app")])
            .output()
            .expect("run scratchsmith");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{libc}: {stderr}");
        for (dep, effect) in [
            ("libofplugin.so", no_open),
            ("libofadded.so", no_open),
            ("liboftool.so", no_start),
        ] {
            let start = format!("warning: `{dep}` resolved to ");
            let of_dep: Vec<_> = stderr.lines().filter(|l| l.starts_with(&start)).collect();
            assert_eq!(of_dep.len(), 1, "{libc} {dep}: {stderr}");
            assert!(of_dep[0].contains(effect), "{libc}: {}", of_dep[0]);
        }
        if !chroot_available() {
            skip_required("no unprivileged user namespace for `unshare -r chroot`");
            return;
        }
        std::fs::create_dir_all(rootfs.join("proc")).unwrap();
        let status = |program: &str| {
            in_rootfs(&rootfs, &dir.join(program))
                .output()
                .unwrap()
                .status
        };
        assert!(status("app").success(), "{libc}");
        // musl loads the library, as it reads no machine. Its code is this host's here.
        assert_eq!(status("tool").success(), libc == "musl");
    }
}

// `graph` and `lint` name the libc for a musl binary, and lint says it cannot read fortify,
// so `--fail-on no-fortify` warns there (plan 025, D12 and D13).
#[test]
fn graph_and_lint_name_musl() {
    if !tool_available("musl-gcc") {
        skip_required("no musl-gcc");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let app = build_musl_app(&dir);
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(args)
            .arg(&app)
            .output()
            .expect("run scratchsmith")
    };
    let graph = run(&["graph", "--format", "json"]);
    assert!(graph.status.success(), "{graph:?}");
    let json: serde_json::Value = serde_json::from_slice(&graph.stdout).unwrap();
    assert_eq!(json["libc"], "musl");

    let lint = run(&["lint", "--format", "json"]);
    assert!(lint.status.success(), "{lint:?}");
    let json: serde_json::Value = serde_json::from_slice(&lint.stdout).unwrap();
    assert_eq!(json["libc"], "musl");
    assert_eq!(json["fortify_detectable"], false);
    let text = run(&["lint"]);
    let shown = String::from_utf8_lossy(&text.stdout);
    assert!(
        shown.contains("Fortify: unknown (musl's fortify-headers leave no symbol)"),
        "{shown}"
    );
    // As in 2.2.0, the gate prints the whole report and exits 1, with a warning that it
    // cannot see fortify on musl.
    let gate = run(&["lint", "--format", "json", "--fail-on", "no-fortify"]);
    let err = String::from_utf8_lossy(&gate.stderr);
    assert_eq!(gate.status.code(), Some(1), "{err}");
    let json: serde_json::Value = serde_json::from_slice(&gate.stdout).unwrap();
    assert_eq!(json["violations"], serde_json::json!(["no-fortify"]));
    assert!(
        err.contains(&format!(
            "warning: --fail-on no-fortify cannot be checked for {}: it uses musl, and musl's \
             fortify-headers leave no symbol to find, so the gate always fails. Drop \
             no-fortify for musl binaries.",
            app.display()
        )),
        "{err}"
    );
    // The other gates still apply.
    assert!(run(&["lint", "--fail-on", "no-nx"]).status.success());

    // A symbol of its own passes the gate until 3.0, so the line above would be false (TASK-822).
    let src = tmp.path().join("own.c");
    let body = "int my_own_chk(void){return 0;}void __stack_chk_fail(void){}\
                int main(void){return my_own_chk();}";
    std::fs::write(&src, body).unwrap();
    let own = tmp.path().join("own");
    let paths = [&own, &src].map(|p| p.to_str().unwrap());
    musl_gcc(&[
        "-rdynamic",
        "-fno-stack-protector",
        "-o",
        paths[0],
        paths[1],
    ]);
    let drop = "Drop no-fortify for musl binaries, which it cannot check\n";
    let rename = "Rename or remove that symbol and build with the protection, or drop the gate. ";
    let both: &[&str] = &["--fail-on", "no-canary", "--fail-on", "no-fortify"];
    for (gates, advice) in [
        (&both[2..], drop.to_string()),
        (both, format!("{rename}{drop}")),
    ] {
        let gate = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .arg("lint")
            .args(gates)
            .arg(&own)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&gate.stderr);
        assert_eq!(gate.status.code(), Some(0), "{err}");
        let want = format!("so the gate will fail. {advice}");
        assert!(err.ends_with(&want) && err.lines().count() == 1, "{err}");
    }
}

// A refusal of the command line comes before a project's grype configuration that cannot be read.
#[test]
fn a_usage_error_comes_before_an_unread_scan_gate() {
    if !tool_available("musl-gcc") {
        skip_required("no musl-gcc");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("app.c"), "int main(void) { return 0; }\n").unwrap();
    let (app, source) = (tmp.path().join("app"), tmp.path().join("app.c"));
    musl_gcc(&[source.as_os_str(), "-o".as_ref(), app.as_os_str()]);
    std::fs::write(tmp.path().join(".grype.yaml"), "{fail-on-severity: low}\n").unwrap();
    std::fs::write(tmp.path().join(".syft.yaml"), "").unwrap();
    // The warning about the file of syft is not lost.
    let syft = "warning: syft does not read .syft.yaml in ";
    for (flags, code, says) in [
        (&["--nss", "files"][..], 2, "--nss"),
        (&[], 1, "cannot read fail-on-severity in "),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args([
                "pack",
                "-n",
                "--packages",
                "none",
                "-o",
                "out",
                "--sbom",
                "--scan",
            ])
            .args(flags)
            .arg(&app)
            .current_dir(tmp.path())
            .env_remove("SYFT_CONFIG")
            .env_remove("GRYPE_CONFIG")
            .env_remove("GRYPE_FAIL_ON_SEVERITY")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{flags:?}: {said}");
        assert!(said.contains(says), "{flags:?}: {said}");
        assert!(said.contains(syft), "{flags:?}: {said}");
        // Neither refusal is lost behind a failed grype.
        assert!(!said.contains("grype failed"), "{flags:?}: {said}");
    }
}

// Libraries `libv.so.1` that return 10 and 12, at `libs`: the path, its soname, and the last digit. The
// links at `links`. And programs in `bin`, each with its RPATH, that exit with what they get. One whose
// name starts with `n` needs no library.
fn versions_of_a_library(
    dir: &Path,
    libs: &[(&str, &str, char)],
    links: &[(&str, &str)],
    programs: &[(&str, &str)],
) {
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();
    for (path, soname, digit) in [&[("stub/libv.so.1", "libv.so.1", '0')], libs].concat() {
        std::fs::create_dir_all(dir.join(path).parent().unwrap()).unwrap();
        std::fs::write(p("v.c"), format!("int ver(void){{return 1{digit};}}")).unwrap();
        let soname = format!("-Wl,-soname,{soname}");
        cc(&["-shared", "-fPIC", &soname, "-o", &p(path), &p("v.c")]);
    }
    for (path, value) in links {
        std::fs::create_dir_all(dir.join(path).parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(value, dir.join(path)).unwrap();
    }
    std::fs::create_dir_all(dir.join("bin")).unwrap();
    std::fs::write(p("m.c"), "int ver(void);int main(void){return ver();}").unwrap();
    std::fs::write(p("n.c"), "int main(void){return 0;}").unwrap();
    for (name, rpath) in programs {
        let rpath = format!("-Wl,--disable-new-dtags,-rpath,{}", p(rpath));
        let (out, stub) = (p(&format!("bin/{name}")), p("stub/libv.so.1"));
        if name.starts_with('n') {
            cc(&["-o", &out, &p("n.c"), &rpath]);
        } else {
            cc(&["-o", &out, &p("m.c"), &stub, &rpath]);
        }
    }
}

// Packs `programs` of `dir` with `args`. Gives the exit code of each in the image, and each warning about
// a library.
fn library_warnings_of(
    dir: &Path,
    programs: &[&str],
    args: &[&str],
) -> (Vec<Option<i32>>, Vec<String>) {
    let rootfs = dir.join("rootfs");
    let _ = std::fs::remove_dir_all(&rootfs);
    let mut command = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
    command.args(["pack", "-n", "--packages", "none", "-o"]);
    command.arg(&rootfs).args(args);
    command.arg(dir.join("bin").join(programs[0]));
    for program in &programs[1..] {
        command
            .arg("--add-binary")
            .arg(dir.join("bin").join(program));
    }
    let out = command.output().unwrap();
    let said = [&out.stdout[..], &out.stderr].concat();
    let said = String::from_utf8_lossy(&said);
    assert_eq!(out.status.code(), Some(0), "{said}");
    let about = |line: &&str| {
        let about = [" loads ", " needs `", " with dlopen gets "];
        about.iter().any(|text| line.contains(text))
    };
    let warnings = said.lines().filter(about);
    let warnings = warnings.map(|line| line.trim().replace("warning: ", ""));
    std::fs::create_dir_all(rootfs.join("proc")).unwrap();
    let codes = programs.iter().map(|program| {
        let status = in_rootfs(&rootfs, &dir.join("bin").join(program)).output();
        status.unwrap().status.code()
    });
    (codes.collect(), warnings.collect())
}

fn other_library(dir: &Path, program: &str, got: &str, found: &str) -> String {
    let dir = dir.display();
    format!(
        "in the image, {dir}/bin/{program} loads {dir}/{got} for `libv.so.1`, not {dir}/{found}, which \
         `pack` found for it, because the links to libraries there are not all those of the host. To \
         change that, put a copy of that file, named `libv.so.1`, in another directory, and list that \
         directory first in the RPATH of {dir}/bin/{program}, or in its RUNPATH if it has one."
    )
}

fn can_run_versions() -> bool {
    if !chroot_available() {
        skip_required("no unprivileged user namespace for `unshare -r chroot`");
        return false;
    }
    true
}

// TASK-987. The image has the name in the directory of `a`'s library alone. So `b` gets that library
// there, and with no `a` in the image it gets none.
#[test]
fn a_program_that_gets_another_library_than_on_the_host_is_named() {
    if !can_run_versions() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    versions_of_a_library(
        &dir,
        &[
            ("sys/libv.so.1.0", "libv.so.1", '0'),
            ("far/libreal.so.1.2", "libreal.so.1", '2'),
        ],
        &[
            ("opt/libv.so.1", "../sys/libv.so.1.0"),
            ("sys/libv.so.1", "../far/libreal.so.1.2"),
        ],
        &[("a", "opt"), ("b", "sys")],
    );
    let warning = other_library(&dir, "b", "sys/libv.so.1", "far/libreal.so.1.2");
    for programs in [["a", "b"], ["b", "a"]] {
        let (codes, warnings) = library_warnings_of(&dir, &programs, &[]);
        assert_eq!(codes, [Some(10); 2], "{warnings:?}");
        assert_eq!(warnings, [&*warning]);
    }
    let (codes, warnings) = library_warnings_of(&dir, &["a"], &[]);
    assert_eq!((codes, warnings), (vec![Some(10)], vec![]));
    let (codes, warnings) = library_warnings_of(&dir, &["b"], &[]);
    let d = dir.display();
    let pair = format!("{d}/far/libreal.so.1.2:{d}/sys/libv.so.1");
    let warning = format!(
        "{d}/bin/b needs `libv.so.1`. The image has it at {d}/far/libreal.so.1.2, where the loader does \
         not look for it, so {d}/bin/b cannot start. Put it where the loader looks: `--add-file {pair}`"
    );
    assert_eq!((codes, warnings), (vec![Some(127)], vec![warning]));
    let (codes, warnings) = library_warnings_of(&dir, &["b"], &["--add-file", &pair]);
    assert_eq!((codes, warnings), (vec![Some(12)], vec![]));
}

// The RUNPATH goes through a linked folder, which the image does not have, and ldconfig caches no name
// like `f.so`. With the `--add-file` of the warning, the program starts.
#[test]
fn a_library_behind_a_linked_folder_warns_and_the_advice_works() {
    if !can_build_for("glibc") || !can_run_versions() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let d = dir.display();
    let link = dir.join("link");
    let new_dtags = "-Wl,--enable-new-dtags";
    foo_app(
        &dir,
        "real/f.so",
        None,
        "bin/a",
        new_dtags,
        link.to_str().unwrap(),
    );
    std::os::unix::fs::symlink("real", &link).unwrap();
    let on_host = Command::new(dir.join("bin/a")).status().unwrap();
    assert_eq!(on_host.code(), Some(0));
    let pair = format!("{d}/real/f.so:{d}/link/f.so");
    let warning = format!(
        "{d}/bin/a needs `f.so`. The image has it at {d}/real/f.so, where the loader does not look for \
         it, so {d}/bin/a cannot start. Put it where the loader looks: `--add-file {pair}`"
    );
    let (codes, warnings) = library_warnings_of(&dir, &["a"], &[]);
    assert_eq!((codes, warnings), (vec![Some(127)], vec![warning]));
    let (codes, warnings) = library_warnings_of(&dir, &["a"], &["--add-file", &pair]);
    assert_eq!((codes, warnings), (vec![Some(0)], vec![]));
}

// Two versions in one directory, where the image has one file of the name. A program that gets its own
// library has no warning, and neither has one that gets a file which the user put there.
#[test]
fn a_program_that_gets_its_own_or_an_added_library_is_not_named() {
    if !can_run_versions() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    versions_of_a_library(
        &dir,
        &[
            ("sys/libv.so.1.0", "libv.so.1", '0'),
            ("sys/libv.so.1.2", "libv.so.1", '2'),
            ("own/libv.so.1", "libv.so.1", '0'),
            ("far/libv.so.1", "libv.so.1", '2'),
        ],
        &[
            ("opt/libv.so.1", "../sys/libv.so.1.0"),
            ("sys/libv.so.1", "libv.so.1.2"),
            ("col:on/libv.so.1", "../sys/libv.so.1.0"),
            ("co:py/libv.so.1", "../far/libv.so.1"),
        ],
        &[
            ("a", "opt"),
            ("b", "sys"),
            ("own", "own"),
            ("whole", "col:on"),
            ("copy", "co:py"),
            ("none", "opt"),
        ],
    );
    let d = dir.to_str().unwrap();
    let named = |program| other_library(&dir, program, "sys/libv.so.1", "sys/libv.so.1.0");
    let check = |programs: &[&str], args: &[&str], codes: &[i32], want: &[String]| {
        let (got, warnings) = library_warnings_of(&dir, programs, args);
        let codes: Vec<_> = codes.iter().copied().map(Some).collect();
        assert_eq!(got, codes, "{programs:?} {args:?}: {warnings:?}");
        assert_eq!(warnings, want, "{programs:?} {args:?}");
    };
    check(&["a", "b", "own"], &[], &[12, 12, 10], &[named("a")]);
    // An `--include` is opened by the packed program.
    let include = ["--include", "libv.so.1"];
    check(&["none", "b"], &include, &[0, 12], &[named("none")]);
    // The user chose the file, with an added link or with LD_LIBRARY_PATH.
    let pair = format!("{d}/link:{d}/opt/libv.so.1");
    std::os::unix::fs::symlink(dir.join("sys/libv.so.1.2"), dir.join("link")).unwrap();
    let link = ["--symlinks", "preserve", "--add-file", &pair];
    check(&["a", "b"], &link, &[12, 12], &[]);
    let env = format!("LD_LIBRARY_PATH={d}/sys");
    check(&["a", "b"], &["--env", &env], &[12, 12], &[]);
    // The loader stops at a directory.
    let pair = format!("{d}/m.c:{d}/opt/libv.so.1/m.c");
    check(&["a", "b"], &["--add-file", &pair], &[127, 12], &[]);
    // `pack` found the library in a directory whose name holds a `:`, where the loader does not look.
    check(&["whole", "b"], &[], &[12, 12], &[]);
    // But one cache cannot lead both programs to their own copy.
    let copy = format!(
        "in the image, {d}/bin/copy loads {d}/sys/libv.so.1 for `libv.so.1`, not {d}/far/libv.so.1, \
         which `pack` found for it, because the programs there share one loader cache. To change that, \
         list {d}/far in the RPATH of {d}/bin/copy, or in its RUNPATH if it has one."
    );
    check(&["whole", "copy"], &[], &[10, 10], &[copy]);
}

// TASK-1220. `ldconfig` leads a soname link to the newest version in its directory. The program opens the
// name with dlopen, so no other warning tells that it gets another library than on the host.
#[test]
#[allow(clippy::too_many_lines)] // One table, and the cases with another warning or none.
fn a_soname_link_to_another_file_than_the_included_library_is_named() {
    if !can_run_versions() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    versions_of_a_library(
        &dir,
        &[
            ("old/libv.so.1.0", "libv.so.1", '0'),
            ("old/libv.so.1.2", "libv.so.1", '2'),
            ("new/libv.so.1.0", "libv.so.1", '0'),
            ("new/libv.so.1.2", "libv.so.1", '2'),
            ("same/libv.so.1.0", "libv.so.1", '0'),
            ("none/libv.so.1.0", "libv.so.1", '0'),
            ("none/libv.so.1.2", "libv.so.1", '2'),
            ("far/libv.so.1.0", "libv.so.1", '0'),
            ("near/libv.so.1.2", "libv.so.1", '2'),
            ("plug/v.so.1.0", "libv.so.1", '0'),
        ],
        &[
            ("old/libv.so.1", "libv.so.1.0"),
            ("new/libv.so.1", "libv.so.1.2"),
            ("same/libv.so.1", "libv.so.1.0"),
            ("near/libv.so.1", "../far/libv.so.1.0"),
            ("plug/libv.so.1", "v.so.1.0"),
        ],
        &[("user", "old")],
    );
    std::fs::hard_link(dir.join("same/libv.so.1.0"), dir.join("same/libv.so.1.2")).unwrap();
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();
    let source = "#include <dlfcn.h>\nint main(void){void*z=dlopen(\"libv.so.1\",RTLD_NOW);\
                  return z?((int(*)(void))dlsym(z,\"ver\"))():3;}";
    std::fs::write(p("open.c"), source).unwrap();
    for at in ["old", "new", "same", "none", "near", "plug"] {
        let (out, rpath) = (p(&format!("bin/{at}")), format!("-Wl,-rpath,{}", p(at)));
        cc(&["-o", &out, &p("open.c"), "-ldl", &rpath]);
    }
    let named = |link: &str, got: &str, lib: &str| {
        let [link, got, lib] = [link, got, lib].map(p);
        format!(
            "in the image, {link} is {got}, not {lib}, to which the link of that name leads on this \
             machine. A program that opens `libv.so.1` there with dlopen gets {got}. To load {lib}, \
             open {lib}"
        )
    };
    let old = named("old/libv.so.1", "old/libv.so.1.2", "old/libv.so.1.0");
    let near = named("near/libv.so.1", "near/libv.so.1.2", "far/libv.so.1.0");
    // The program, what it returns on the host and in the image, the libraries, and the warning.
    for (program, host, image, includes, want) in [
        (
            "old",
            10,
            12,
            ["old/libv.so.1.0", "old/libv.so.1.2"],
            Some(&old),
        ),
        (
            "old",
            10,
            12,
            ["old/libv.so.1", "old/libv.so.1.2"],
            Some(&old),
        ),
        (
            "near",
            10,
            12,
            ["near/libv.so.1", "near/libv.so.1.2"],
            Some(&near),
        ),
        ("old", 10, 10, ["old/libv.so.1.0", "new/libv.so.1.0"], None),
        // The host gives the name to the newer one too, to the same file, or to none.
        ("new", 12, 12, ["new/libv.so.1.0", "new/libv.so.1.2"], None),
        (
            "same",
            10,
            10,
            ["same/libv.so.1.0", "same/libv.so.1.2"],
            None,
        ),
        (
            "none",
            3,
            12,
            ["none/libv.so.1.0", "none/libv.so.1.2"],
            None,
        ),
    ] {
        let on_host = Command::new(p(&format!("bin/{program}"))).status().unwrap();
        assert_eq!(on_host.code(), Some(host), "{program}");
        let [a, b] = includes.map(p);
        let args = ["--include", &a, "--include", &b];
        let (codes, warnings) = library_warnings_of(&dir, &[program], &args);
        let want: Vec<_> = want.into_iter().cloned().collect();
        assert_eq!(warnings, want, "{program} {includes:?}");
        assert_eq!(codes, [Some(image)], "{program} {includes:?}");
    }
    let [a, b] = ["old/libv.so.1.0", "old/libv.so.1.2"].map(p);
    let both = ["--include", &a, "--include", &b];
    // The older warning tells it, for a program that needs the library or an `--include` of the name.
    let older = |program: &str, args: &[&str], code: i32| {
        let (codes, warnings) = library_warnings_of(&dir, &[program], args);
        let want = other_library(&dir, program, "old/libv.so.1", "old/libv.so.1.0");
        assert_eq!(
            (codes, warnings),
            (vec![Some(code)], vec![want]),
            "{program} {args:?}"
        );
    };
    older("user", &both, 12);
    older("old", &["--include", "libv.so.1", "--include", &b], 12);
    // The image has no link to a file of such a name, so the user can put another file there.
    let pair = format!("{}:{}", p("old/libv.so.1.2"), p("plug/libv.so.1"));
    let args = ["--include", &p("plug/v.so.1.0"), "--add-file", &pair];
    let (codes, warnings) = library_warnings_of(&dir, &["plug"], &args);
    assert_eq!((codes, warnings), (vec![Some(12)], vec![]));
}

// TASK-972. A library that a program opens can also get another library there.
#[test]
fn a_program_whose_added_library_gets_another_library_is_named() {
    if !can_run_versions() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    versions_of_a_library(
        &dir,
        &[
            ("sys/libv.so.1.0", "libv.so.1", '0'),
            ("sys/libv.so.1.2", "libv.so.1", '2'),
        ],
        &[
            ("opt/libv.so.1", "../sys/libv.so.1.0"),
            ("sys/libv.so.1", "libv.so.1.2"),
            ("col:on/libv.so.1", "../sys/libv.so.1.0"),
        ],
        &[("b", "sys")],
    );
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();
    let source = format!(
        "#include <dlfcn.h>\nint main(void){{void*z=dlopen(\"{}\",RTLD_NOW);\
         return z?((int(*)(void))dlsym(z,\"plugin\"))():3;}}",
        p("bin/plugin.so")
    );
    std::fs::write(p("open.c"), source).unwrap();
    let source = "int ver(void);int plugin(void){return ver();}";
    std::fs::write(p("plugin.c"), source).unwrap();
    let rpath = |to: &str| format!("-Wl,--disable-new-dtags,-rpath,{}", p(to));
    let plugin = |to: &str| {
        let shared = ["-shared", "-fPIC", "-o", &p("bin/plugin.so")];
        cc(&[
            &shared[..],
            &[&p("plugin.c"), &p("stub/libv.so.1"), &rpath(to)],
        ]
        .concat());
    };
    let opener = |to: &str| {
        cc(&["-o", &p("bin/open"), &p("open.c"), "-ldl", &rpath(to)]);
    };
    let added = p("bin/plugin.so");
    let check = |programs: &[&str], codes: &[i32], want: &[String]| {
        let (got, warnings) = library_warnings_of(&dir, programs, &["--add-binary", &added]);
        let codes: Vec<_> = codes.iter().copied().map(Some).collect();
        assert_eq!(got, codes, "{programs:?}: {warnings:?}");
        assert_eq!(warnings, want, "{programs:?}");
    };
    let named = |program: &str, of: &str| {
        let whole = other_library(&dir, of, "sys/libv.so.1", "sys/libv.so.1.0");
        let start = format!("in the image, {} loads", p(&format!("bin/{of}")));
        let (program, of) = (p(&format!("bin/{program}")), p(&format!("bin/{of}")));
        whole.replace(
            &start,
            &format!("in the image, {of}, opened by {program}, loads"),
        )
    };
    plugin("opt");
    opener("none");
    // `b` has loaded the other one, so it needs no search.
    let warning = [named("open", "plugin.so")];
    check(&["open", "b"], &[12, 12], &warning);
    check(&["open"], &[10], &[]);
    // The two programs lead it to two files.
    plugin("none");
    opener("opt");
    check(&["open", "b"], &[12, 12], &warning);
    check(&["b", "open"], &[12, 12], &warning);
    // One line for all programs that open it.
    let shared = ["-Wl,--disable-new-dtags", "-ldl"];
    cc(&[&shared[..], &["-o", &p("bin/open2"), &p("open.c")]].concat());
    plugin("opt");
    opener("none");
    let line = named("open", "plugin.so").replace("/bin/open,", "/bin/open, XX,");
    let line = line.replace("XX", &p("bin/open2"));
    check(&["open", "open2", "b"], &[12, 12, 12], &[line]);
    plugin("none");
    // As for a program, `pack` can have found it where the loader of the host does not look.
    opener("col:on");
    check(&["open", "b"], &[12, 12], &[]);
}

// TASK-1082. The image holds the library `libd.so` only at its DST, and at its own path the soname link to
// `other`. So one file is at the places of two libraries, and each name must get the right one.
#[test]
fn a_link_at_the_place_of_a_library_does_not_take_the_name_of_its_file() {
    let source = |name: &str| format!("int {name}(void){{return 0;}}");
    // `other` sorts before and after `libd.so`. The loader does not look in `s:x`, but the cache leads
    // there.
    for (other, folder) in [
        ("liba.so.1", "sys"),
        ("libz.so.1", "sys"),
        ("liba.so.1", "s:x"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().canonicalize().unwrap();
        let p = |name: &str| dir.join(name).to_str().unwrap().to_string();
        for sub in [folder, "s", "bin"] {
            std::fs::create_dir(dir.join(sub)).unwrap();
        }
        // `pack` finds `other` in `s:x` only through this.
        let link = Path::new("..").join(folder).join(other);
        std::os::unix::fs::symlink(link, dir.join("s").join(other)).unwrap();
        std::fs::write(p("lib.c"), source("lib")).unwrap();
        std::fs::write(p("m.c"), source("main")).unwrap();
        let folder = p(folder);
        let rpath = format!("-Wl,--disable-new-dtags,-rpath,{folder}");
        let library = |name: &str, more: &[&str]| {
            let out = format!("{folder}/{name}");
            let own = ["-shared", "-fPIC", "-o", &out, &p("lib.c"), &rpath];
            cc(&[&own[..], &["-Wl,--no-as-needed"], more].concat());
            out
        };
        library(other, &["-Wl,-soname,libd.so"]);
        // `libmid.so` needs both names, in this order.
        let d = library("libd.so", &[]);
        let stub = library("stub.so", &[&format!("-Wl,-soname,{other}")]);
        let mid = library("libmid.so", &["-L", &folder, "-l:libd.so", &stub]);
        library("libd.so", &["-L", &folder, "-l:libmid.so"]);
        cc(&["-o", &p("bin/open"), &p("m.c"), "-ldl", &rpath]);
        let added = format!("{d}:/opt/plugin.so");
        let warning = format!(
            "in the image, /opt/plugin.so, opened by {}, loads {d} for `libd.so`, not \
             /opt/plugin.so, which `pack` found for it, because the links to libraries there are not all \
             those of the host. To change that, put a copy of that file, named `libd.so`, in another \
             directory, and list that directory first in the RPATH of {mid}, or in its RUNPATH if it has \
             one.",
            p("bin/open")
        );
        // The order of a hash map differs in each run.
        for _ in 0..20 {
            let (_, warnings) = library_warnings_of(&dir, &["open"], &["--add-binary", &added]);
            let ours: Vec<_> = warnings.iter().filter(|w| w.contains(" for `")).collect();
            assert_eq!(ours, [&warning], "{other} {folder}: {warnings:#?}");
        }
    }
}

// TASK-1082. An added library is at the place of another one, and a link leads there from its own place.
// So `/opt/plugin.so` gets it for `libd.so`, and cannot load without what it needs.
#[test]
fn a_library_that_is_added_at_the_place_of_another_is_known_there() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();
    for sub in ["sys", "far", "opt", "bin"] {
        std::fs::create_dir(dir.join(sub)).unwrap();
    }
    std::fs::write(p("lib.c"), "int lib(void){return 0;}").unwrap();
    std::fs::write(p("m.c"), "int main(void){return 0;}").unwrap();
    let library = |name: &str, rpath: &str, more: &[&str]| {
        let rpath = format!("-Wl,--disable-new-dtags,-rpath,{}", p(rpath));
        let own = ["-shared", "-fPIC", "-o", &p(name), &p("lib.c"), &rpath];
        cc(&[&own[..], &["-Wl,--no-as-needed", "-L", &p("sys")], more].concat());
    };
    // `liba.so` needs `liby.so`, and `libd.so` needs `libmid.so`. Each of these needs the first one back.
    library("sys/liba.so", "sys", &[]);
    library("sys/libd.so", "sys", &[]);
    library("far/real.so", "sys", &["-Wl,-soname,real.so", "-l:liba.so"]);
    std::os::unix::fs::symlink("../far/real.so", dir.join("opt/liby.so")).unwrap();
    library("stub.so", "sys", &["-Wl,-soname,liby.so"]);
    library("sys/liba.so", "opt", &[&p("stub.so")]);
    library("sys/libmid.so", "sys", &["-l:libd.so"]);
    library("sys/libd.so", "sys", &["-l:libmid.so"]);
    cc(&["-o", &p("bin/open"), &p("m.c"), "-ldl"]);
    let (a, d) = (p("sys/liba.so"), p("sys/libd.so"));
    let warning = |opened: &str| {
        format!(
            "{d} needs `liby.so`. The image has it at {real}, where the loader does not look for it, so \
             {} cannot open {opened}. Put it where the loader looks: `--add-file {real}:{}`",
            p("bin/open"),
            p("opt/liby.so"),
            real = p("far/real.so"),
        )
    };
    let added = [format!("{a}:{d}"), format!("{d}:/opt/plugin.so")];
    let args = ["--add-binary", &added[0], "--add-binary", &added[1]];
    for _ in 0..20 {
        let (_, warnings) = library_warnings_of(&dir, &["open"], &args);
        let ours = warnings
            .iter()
            .filter(|w| w.contains(" for `") || w.contains(" needs `"));
        let ours: Vec<_> = ours.collect();
        assert_eq!(
            ours,
            [&warning(&d), &warning("/opt/plugin.so")],
            "{warnings:#?}"
        );
    }
}

// TASK-1082. A library of the host and one of the root have one path in the image, which keeps the one that
// the added program needs. The packed program gets that one too.
#[test]
fn a_library_of_the_host_or_root_that_the_other_replaces_is_named() {
    if !can_run_versions() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let root = dir.join("root");
    let app = dir.join("app");
    let in_root = root.join(app.strip_prefix("/").unwrap());
    versions_of_a_library(
        &dir,
        &[
            ("app/lib/libv.so.1", "libv.so.1", '0'),
            ("two/libv.so.1", "libv.so.1", '2'),
        ],
        &[],
        &[],
    );
    for sub in [app.join("bin"), in_root.join("bin"), in_root.join("lib")] {
        std::fs::create_dir_all(sub).unwrap();
    }
    let p = |path: &Path| path.to_str().unwrap().to_string();
    let program = app.join("bin/a");
    cc(&[
        "-o",
        &p(&program),
        &p(&dir.join("m.c")),
        &p(&app.join("lib/libv.so.1")),
        "-Wl,--disable-new-dtags,-rpath,$ORIGIN/../lib",
    ]);
    std::fs::copy(&program, in_root.join("bin/b")).unwrap();
    std::fs::copy(dir.join("two/libv.so.1"), in_root.join("lib/libv.so.1")).unwrap();
    let host = resolve(&PathBuf::from("/usr/bin/id"), &Sysroot::new("/")).unwrap();
    let interp = host.interpreter.as_ref().unwrap();
    let libs = host.libs.iter().map(|lib| (&lib.path, &lib.path));
    for (from, to) in libs.chain([(&interp.source, &interp.image_path)]) {
        let to = root.join(to.strip_prefix("/").unwrap());
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::copy(from, to).unwrap();
    }
    assert_eq!(Command::new(&program).status().unwrap().code(), Some(10));
    let pack = |added: &str, output: &Path, packed: &Path| {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "-n", "--packages", "none", "--sysroot"])
            .arg(&root)
            .args(["--add-binary", added, "-o"])
            .args([output, packed])
            .output()
            .unwrap();
        let said = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
        assert_eq!(out.status.code(), Some(0), "{said}");
        said
    };
    // The folder and name of the packed program, those of the added one, and what both return in the image.
    for (at, name, added_at, added, code) in [
        (&app, "a", &in_root, "b", 12),
        (&in_root, "b", &app, "a", 10),
    ] {
        let rootfs = dir.join(name);
        let packed = at.join("bin").join(name);
        let added = Path::new("bin").join(added);
        let added = format!("{}:{}", p(&added_at.join(&added)), p(&app.join(&added)));
        let start = format!(
            "in the image, {0}/bin/{name} loads {0}/bin/../lib/libv.so.1 for `libv.so.1`, not \
             {1}/lib/libv.so.1 on this machine, which `pack` found for it, because the image has the \
             other library at the path of that one. To change that, put a copy of that file, named \
             `libv.so.1`, in another directory",
            p(&app),
            p(at)
        );
        let replaced = format!(
            "the image does not have {0}/lib/libv.so.1: {1}/lib/libv.so.1 has the same path there, \
             {2}/lib/libv.so.1, and replaced it. A program that needs the first one gets the other one",
            p(at),
            p(added_at),
            p(&app)
        );
        for _ in 0..10 {
            let _ = std::fs::remove_dir_all(&rootfs);
            let said = pack(&added, &rootfs, &packed);
            let ours: Vec<_> = said
                .lines()
                .filter(|line| line.contains(" for `"))
                .collect();
            assert_eq!(ours.len(), 1, "{said}");
            assert!(ours[0].contains(&start), "{said}");
            assert_eq!(said.matches(&replaced).count(), 1, "{said}");
        }
        std::fs::create_dir_all(rootfs.join("proc")).unwrap();
        for name in ["a", "b"] {
            let status = in_rootfs(&rootfs, &app.join("bin").join(name)).status();
            assert_eq!(status.unwrap().code(), Some(code), "{name}");
        }
    }
    // With the same content, nothing is lost.
    std::fs::copy(app.join("lib/libv.so.1"), in_root.join("lib/libv.so.1")).unwrap();
    let added = format!("{}:{}", p(&in_root.join("bin/b")), p(&app.join("bin/b")));
    let said = pack(&added, &dir.join("same"), &program);
    assert!(!said.contains("replaced it"), "{said}");
}

// A root in `dir` with the loader and the libraries of the host, and `lib/libv.so.1` beside it. Returns the
// path of the loader.
fn replacing_library(dir: &Path) -> String {
    let root = dir.join("root");
    let host = resolve(&PathBuf::from("/usr/bin/id"), &Sysroot::new("/")).unwrap();
    let interp = host.interpreter.as_ref().unwrap();
    let libs = host.libs.iter().map(|lib| (&lib.path, &lib.path));
    for (from, to) in libs.chain([(&interp.source, &interp.image_path)]) {
        let to = root.join(to.strip_prefix("/").unwrap());
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::copy(from, to).unwrap();
    }
    let needed = [("lib/libv.so.1", "libv.so.1", '2')];
    versions_of_a_library(dir, &needed, &[], &[]);
    interp.image_path.to_str().unwrap().to_string()
}

// TASK-1157. A library has the path of the packed program in the image: one of the root that the program
// needs, or one from outside it that an added program finds through `$ORIGIN`.
#[test]
fn a_library_that_replaces_the_program_is_named() {
    if !can_run_versions() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let (root, app) = (dir.join("root"), dir.join("app"));
    let in_root = root.join(app.strip_prefix("/").unwrap());
    replacing_library(&dir);
    let p = |path: &Path| path.to_str().unwrap().to_string();
    let program = |out: &Path, rpath: &str| {
        let rpath = format!("-Wl,--disable-new-dtags,-rpath,{rpath}");
        let (main, stub) = (p(&dir.join("m.c")), p(&dir.join("stub/libv.so.1")));
        cc(&["-o", &p(out), &main, &stub, &rpath]);
    };
    let main = app.join("prog");
    let added = format!("{0}:{0}", p(&app.join("other")));
    // The folder of the packed program, that of the library, and the arguments of `pack`.
    for (at, lib_at, args) in [
        (&app, &in_root, &[][..]),
        (&in_root, &app, &["--add-binary", &*added]),
    ] {
        for dir in [at, lib_at] {
            let _ = std::fs::remove_dir_all(dir);
            std::fs::create_dir_all(dir).unwrap();
        }
        program(&at.join("prog"), &p(&app));
        if !args.is_empty() {
            program(&app.join("other"), "$ORIGIN");
            cc(&["-o", &p(&at.join("prog")), &p(&dir.join("n.c"))]);
        }
        let pack = |name: &str| {
            let rootfs = dir.join(name);
            let _ = std::fs::remove_dir_all(&rootfs);
            let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
                .args(["pack", "-n", "--packages", "none", "--format", "json"])
                .arg("--sysroot")
                .arg(&root)
                .args(args)
                .arg("-o")
                .args([&rootfs, &at.join("prog")])
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(0), "{said}");
            let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            let warnings = report["warnings"].as_array().unwrap().iter();
            let warnings = warnings.map(|w| w.as_str().unwrap().to_string());
            let ours = warnings.filter(|w| w.contains(" replaced "));
            (rootfs, ours.collect::<Vec<_>>())
        };
        // Beside the program, so nothing is replaced.
        std::fs::copy(dir.join("lib/libv.so.1"), lib_at.join("libv.so.1")).unwrap();
        assert_eq!(pack("without").1, [""; 0]);
        // Behind a link to a file with the name of the program.
        std::fs::rename(lib_at.join("libv.so.1"), lib_at.join("prog")).unwrap();
        std::os::unix::fs::symlink("prog", lib_at.join("libv.so.1")).unwrap();
        let (rootfs, warnings) = pack("with");
        let told = format!(
            "{} replaced the program {} in the image, because both have the path {} there. Running that \
             path does not start the program",
            p(&lib_at.join("prog")),
            p(&at.join("prog")),
            p(&main)
        );
        assert_eq!(warnings, [told]);
        let staged = std::fs::read(rootfs.join(main.strip_prefix("/").unwrap())).unwrap();
        assert_eq!(staged, std::fs::read(lib_at.join("prog")).unwrap());
        std::fs::create_dir_all(rootfs.join("proc")).unwrap();
        assert!(!in_rootfs(&rootfs, &main).status().unwrap().success());
    }
}

// An added program needs the packed one as a library, which puts it back after a library of the root.
#[test]
fn a_program_that_is_put_back_after_a_library_gives_no_warning() {
    if !can_run_versions() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let (root, app) = (dir.join("root"), dir.join("app"));
    let in_root = root.join(app.strip_prefix("/").unwrap());
    let interp = replacing_library(&dir);
    let p = |path: &Path| path.to_str().unwrap().to_string();
    let main = app.join("prog");
    let added = format!("{0}:{0}", p(&app.join("other")));
    for dir in [&app, &in_root] {
        std::fs::create_dir_all(dir).unwrap();
    }
    std::fs::copy(dir.join("lib/libv.so.1"), in_root.join("prog")).unwrap();
    std::os::unix::fs::symlink("prog", in_root.join("libv.so.1")).unwrap();
    let shared = "int ver(void);int f(void){return ver();}";
    let section = "__attribute__((section(\".interp\")))";
    let shared = format!("const char interp[] {section}=\"{interp}\";{shared}");
    std::fs::write(dir.join("s.c"), shared).unwrap();
    std::fs::write(dir.join("o.c"), "int f(void);int main(void){return f();}").unwrap();
    let rpath = format!("-Wl,--disable-new-dtags,-rpath,{}", p(&app));
    let (code, stub) = (p(&dir.join("s.c")), p(&dir.join("stub/libv.so.1")));
    let shared = ["-shared", "-fPIC", &rpath, "-o", &p(&main)];
    cc(&[&shared[..], &[&code, &stub]].concat());
    let (other, code) = (p(&app.join("other")), p(&dir.join("o.c")));
    let search = format!("-L{}", p(&app));
    let link = ["-Wl,--allow-shlib-undefined", &search, "-l:prog"];
    let own = "-Wl,--disable-new-dtags,-rpath,$ORIGIN";
    cc(&[&["-o", &other, &code][..], &link, &[own]].concat());
    let rootfs = dir.join("back");
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "-n", "--packages", "none", "--sysroot"])
        .arg(&root)
        .args(["--add-binary", &added, "-o"])
        .args([&rootfs, &main])
        .output()
        .unwrap();
    let said = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
    assert_eq!(out.status.code(), Some(0), "{said}");
    let staged = std::fs::read(rootfs.join(main.strip_prefix("/").unwrap())).unwrap();
    assert_eq!(staged, std::fs::read(&main).unwrap());
    // The library that lost its path is named.
    assert!(said.contains(" and replaced it. "), "{said}");
    assert!(!said.contains(" replaced the program "), "{said}");
}

// The cache has no entry for a name that is no soname, so the loader finds it in a default directory.
#[test]
fn a_name_that_only_a_default_directory_has_gives_no_warning() {
    if !can_run_versions() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let root = dir.join("root");
    versions_of_a_library(
        &root,
        &[("usr/lib/libreal.so.1.0", "libreal.so.1", '0')],
        &[("usr/lib/libv.so.1", "libreal.so.1.0")],
        &[("d", "opt")],
    );
    let host = resolve(&PathBuf::from("/usr/bin/id"), &Sysroot::new("/")).unwrap();
    let interp = host.interpreter.as_ref().unwrap();
    let libs = host.libs.iter().map(|lib| (&lib.path, &lib.path));
    for (from, to) in libs.chain([(&interp.source, &interp.image_path)]) {
        let to = root.join(to.strip_prefix("/").unwrap());
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::copy(from, to).unwrap();
    }
    let rootfs = dir.join("rootfs");
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "-n", "--packages", "none", "--sysroot"])
        .arg(&root)
        .arg("-o")
        .arg(&rootfs)
        .arg(root.join("bin/d"))
        .output()
        .unwrap();
    let said = [&out.stdout[..], &out.stderr].concat();
    let said = String::from_utf8_lossy(&said);
    assert_eq!(out.status.code(), Some(0), "{said}");
    assert!(
        !said.contains(" loads ") && !said.contains(" needs `"),
        "{said}"
    );
    let cache = std::fs::read(rootfs.join("etc/ld.so.cache")).unwrap();
    let names = scratchsmith::ldcache::index(&cache).unwrap();
    assert!(!names.contains_key(&b"libv.so.1"[..]));
    std::fs::create_dir_all(rootfs.join("proc")).unwrap();
    let status = in_rootfs(&rootfs, Path::new("/bin/d"))
        .output()
        .unwrap()
        .status;
    assert_eq!(status.code(), Some(10));
}

// TASK-1087. Of a library in `/usr/lib` and in the directory of libc, `graph` in the root, `graph` and
// `pack` with `--sysroot`, and the root's own loader all take one copy.
#[test]
fn a_library_in_two_default_directories_is_the_one_that_the_loader_takes() {
    if !can_run_versions() {
        return;
    }
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let root = dir.join("root");
    let scratchsmith = Path::new(env!("CARGO_BIN_EXE_scratchsmith"));
    let host = resolve(scratchsmith, &Sysroot::new("/")).unwrap();
    let interp = host.interpreter.as_ref().unwrap();
    let files = host.libs.iter().map(|lib| (&*lib.path, &*lib.path));
    let own = Path::new("/scratchsmith");
    for (from, to) in files.chain([(&*interp.source, &*interp.image_path), (scratchsmith, own)]) {
        let to = root.join(to.strip_prefix("/").unwrap());
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        // A child writes what this test runs, as with `write_program`.
        let copied = Command::new("cp").arg(from).arg(to).status().unwrap();
        assert!(copied.success());
    }
    let libc = host.libs.iter().find(|lib| lib.soname == "libc.so.6");
    let libc_dir = libc.unwrap().path.parent().unwrap();
    if libc_dir == Path::new("/usr/lib") {
        skip_optional("libc is in /usr/lib, so there is no second directory");
        return;
    }
    let p = |path: &Path| path.to_str().unwrap().to_string();
    std::fs::create_dir_all(root.join("usr/lib")).unwrap();
    std::fs::create_dir_all(root.join("proc")).unwrap();
    let source = dir.join("dup.c");
    let soname = "-Wl,-soname,libdup.so.1";
    let copies = [(Path::new("/usr/lib"), 11), (libc_dir, 22)];
    for (at, code) in copies {
        std::fs::write(&source, format!("int dup_id(void) {{ return {code}; }}")).unwrap();
        let lib = root.join(at.strip_prefix("/").unwrap()).join("libdup.so.1");
        cc(&["-shared", "-fPIC", soname, "-o", &p(&lib), &p(&source)]);
    }
    let taken = libc_dir.join("libdup.so.1");
    let main = dir.join("main.c");
    std::fs::write(
        &main,
        "int dup_id(void); int main(void) { return dup_id(); }",
    )
    .unwrap();
    let lib = root.join(taken.strip_prefix("/").unwrap());
    cc(&["-o", &p(&root.join("app")), &p(&main), &p(&lib)]);

    let app = Path::new("/app");
    let ran = in_rootfs(&root, app).output().unwrap();
    assert_eq!(ran.status.code(), Some(22), "{}", text(&ran));

    let native = in_rootfs(&root, own).args(["graph", "/app"]).output();
    let mut sysroot = Command::new(scratchsmith);
    let sysroot = sysroot.args(["graph", "--sysroot", &p(&root), &p(&root.join("app"))]);
    for (out, taken) in [(native, &taken), (sysroot.output(), &lib)] {
        let out = out.unwrap();
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && said.contains(&p(taken)),
            "{}",
            text(&out)
        );
    }

    let rootfs = dir.join("rootfs");
    let args = ["--sysroot".as_ref(), root.as_os_str()];
    pack_rootfs(&rootfs, &[&args[..], &[root.join("app").as_ref()]].concat()).unwrap();
    assert!(!rootfs.join("usr/lib/libdup.so.1").exists());
    std::fs::create_dir_all(rootfs.join("proc")).unwrap();
    let ran = in_rootfs(&rootfs, app).output().unwrap();
    assert_eq!(ran.status.code(), Some(22), "{}", text(&ran));
}

// Pack with `args` and get the warnings of the report and each line of standard error that names 3.0.
fn reported_and_named_3_0(dir: &Path, path: &str, args: &[&str]) -> (Vec<String>, Vec<String>) {
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .env("PATH", path)
        .current_dir(dir)
        .args(["pack", "--packages", "none", "--format", "json"])
        .args(args)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{args:?}: {stderr}");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let warnings = report["warnings"].as_array().unwrap().iter();
    let warnings = warnings.map(|w| w.as_str().unwrap().to_string());
    let named = stderr.lines().filter(|line| line.contains("3.0"));
    (warnings.collect(), named.map(str::to_string).collect())
}

// TASK-950. The image does not have the link in `sys` that leads the resolver to the library. Only a
// smoke-run names 3.0, and only for a program that cannot start.
#[test]
fn a_smoke_run_names_3_0_for_a_program_that_cannot_start() {
    if !can_build_for("glibc") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = &tmp.path().canonicalize().unwrap();
    versions_of_a_library(
        dir,
        &[("far/libreal.so.1.2", "libreal.so.1", '2')],
        &[("sys/libv.so.1", "../far/libreal.so.1.2")],
        &[("b", "sys"), ("n", "sys")],
    );
    let plugin = "int ver(void);int run(void){return ver();}";
    let sys = format!("{}/sys", dir.display());
    build_object("glibc", dir, "plugin.so", plugin, &["stub/libv.so.1"], &sys);
    let path = path_with_an_engine_that_starts_anything(&dir.join("bin"));
    let run = |args: &[&str]| {
        let (warnings, named) = reported_and_named_3_0(dir, &path, args);
        let missed = warnings.into_iter().filter(|w| w.contains(" needs `"));
        (missed.collect::<Vec<_>>(), named)
    };

    let tool = dir.join("bin/b");
    let tool = ["--add-binary", tool.to_str().unwrap(), "bin/n"];
    let (missed, named) = run(&[&["--smoke"], &tool[..]].concat());
    assert_eq!(missed.len(), 1, "{missed:?}");
    assert!(missed[0].contains("/bin/b cannot start"), "{missed:?}");
    let want = format!(
        "warning: --smoke passing a pack that warned that a file will not start is deprecated, and \
         3.0 will fail the pack. The program started, but this will not: {}",
        missed[0]
    );
    assert_eq!(named, [want]);
    for sink in [&["-n", "-o", "rootfs"][..], &["--oci-archive", "n.tar"]] {
        let got = run(&[sink, &tool].concat());
        assert_eq!(got, (missed.clone(), vec![]), "{sink:?}");
    }
    for flag in ["--include", "--add-binary"] {
        let plugin = dir.join("plugin.so");
        let (missed, named) = run(&["--smoke", flag, plugin.to_str().unwrap(), "bin/n"]);
        assert_eq!(missed.len(), 1, "{missed:?}");
        assert!(missed[0].contains(" cannot open "), "{missed:?}");
        assert_eq!(named, [""; 0], "{flag}");
    }
}

// TASK-1146. The second program leads the added library to a copy of another byte order. Up to 2.9.5 both
// copies ship with no warning, and the notice takes none away.
#[test]
fn a_musl_image_keeps_a_library_of_another_byte_order_that_a_second_program_finds() {
    if !can_build_for("musl") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = &tmp.path().canonicalize().unwrap();
    let main = "int main(void){return 0;}";
    let at = |sub: &str| format!("{}/{sub}", dir.display());
    build_object("musl", dir, "p/libz9.so", "int z(void){return 0;}", &[], "");
    let calls_z = "int z(void);int l(void){return z();}";
    build_object("musl", dir, "libl.so", calls_z, &["p/libz9.so"], "");
    let source = at("main.c");
    std::fs::write(&source, main).unwrap();
    for (name, search) in [("one", "p"), ("two", "q")] {
        let rpath = format!("-Wl,--disable-new-dtags,-rpath,{}", at(search));
        build_for("musl", &["-o", &at(name), &source, &rpath]);
    }
    let big = big_endian(dso_bytes(host_machine(), [], vec![0]));
    std::fs::create_dir_all(dir.join("q")).unwrap();
    std::fs::write(dir.join("q/libz9.so"), &big).unwrap();
    let path = std::env::var("PATH").unwrap();
    let (two, lib) = (format!("{}:/two", at("two")), at("libl.so"));
    let args = ["-n", "-o", "out", "--add-binary", &two];
    let args = [&args[..], &["--add-binary", &lib, "one"]].concat();
    let (_, named) = reported_and_named_3_0(dir, &path, &args);
    assert_eq!(named.len(), 1, "{named:?}");
    assert!(
        named[0].contains("so musl will not load it and the program cannot open it"),
        "{named:?}"
    );
    let out = dir.join("out");
    let in_image = |sub: &str| out.join(at(sub).trim_start_matches('/'));
    assert!(std::fs::read(in_image("q/libz9.so")).unwrap() == big);
    assert!(in_image("p/libz9.so").exists());
}

// TASK-950. 3.0 refuses each of these packs for a reason that has its own line. The report also says that
// the program cannot start, and the smoke-run adds no second line for that.
#[test]
fn a_smoke_run_names_3_0_once_for_one_cause() {
    if !can_build_for("glibc") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = &tmp.path().canonicalize().unwrap();
    let path = path_with_an_engine_that_starts_anything(dir);
    let x = "int x(void){return 0;}";
    let calls_x = "int x(void);int main(void){return x();}";
    let check = |args: &[&str], says: &str| {
        let (warnings, named) = reported_and_named_3_0(dir, &path, args);
        let missed = warnings.iter().filter(|w| w.contains("app cannot start"));
        assert_eq!(missed.count(), 1, "{says}: {warnings:?}");
        assert_eq!(named.len(), 1, "{says}: {named:?}");
        assert!(named[0].contains(says), "{named:?}");
    };

    // Only the plugin leads to `x.so`, which ldconfig does not cache.
    for (file, body, need, rpath) in [
        ("plug/x.so", x, None, ""),
        (
            "own/libdep.so",
            "int x(void);int dep(void){return x();}",
            Some("plug/x.so"),
            "",
        ),
        (
            "plug/plugin.so",
            "int dep(void);int run(void){return dep();}",
            Some("own/libdep.so"),
            "$ORIGIN:$ORIGIN/../own",
        ),
        (
            "own/libl.so",
            "int dep(void);int l(void){return dep();}",
            Some("own/libdep.so"),
            "",
        ),
        (
            "own/libk.so",
            "int l(void);int k(void){return l();}",
            Some("own/libl.so"),
            "",
        ),
        (
            "app",
            "int k(void);int main(void){return k();}",
            Some("own/libk.so"),
            "$ORIGIN/own",
        ),
    ] {
        build_object("glibc", dir, file, body, need.as_slice(), rpath);
    }
    let plugin = dir.join("plug/plugin.so");
    let plugin = plugin.to_str().unwrap();
    check(
        &["--smoke", "--include", plugin, "app"],
        "only an --include library",
    );

    // The search path leads to the library over a link that the image does not have. In the first
    // two directories the library is of another architecture or byte order. The name of the third one holds
    // a line break, so the image's list leaves it out.
    for (case, real, name, says) in [
        ("arch", "far/y.so", "x.so", "3.0 will refuse the library"),
        ("order", "far/y.so", "x.so", "is a big-endian "),
        (
            "break",
            "a\nb/libx.so",
            "libx.so",
            "whose name holds a line break",
        ),
    ] {
        let dir = dir.join(case);
        let (link, real) = (format!("sys/{name}"), dir.join(real));
        build_object("glibc", &dir, &link, x, &[], "");
        build_object("glibc", &dir, "app", calls_x, &[&link], "$ORIGIN/sys");
        std::fs::create_dir_all(real.parent().unwrap()).unwrap();
        std::fs::rename(dir.join(&link), &real).unwrap();
        std::os::unix::fs::symlink(&real, dir.join(&link)).unwrap();
        if case == "arch" {
            let mut bytes = std::fs::read(&real).unwrap();
            // e_machine is the little-endian u16 at offset 18 of the ELF header.
            bytes[18..20].copy_from_slice(&243u16.to_le_bytes()); // EM_RISCV
            std::fs::write(&real, bytes).unwrap();
        }
        if case == "order" {
            std::fs::write(&real, big_endian(dso_bytes(host_machine(), [], vec![0]))).unwrap();
        }
        let app = dir.join("app");
        check(&["--smoke", app.to_str().unwrap()], says);
    }
}
