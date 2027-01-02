//! Packs and graphs against the root of an image (`--sysroot-image`) from a mock registry (wiremock) on a
//! loopback port. No test here needs a Docker daemon or the network. Each needs `/usr/bin/id` or
//! `musl-gcc`, for a program whose libraries a first pack puts into the image, and skips without it.

// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping.
#![allow(clippy::disallowed_methods)]

use serde_json::{json, Value};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

mod common;
use common::differential::{chroot_available, in_rootfs};
use common::{
    cc, cc_available, fake_tools, glibc_fixture, mock_server, musl_gcc, sha256_hex, skip_required,
    tool_available,
};

const HOST: &str = if cfg!(target_arch = "x86_64") {
    "amd64"
} else {
    "arm64"
};

// base64("u:s3cret")
const LOGIN: &str = "dTpzM2NyZXQ=";

// An image in a mock registry with the libraries of `bin` on this host, and folders for the packs.
struct Distro {
    rt: tokio::runtime::Runtime,
    server: MockServer,
    bin: String,
    tmp: tempfile::TempDir,
    // The same image, unpacked.
    root: PathBuf,
    manifest: String,
}

impl Distro {
    fn new() -> Option<Self> {
        Self::with(|answer| answer, false)
    }

    // `change` gets the answer for the layer. With `private`, each request needs the login.
    fn with(change: fn(ResponseTemplate) -> ResponseTemplate, private: bool) -> Option<Self> {
        let Some((bin, _)) = glibc_fixture() else {
            skip_required("no dynamic glibc /usr/bin/id to pack");
            return None;
        };
        Some(Self::of(bin.to_owned(), &[], &[], change, private))
    }

    // `files` are added to the image: what each holds, and its path there. `args` are more options of
    // the pack that makes the image.
    fn of(
        bin: String,
        files: &[(&str, &str)],
        args: &[String],
        change: fn(ResponseTemplate) -> ResponseTemplate,
        private: bool,
    ) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        for dir in ["tmp", "login", "layout"] {
            std::fs::create_dir(tmp.path().join(dir)).unwrap();
        }
        let (archive, root) = (tmp.path().join("distro.tar"), tmp.path().join("root"));
        let layout = tmp.path().join("layout");
        let run = |args: &[&OsStr]| {
            let out = scratchsmith(tmp.path()).args(args).output().unwrap();
            assert_eq!(out.status.code(), Some(0), "{args:?}: {}", stderr(&out));
        };
        let mut pack: Vec<std::ffi::OsString> =
            vec!["pack".into(), "--packages=none".into(), bin.clone().into()];
        pack.extend(["--oci-archive".into(), archive.clone().into()]);
        pack.extend(args.iter().map(Into::into));
        for (n, (text, at)) in files.iter().enumerate() {
            let file = tmp.path().join(format!("added-{n}"));
            std::fs::write(&file, text).unwrap();
            pack.push(format!("--add-file={}:{at}", file.display()).into());
        }
        run(&pack.iter().map(AsRef::as_ref).collect::<Vec<_>>());
        run(&["unpack".as_ref(), archive.as_ref(), root.as_ref()]);
        tar::Archive::new(std::fs::File::open(&archive).unwrap())
            .unpack(&layout)
            .unwrap();
        let read = |path: &str| -> Value {
            serde_json::from_slice(&std::fs::read(layout.join(path)).unwrap()).unwrap()
        };
        let digest = |descriptor: &Value| descriptor["digest"].as_str().unwrap().to_owned();
        let blob = |digest: &str| format!("blobs/{}", digest.replace(':', "/"));
        let manifest = digest(&read("index.json")["manifests"][0]);
        let parts = read(&blob(&manifest));
        let (rt, server) = mock_server();
        let distro = Distro {
            rt,
            server,
            bin,
            tmp,
            root,
            manifest,
        };
        let answer = |digest: &str| {
            let bytes = std::fs::read(layout.join(blob(digest))).unwrap();
            ResponseTemplate::new(200).set_body_bytes(bytes)
        };
        let (config, layer) = (digest(&parts["config"]), digest(&parts["layers"][0]));
        distro.serve(
            "manifests",
            &distro.manifest,
            answer(&distro.manifest),
            private,
        );
        distro.serve("blobs", &config, answer(&config), private);
        distro.serve("blobs", &layer, change(answer(&layer)), private);
        if private {
            let ask =
                ResponseTemplate::new(401).insert_header("WWW-Authenticate", "Basic realm=\"r\"");
            let mock = Mock::given(method("GET"))
                .respond_with(ask)
                .with_priority(9);
            distro.rt.block_on(mock.mount(&distro.server));
        }
        distro
    }

    fn serve(&self, kind: &str, digest: &str, answer: ResponseTemplate, private: bool) {
        let mut mock = Mock::given(method("GET")).and(path(format!("/v2/app/{kind}/{digest}")));
        if private {
            mock = mock.and(header("authorization", format!("Basic {LOGIN}").as_str()));
        }
        self.rt
            .block_on(mock.respond_with(answer).mount(&self.server));
    }

    // An index that lists the image for `architecture`.
    fn index(&self, architecture: &str) -> String {
        let file = self.manifest.replace(':', "/");
        let file = std::fs::metadata(self.tmp.path().join("layout/blobs").join(file)).unwrap();
        let index = json!({ "manifests": [{
            "digest": self.manifest,
            "size": file.len(),
            "platform": { "os": "linux", "architecture": architecture },
        }] });
        let bytes = serde_json::to_vec(&index).unwrap();
        let digest = format!("sha256:{}", sha256_hex(&bytes));
        let answer = ResponseTemplate::new(200).set_body_bytes(bytes);
        self.serve("manifests", &digest, answer, false);
        digest
    }

    fn image(&self, digest: &str) -> String {
        format!("{}/app@{digest}", self.server.address())
    }

    fn at(&self, name: &str) -> String {
        self.tmp.path().join(name).to_str().unwrap().to_owned()
    }

    fn run(&self, args: &[&str]) -> Output {
        scratchsmith(self.tmp.path()).args(args).output().unwrap()
    }

    fn requests(&self) -> usize {
        let seen = self.rt.block_on(self.server.received_requests());
        seen.unwrap().len()
    }

    // How many entries the packs have in their `$TMPDIR`.
    fn temporary(&self) -> usize {
        std::fs::read_dir(self.at("tmp")).unwrap().count()
    }
}

// The command, with its temporary files and its login under `base`.
fn scratchsmith(base: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
    command
        .current_dir(base)
        .env("TMPDIR", base.join("tmp"))
        .env("HOME", base)
        .env("DOCKER_CONFIG", base.join("login"));
    command
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn report(out: &Output) -> Value {
    assert_eq!(out.status.code(), Some(0), "{}", stderr(out));
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn a_pack_against_an_image_is_the_pack_against_its_root() {
    let Some(distro) = Distro::new() else { return };
    packs_as_against_its_root(&distro, "glibc");
}

// Against the single image and an index, by the archives.
fn packs_as_against_its_root(distro: &Distro, libc: &str) {
    let pack = |flag: &str, root: &str| {
        let archive = distro.at("app.tar");
        let args = ["pack", "--format=json", "--packages=none", "--oci-archive"];
        let out = distro.run(&[&args[..], &[&archive, flag, root, &distro.bin]].concat());
        (report(&out), stderr(&out), std::fs::read(archive).unwrap())
    };
    let (direct, _, archive) = pack("--sysroot", distro.root.to_str().unwrap());
    assert_eq!(direct["sysroot_image"], Value::Null);
    assert_eq!(direct["libc"], json!(libc));
    let index = distro.index(HOST);
    for digest in [&distro.manifest, &index] {
        let image = distro.image(digest);
        let (packed, said, made) = pack("--sysroot-image", &image);
        let line = format!("pulling {image} for linux/{HOST} (");
        assert!(said.starts_with(&line), "{said}");
        assert!(said.ends_with(" MiB) into $TMPDIR\n"), "{said}");
        assert_eq!(said.lines().count(), 1, "{said}");
        // So no part of the temporary path is in the image.
        assert!(made == archive, "another image");
        assert_eq!(packed["sysroot_image"], json!(image));
        let sysroot = packed["sysroot"].as_str().unwrap();
        assert!(sysroot.contains("/tmp/scratchsmith-root-"), "{sysroot}");
        assert_eq!(distro.temporary(), 0);
    }
}

#[test]
fn a_graph_reads_the_libraries_of_the_image() {
    let Some(distro) = Distro::new() else { return };
    let image = distro.image(&distro.manifest);
    let graph = ["graph", "--format=json", &distro.bin];
    let out = distro.run(&[&graph[..], &["--sysroot-image", &image]].concat());
    let line = format!("pulling {image} for linux/{HOST} (");
    assert!(stderr(&out).starts_with(&line), "{}", stderr(&out));
    let read = report(&out);
    assert_eq!(read["sysroot_image"], json!(image));
    let sysroot = read["sysroot"].as_str().unwrap();
    assert!(sysroot.contains("/tmp/scratchsmith-root-"), "{sysroot}");
    let inside = |node: &&Value| node["id"].as_str().unwrap().starts_with(sysroot);
    let nodes = read["nodes"].as_array().unwrap();
    assert!(nodes.iter().filter(inside).count() >= 2, "{read}");
    let text = distro.run(&["graph", "--sysroot-image", &image, &distro.bin]);
    let text = String::from_utf8(text.stdout).unwrap();
    for node in nodes.iter().filter(inside) {
        let path = node["id"].as_str().unwrap().strip_prefix(sysroot).unwrap();
        assert!(text.contains(&format!(" ({path})")), "{path}: {text}");
    }
    assert!(!text.contains("scratchsmith-root-"), "{text}");
    assert_eq!(distro.temporary(), 0);
    assert_eq!(report(&distro.run(&graph))["sysroot_image"], Value::Null);
}

// The temporary directory of the root means nothing to the user.
#[test]
fn a_message_about_the_root_names_the_image() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no dynamic glibc /usr/bin/id to pack");
    };
    let files = [
        ("no database", "/usr/lib/apk/db/installed"),
        ("no database", "/lib/apk/db/installed"),
        ("\x7fELF", "/bad.so"),
    ];
    let distro = Distro::of(bin.to_owned(), &files, &[], |answer| answer, false);
    let image = distro.image(&distro.manifest);
    let out = distro.at("out");
    let image_root = ["--format=json", "--sysroot-image", &image];
    let pack = [&["pack", "-n", "-o", &out][..], &image_root].concat();
    let graph = [&["graph"][..], &image_root].concat();
    let no_library = format!("(read as \"/none.so\" in the root of --sysroot-image {image})");
    for (command, more, want) in [
        (
            &pack[..],
            &["--packages=report"][..],
            format!("/apk/db/installed in --sysroot-image {image}"),
        ),
        (
            &pack,
            &["--include=/bad.so", "--packages=none"],
            format!("/bad.so in --sysroot-image {image} starts like an ELF"),
        ),
        (&graph, &["--verbose"], format!("{image}:/")),
        (
            &pack,
            &["--ca-certs", "--packages=none"],
            format!("--ca-certs: --sysroot-image {image} has no CA bundle"),
        ),
        (
            &pack,
            &["--locale=C.utf8", "--packages=none"],
            format!("--locale C.utf8: --sysroot-image {image} has no /usr/lib/locale/C.utf8"),
        ),
        (&pack, &["--include=/none.so"], no_library.clone()),
        (&graph, &["--include=/none.so"], no_library),
    ] {
        let run = distro.run(&[command, more, &[&distro.bin]].concat());
        // A warning is in the report, and an error is not.
        let said = stderr(&run) + &String::from_utf8_lossy(&run.stdout).replace("\\\"", "\"");
        assert!(said.contains(&want), "{want}: {said}");
        let report: Value = serde_json::from_slice(&run.stdout).unwrap_or_default();
        let said = stderr(&run) + &report["warnings"].to_string();
        assert!(!said.contains("scratchsmith-root-"), "{said}");
        let _ = std::fs::remove_dir_all(&out);
    }
}

// `pack` writes /etc/nsswitch.conf over the library at that path. The warning on it names the library in the image
// and gives no command, because `--add-file` cannot name a file of an image.
#[test]
fn a_library_that_the_loader_does_not_find_is_named_in_its_image() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no dynamic glibc /usr/bin/id to pack");
    };
    if !cc_available() {
        return skip_required("no C compiler");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let at = |name: &str| base.join(name).to_str().unwrap().to_owned();
    let (lib, link, prog, second) = (at("libf.so"), at("link"), at("prog"), at("second"));
    std::fs::write(at("f.c"), "int f(void){return 7;}").unwrap();
    std::fs::write(at("main.c"), "int f(void);int main(void){return f();}").unwrap();
    let so = ["-shared", "-fPIC", "-Wl,-soname,libf.so", "-o"];
    cc(&[&so[..], &[&lib, &at("f.c")]].concat());
    for (program, dirs) in [(&prog, "/opt/l:/opt/m"), (&second, "/opt/m")] {
        let search = format!("-Wl,--enable-new-dtags,-rpath,{dirs}");
        cc(&["-o", program, &at("main.c"), &lib, &search]);
    }
    std::os::unix::fs::symlink("../../etc/nsswitch.conf", &link).unwrap();
    // The pack that makes the image must not write that file, but the image has the NSS modules.
    let Some(from) = Distro::new() else { return };
    let root = from.root.to_str().unwrap();
    let graph = report(&from.run(&["graph", "--format=json", "--sysroot", root, bin]));
    let mut ids = graph["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|node| node["id"].as_str());
    let libc = ids.find(|id| id.ends_with("/libc.so.6")).unwrap();
    let modules = std::fs::read_dir(Path::new(libc).parent().unwrap()).unwrap();
    let modules = modules.map(|entry| entry.unwrap().path().to_str().unwrap().to_owned());
    let modules = modules.filter(|path| path.contains("/libnss_") || path.contains("/libresolv"));
    let mut add: Vec<String> = modules
        .map(|path| format!("--add-file={path}:{}", path.strip_prefix(root).unwrap()))
        .collect();
    add.extend([
        "--symlinks=preserve".to_owned(),
        "--nss=none".to_owned(),
        format!("--add-file={lib}:/etc/nsswitch.conf"),
        format!("--add-file={link}:/opt/l/libf.so"),
        format!("--add-file={lib}:/opt/m/libf.so"),
    ]);
    let distro = Distro::of(bin.to_owned(), &[], &add, |answer| answer, false);
    let (image, out) = (distro.image(&distro.manifest), distro.at("out"));
    let root = format!("--sysroot-image={image}");
    let pack = ["pack", "-n", "--format=json", "--packages=none", "-o", &out];
    let missed = format!(
        "{prog} needs `libf.so`. In the image, another file replaced it at /etc/nsswitch.conf, so {prog} cannot \
         start. Put it where the loader looks: add /etc/nsswitch.conf in --sysroot-image {image} with --add-file \
         SRC:DST, where DST is /opt/l/libf.so. To change or add a file of an image, unpack it once and \
         name that root with --sysroot"
    );
    let other = format!(
        "in the image, {prog} loads /opt/m/libf.so for `libf.so`, not /etc/nsswitch.conf in --sysroot-image \
         {image}, which `pack` found for it, because another file replaced that one in the image. "
    );
    let second = format!("--add-binary={second}:/opt/second");
    for (more, want) in [(&[][..], missed), (&[second.as_str()], other)] {
        let _ = std::fs::remove_dir_all(&out);
        let run = distro.run(&[&pack[..], &[&root], more, &[&prog]].concat());
        let report = report(&run);
        let warnings = report["warnings"].as_array().unwrap();
        let mut texts = warnings.iter().filter_map(Value::as_str);
        assert!(
            texts.any(|text| text.starts_with(&want)),
            "{want}: {report}"
        );
    }
}

#[test]
fn a_root_with_no_package_database_is_named_by_its_image() {
    let Some(distro) = Distro::new() else { return };
    let (image, out) = (distro.image(&distro.manifest), distro.at("out"));
    let args = [
        "pack",
        "-n",
        "-o",
        &out,
        "--packages=report",
        "--sysroot-image",
    ];
    let run = distro.run(&[&args[..], &[&image, &distro.bin]].concat());
    let want = format!("--packages: --sysroot-image {image} has no dpkg, rpm or apk database");
    let said = String::from_utf8_lossy(&run.stdout).into_owned();
    assert!(said.contains(&want), "{said}");
}

// The staged glibc is that of the root, so another host changes nothing.
#[test]
fn a_version_gap_names_where_a_newer_glibc_would_come_from() {
    let Some(distro) = Distro::new() else { return };
    let (image, out, new) = (
        distro.image(&distro.manifest),
        distro.at("out"),
        distro.at("new"),
    );
    // One needed version becomes GLIBC_2.99, at the same length.
    let mut bytes = std::fs::read(&distro.bin).unwrap();
    let two_digits = |w: &[u8]| {
        w.starts_with(b"GLIBC_2.") && w[8..10].iter().all(u8::is_ascii_digit) && w[10] == 0
    };
    let at = bytes.windows(11).position(two_digits).unwrap();
    bytes[at + 8..at + 10].copy_from_slice(b"99");
    std::fs::write(&new, bytes).unwrap();
    for (from, want) in [
        (&["--sysroot-image", &image][..], "Pack against an image"),
        (
            &["--sysroot", distro.root.to_str().unwrap()],
            "Pack against a root",
        ),
        (&[], "Pack on a host"),
    ] {
        let args = ["pack", "-n", "-o", &out, "--format=json", "--packages=none"];
        let run = distro.run(&[&args[..], from, &[&new]].concat());
        let warnings = report(&run)["warnings"].to_string();
        let want = format!("so it will not start. {want} whose glibc is 2.99 or newer\"");
        assert!(warnings.contains(&want), "{want}: {warnings}");
        std::fs::remove_dir_all(&out).unwrap();
    }
}

// A warning of the pull counts as one of the pack, so in 2.x a program that the kernel refused passes.
#[test]
fn a_warning_of_the_pull_keeps_a_refused_smoke_run_at_exit_0() {
    let Some(distro) = Distro::new() else { return };
    let image = distro.image(&distro.manifest);
    let name = Path::new(&distro.bin)
        .file_name()
        .unwrap()
        .to_str()
        .unwrap();
    let engine = format!(
        r#"case "$1" in
run) echo 'exec container process `/usr/bin/{name}`: Exec format error' >&2; exit 1 ;;
inspect) echo '2026-12-22 01:13:17.789920954 -0800 PST' ;;
esac"#
    );
    let tools = fake_tools(distro.tmp.path(), &[("podman", &engine)]);
    for (login, code) in [("{}", 1), ("no JSON", 0)] {
        std::fs::write(distro.at("login/config.json"), login).unwrap();
        let run = scratchsmith(distro.tmp.path())
            .args(["pack", "--smoke", "--packages=none", "--runtime=podman"])
            .args(["--entrypoint", name, "--sysroot-image", &image, &distro.bin])
            .env("PATH", &tools)
            .output()
            .unwrap();
        let said = stderr(&run);
        assert_eq!(run.status.code(), Some(code), "{said}");
        let warned = said.contains("cannot be read or parsed");
        assert_eq!(warned, code == 0, "{said}");
        let passes = said.contains("the kernel refused the program, so it did not start");
        assert_eq!(passes, code == 0, "{said}");
    }
}

// No phase of its own holds it.
#[test]
fn the_total_time_of_a_pack_holds_the_pull() {
    const PULL: u64 = 500;
    let slow = |answer: ResponseTemplate| answer.set_delay(std::time::Duration::from_millis(PULL));
    let Some(distro) = Distro::with(slow, false) else {
        return;
    };
    let (image, out) = (distro.image(&distro.manifest), distro.at("out"));
    let args = ["pack", "--format=json", "--packages=none", "-n", "-o", &out];
    let run = distro.run(&[&args[..], &["--sysroot-image", &image, &distro.bin]].concat());
    let timings = report(&run)["timings"].as_object().unwrap().clone();
    let phases = timings.iter().filter(|(name, _)| *name != "total_ms");
    let phases: u64 = phases.filter_map(|(_, ms)| ms.as_u64()).sum();
    let total = timings["total_ms"].as_u64().unwrap();
    assert!(total >= phases + PULL, "{timings:?}");
}

// Each is refused before a request, and before a look at the directory, which is not there.
#[test]
fn a_command_line_that_cannot_use_the_image_is_a_usage_error() {
    let Some(distro) = Distro::new() else { return };
    let image = distro.image(&distro.manifest);
    let tagged = format!("{}/app:13", distro.server.address());
    for (file, text) in [
        ("dir.toml", "sysroot = \"/x\"\n".to_owned()),
        (
            "image.toml",
            format!("sysroot-image = \"{image}\"\n[profile.both]\nsysroot = \"/x\"\n"),
        ),
        (
            "cgo.toml",
            format!(
                "sysroot-image = \"{image}\"\n[fetch]\necosystem = \"go\"\n\
                 source = \"example.com/x@v1.0.0\"\ncgo = true\n"
            ),
        ),
    ] {
        std::fs::write(distro.at(file), text).unwrap();
    }
    let both = "--sysroot-image and --sysroot both name the root. Keep one of them";
    let watch =
        "--watch cannot run with --sysroot-image, which would pull the image for each pack. \
                 Unpack it once and use --sysroot";
    let cgo = "--cgo (or `cgo = true` in [fetch]) links the program against this host's libc, and \
               --sysroot-image (or the `sysroot-image` key) would stage another root's libraries beside \
               it. Drop the sysroot-image, or pack a program built against that root by its path";
    let no_digest = format!("the image {tagged} names no digest; write it as name@sha256:…");
    let out = distro.at("out");
    let pack = ["pack", "-n", "-o", &out, &distro.bin];
    let go = ["pack", "go", "example.com/x@v1.0.0", "-n", "-o", &out];
    let from_file = ["pack", "-n", "-o", &out];
    let graph = ["graph", &distro.bin];
    let watched = ["pack", "--watch", &distro.bin];
    for (command, more, want) in [
        (
            &pack[..],
            &["--sysroot-image", &tagged][..],
            no_digest.as_str(),
        ),
        (&graph, &["--sysroot-image", &tagged], &no_digest),
        (&pack, &["--sysroot-image", &image, "--sysroot", "/x"], both),
        (
            &graph,
            &["--sysroot-image", &image, "--sysroot", "/x"],
            both,
        ),
        (
            &pack,
            &["--sysroot-image", &image, "--config=dir.toml"],
            both,
        ),
        (&pack, &["--sysroot", "/x", "--config=image.toml"], both),
        (&pack, &["--config=image.toml", "--profile=both"], both),
        (&watched, &["--sysroot-image", &image], watch),
        (&watched, &["--config=image.toml"], watch),
        (&go, &["--cgo", "--sysroot-image", &image], cgo),
        (&go, &["--cgo", "--config=image.toml"], cgo),
        (&from_file, &["--config=cgo.toml"], cgo),
    ] {
        let run = distro.run(&[command, more].concat());
        assert_eq!(stderr(&run), format!("error: {want}\n"), "{more:?}");
        assert_eq!(run.status.code(), Some(2), "{more:?}");
    }
    assert_eq!(distro.requests(), 0);
    assert!(!Path::new(&out).exists());
}

// As with `--sysroot`: the limit needs another root than the host's. The key works as the flag does.
#[test]
fn the_write_limit_of_the_package_tools_accepts_an_image() {
    let Some(distro) = Distro::new() else { return };
    let key = format!("sysroot-image = \"{}\"\n", distro.image(&distro.manifest));
    std::fs::write(distro.at("image.toml"), key).unwrap();
    let confine = [
        "--packages=none",
        "--packages-confine=on",
        "--config=image.toml",
    ];
    let out = distro.at("out");
    let run = distro.run(&[&["pack", "-n", "-o", &out, &distro.bin][..], &confine].concat());
    assert_eq!(run.status.code(), Some(0), "{}", stderr(&run));
    assert!(distro.requests() >= 3);
}

// What is wrong with the program, the output or a hook fails before a large download.
#[test]
fn a_pack_that_fails_without_the_image_does_not_pull_it() {
    let Some(distro) = Distro::new() else { return };
    let image = distro.image(&distro.manifest);
    std::fs::write(distro.at("text"), "no program").unwrap();
    std::fs::create_dir_all(distro.at("full/file")).unwrap();
    std::fs::write(distro.at("hook.toml"), "[hooks]\npre-pack = \"exit 1\"\n").unwrap();
    let (out, text, full) = (distro.at("out"), distro.at("text"), distro.at("full"));
    for (args, want) in [
        (&["pack", "-n", "-o", &out, "/missing"][..], "/missing"),
        (&["pack", "-n", "-o", &out, &text], text.as_str()),
        (&["graph", &text], &text),
        (&["pack", "-n", "-o", &full, &distro.bin], &full),
        (
            &["pack", "-n", "-o", &out, "--config=hook.toml", &distro.bin],
            "pre-pack",
        ),
    ] {
        let run = distro.run(&[args, &["--sysroot-image", &image]].concat());
        assert_eq!(run.status.code(), Some(1), "{args:?}: {}", stderr(&run));
        assert!(stderr(&run).contains(want), "{args:?}: {}", stderr(&run));
    }
    // The root would be in the way of the copy, also through a link.
    std::fs::create_dir(&out).unwrap_or_default();
    std::os::unix::fs::symlink(&out, distro.at("link")).unwrap();
    for tmp in ["out", "link"] {
        let run = scratchsmith(distro.tmp.path())
            .args(["pack", "-n", "-o", &out, "--sysroot-image", &image])
            .arg(&distro.bin)
            .env("TMPDIR", distro.at(tmp))
            .output()
            .unwrap();
        let want = format!(
            "error: the output directory {out} is also TMPDIR, where --sysroot-image {image} is \
             unpacked, so it would not be empty. Set TMPDIR to another directory\n"
        );
        assert_eq!(stderr(&run), want);
        assert_eq!(run.status.code(), Some(1));
    }
    assert_eq!(distro.requests(), 0);
}

#[test]
fn an_image_that_cannot_be_pulled_fails_the_command() {
    let Some(distro) = Distro::new() else { return };
    let other = if HOST == "amd64" { "arm64" } else { "amd64" };
    let missing = format!("sha256:{}", "0".repeat(64));
    let zstd = "application/vnd.oci.image.layer.v1.tar+zstd";
    let zstd = json!({
        "config": { "digest": missing, "size": 1 },
        "layers": [{ "mediaType": zstd, "digest": missing, "size": 1 }],
    });
    let zstd = serde_json::to_vec(&zstd).unwrap();
    let zstd_digest = format!("sha256:{}", sha256_hex(&zstd));
    let wrong = format!("sha256:{}", "1".repeat(64));
    for (digest, body) in [(&zstd_digest, &zstd[..]), (&wrong, b"{}")] {
        let answer = ResponseTemplate::new(200).set_body_bytes(body);
        distro.serve("manifests", digest, answer, false);
    }
    let no_image = format!("no image for linux/{HOST}, the platform of the binary");
    let out = distro.at("out");
    for (digest, want) in [
        (&distro.index(other), no_image.as_str()),
        (&missing, &missing),
        (&wrong, "Invalid digest"),
        (&zstd_digest, "unsupported layer media type"),
    ] {
        let image = distro.image(digest);
        for command in [&["pack", "-n", "-o", &out][..], &["graph"]] {
            let run = distro.run(&[command, &["--sysroot-image", &image, &distro.bin]].concat());
            assert_eq!(run.status.code(), Some(1), "{}", stderr(&run));
            assert!(stderr(&run).contains(want), "{want}: {}", stderr(&run));
        }
    }
    // As when a library is missing under a `--sysroot`: made, and empty for the next try.
    assert_eq!(std::fs::read_dir(&out).unwrap().count(), 0);
    assert_eq!(distro.temporary(), 0);
}

#[test]
fn a_private_image_needs_the_stored_login() {
    let Some(distro) = Distro::with(|answer| answer, true) else {
        return;
    };
    let image = distro.image(&distro.manifest);
    // The second is base64("u:wrong").
    for (login, code) in [(None, 1), (Some("dTp3cm9uZw=="), 1), (Some(LOGIN), 0)] {
        if let Some(auth) = login {
            let server = distro.server.address().to_string();
            let config = json!({ "auths": { server: { "auth": auth } } });
            std::fs::write(distro.at("login/config.json"), config.to_string()).unwrap();
        }
        let run = distro.run(&["graph", "--sysroot-image", &image, &distro.bin]);
        assert_eq!(run.status.code(), Some(code), "{}", stderr(&run));
        let refused = stderr(&run).contains("Not authorized");
        assert_eq!(refused, code == 1, "{}", stderr(&run));
    }
}

#[test]
fn a_signal_during_the_pull_leaves_nothing_in_the_temporary_directory() {
    let slow = |answer: ResponseTemplate| answer.set_delay(std::time::Duration::from_secs(20));
    let Some(distro) = Distro::with(slow, false) else {
        return;
    };
    let image = distro.image(&distro.manifest);
    let out = distro.at("out");
    for command in [&["pack", "-n", "-o", &out][..], &["graph"]] {
        let before = distro.requests();
        let mut run = scratchsmith(distro.tmp.path())
            .args([command, &["--sysroot-image", &image, &distro.bin]].concat())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let until = std::time::Instant::now() + std::time::Duration::from_secs(15);
        // The manifest, the config and the layer, which does not come.
        while distro.requests() < before + 3 && std::time::Instant::now() < until {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_ne!(distro.temporary(), 0, "nothing to remove");
        // SAFETY: a plain system call on a child that is not reaped yet.
        let sent = unsafe { libc::kill(run.id().cast_signed(), libc::SIGTERM) };
        assert_eq!(sent, 0);
        let signal = std::os::unix::process::ExitStatusExt::signal(&run.wait().unwrap());
        assert_eq!(signal, Some(libc::SIGTERM));
        assert_eq!(distro.temporary(), 0, "{command:?}");
    }
}

// TASK-1172. What no musl program takes is refused before the pull.
#[test]
fn a_musl_program_reads_the_image() {
    if !tool_available("musl-gcc") {
        return skip_required("no musl-gcc");
    }
    let tmp = tempfile::tempdir().unwrap();
    let [source, program] = ["main.c", "musl"].map(|name| tmp.path().join(name));
    std::fs::write(&source, "int main(void) { return 0; }\n").unwrap();
    musl_gcc(&[&source, Path::new("-o"), &program]);
    let program = program.to_str().unwrap().to_owned();
    let distro = Distro::of(program, &[], &[], |answer| answer, false);
    let (image, out) = (distro.image(&distro.manifest), distro.at("out"));
    let args = ["pack", "-n", "--nss=files", "-o", &out, "--sysroot-image"];
    let run = distro.run(&[&args[..], &[&image, &distro.bin]].concat());
    assert_eq!(run.status.code(), Some(2), "{}", stderr(&run));
    assert!(stderr(&run).contains("--nss"), "{}", stderr(&run));
    assert_eq!(distro.requests(), 0);

    packs_as_against_its_root(&distro, "musl");
}

// TASK-1111. Of two copies, the image gets the one that its own loader takes.
#[test]
fn a_library_comes_from_the_folder_that_ld_so_conf_names_first() {
    let Some(base) = Distro::new() else { return };
    if !cc_available() {
        return skip_required("no C compiler");
    }
    if !chroot_available() {
        return skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    let tmp = tempfile::tempdir().unwrap();
    let at = |name: &str| tmp.path().join(name).to_str().unwrap().to_owned();
    let (local, system, program) = (at("local.so"), at("system.so"), at("prog"));
    for (lib, value) in [(&local, 7), (&system, 3)] {
        std::fs::write(at("v.c"), format!("int f(void){{return {value};}}")).unwrap();
        cc(&[
            "-shared",
            "-fPIC",
            "-Wl,-soname,libv.so.1",
            "-o",
            lib,
            &at("v.c"),
        ]);
    }
    std::fs::write(at("main.c"), "int f(void);int main(void){return f();}").unwrap();
    cc(&["-o", &program, &at("main.c"), &local]);
    // The image has an `ld.so.conf` for the folder in which this pack finds the library.
    std::fs::create_dir_all(base.root.join("usr/local/lib")).unwrap();
    std::fs::copy(&local, base.root.join("usr/local/lib/libv.so.1")).unwrap();
    std::fs::write(base.root.join("etc/ld.so.conf"), "/usr/local/lib\n").unwrap();
    let add = [
        format!("--sysroot={}", base.root.display()),
        format!("--add-file={system}:/usr/lib/libv.so.1"),
    ];
    let distro = Distro::of(program.clone(), &[], &add, |answer| answer, false);
    let (image, out) = (distro.image(&distro.manifest), distro.at("out"));
    let pack = ["pack", "-n", "--format=json", "--packages=none", "-o", &out];
    for (flag, root, want) in [
        ("--sysroot-image", &*image, 7),
        ("--sysroot", distro.root.to_str().unwrap(), 3),
    ] {
        let _ = std::fs::remove_dir_all(&out);
        let run = distro.run(&[&pack[..], &[flag, root, &program]].concat());
        report(&run);
        let warns = stderr(&run).contains("3.0 will follow the loader");
        assert_eq!(warns, want == 3, "{}", stderr(&run));
        std::fs::create_dir_all(Path::new(&out).join("proc")).unwrap();
        let ran = in_rootfs(Path::new(&out), Path::new(&program))
            .output()
            .unwrap();
        assert_eq!(ran.status.code(), Some(want), "{flag}: {ran:?}");
    }

    // `--verbose` says what comes before the default directories, and what after them.
    cc(&[
        "-o",
        &program,
        &at("main.c"),
        &local,
        "-Wl,--enable-new-dtags,-rpath,/opt:rel",
    ]);
    std::fs::remove_file(distro.root.join("usr/lib/libv.so.1")).unwrap();
    let root = distro.root.to_str().unwrap();
    let searches = |args: &[&str]| {
        let run = distro.run(&[&["graph", "--verbose"][..], args, &[&program]].concat());
        report_lines(&run, &format!("verbose: {program} searches "))
    };
    let rel = at("rel");
    let own = format!("{image}:/opt before the dirs of /etc/ld.so.conf and the default dirs");
    let then = format!("then {rel}, then the whole-string dirs {image}:/opt:rel");
    assert_eq!(
        searches(&["--sysroot-image", &image]),
        [format!("{own}, {then}")]
    );
    let own = format!("{root}/opt, {rel}, then the whole-string dirs {root}/opt:rel");
    // A library is missing in the first search.
    let first = format!("{own} before the default dirs");
    let second = format!("{first}, then the dirs of /etc/ld.so.conf");
    assert_eq!(searches(&["--sysroot", root]), [first, second]);
}

// What follows `start` in the lines on standard error that begin with it.
fn report_lines(run: &Output, start: &str) -> Vec<String> {
    assert_eq!(run.status.code(), Some(0), "{}", stderr(run));
    let said = stderr(run);
    let lines = said.lines().filter_map(|line| line.strip_prefix(start));
    lines.map(str::to_owned).collect()
}
