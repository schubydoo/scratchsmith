//! What syft and grype read when the staged tree holds a link that `--symlinks` kept (TASK-812). Its
//! value counts from the root of the image, but both tools follow it from the root of the host, and
//! then list what is not in the image. So they get a second tree of the same files, in which each link
//! leads where the image's own leads.

use super::output::{self, Output, SbomFile};
use super::{staged_meta, Goes, PackOptions};
use crate::display::printable;
use crate::stager::{self, AddFile, SymlinkMode};
use crate::supplychain::{self, Loss, SbomFormat};
use anyhow::{Context, Result};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

// Whether `dest` holds an `--add-file` link with the value of its source. scratchsmith makes the
// value of every other link, and it stays in the tree.
fn keeps_links(dest: &Path, files: &[AddFile], mode: SymlinkMode) -> bool {
    let is_link = |file: &AddFile| staged_meta(dest, &file.dst).is_some_and(|m| m.is_symlink());
    mode != SymlinkMode::CopyAll && files.iter().any(is_link)
}

/// The second tree. A drop removes it.
pub(super) struct View {
    dir: tempfile::TempDir,
    root: PathBuf,
}

impl View {
    /// The view of the staged tree at `dest`, if syft or grype runs and the tree keeps a link.
    pub(super) fn for_tools(dest: &Path, opts: &PackOptions, goes: Goes) -> Result<Option<Self>> {
        let runs = opts.sbom.is_some() || opts.scan.is_some();
        if !runs || !keeps_links(dest, &opts.add_files, opts.symlinks) {
            return Ok(None);
        }
        let within = match goes {
            Goes::To(_) => None,
            Goes::Stays { within, .. } => within,
        };
        Self::make(dest, within).map(Some)
    }

    // `within` is the output directory when `dest` is that directory itself. Else the directory of
    // `dest` is private.
    fn make(dest: &Path, within: Option<&Output>) -> Result<Self> {
        let places = if let Some(out) = within {
            // The output directory comes first, on the file system of its files. syft lists nothing
            // in a tree below `/dev`.
            let mut dirs = output::spare_dirs(within);
            dirs.retain(|dir| out.path == dir || !dir.starts_with("/dev"));
            dirs
        } else {
            dest.parent().map(Path::to_path_buf).into_iter().collect()
        };
        let none = Err(std::io::Error::from(ErrorKind::NotFound));
        let dir = places.iter().fold(none, |made, dir| {
            made.or_else(|_| crate::tempdir::private_tempdir_in(dir, ".tmp"))
        });
        Self::fill(
            dest,
            dir.context("no place for the tree that syft and grype read")?,
        )
    }

    fn fill(dest: &Path, dir: tempfile::TempDir) -> Result<Self> {
        let root = dir.path().join("rootfs");
        let place = dir.path().parent().unwrap_or(dir.path());
        let making = || {
            format!(
                "cannot link or copy the staged files into {} for syft and grype",
                printable(place)
            )
        };
        std::fs::create_dir(&root).with_context(making)?;
        let own = dir.path().file_name();
        let walk = crate::walk(dest).min_depth(1).into_iter();
        // In the output directory itself, the view is below `dest`.
        for entry in walk.filter_entry(|e| e.depth() != 1 || Some(e.file_name()) != own) {
            let entry = match entry {
                // `Readable` named what it could not make readable.
                Err(e) if e.io_error().is_some_and(is_left_out) => continue,
                entry => entry.with_context(making)?,
            };
            let below = entry.path().strip_prefix(dest)?;
            let (kind, at) = (entry.file_type(), root.join(below));
            let made = if kind.is_dir() {
                std::fs::create_dir(&at)
            } else if kind.is_file() {
                link_or_copy(entry.path(), &at)
            } else if kind.is_symlink() {
                match stager::link_value_inside(dest, &Path::new("/").join(below)) {
                    Some(value) => std::os::unix::fs::symlink(value, &at),
                    None => Ok(()),
                }
            } else {
                Ok(())
            };
            made.with_context(making)?;
        }
        Ok(Self { dir, root })
    }

    pub(super) fn root(&self) -> &Path {
        &self.root
    }

    /// Remove the view, and say if that fails: it can be in the output directory.
    pub(super) fn close(self) -> Result<()> {
        let shown = printable(self.dir.path());
        let closed = self.dir.close();
        closed.with_context(|| format!("removing the temporary directory {shown}"))
    }
}

fn is_left_out(e: &std::io::Error) -> bool {
    matches!(e.kind(), ErrorKind::PermissionDenied | ErrorKind::NotFound)
}

// A hard link takes no room, but some file systems have none, and none leads to another one.
fn link_or_copy(from: &Path, to: &Path) -> std::io::Result<()> {
    if std::fs::hard_link(from, to).is_ok() {
        return Ok(());
    }
    match crate::image::open_staged_file(from) {
        Err(e) if is_left_out(&e) => Ok(()),
        file => {
            let mut to = std::fs::File::create_new(to)?;
            std::io::copy(&mut file?, &mut to).map(drop)
        }
    }
}

/// As [`supplychain::generate_sbom`], from `view` if there is one. The SBOM still names `dest`.
pub(super) fn generate_sbom(
    dest: &Path,
    view: Option<&View>,
    format: SbomFormat,
    out: &Path,
    source: Option<(&str, Option<&str>)>,
) -> Result<Option<Loss>> {
    let Some(view) = view else {
        return supplychain::generate_sbom(dest, format, out, source);
    };
    // syft reads a leading `~` as the home directory.
    let below_home = out.strip_prefix("~").ok();
    let at_home = below_home.and_then(|below| Some(std::env::home_dir()?.join(below)));
    let out = at_home.as_deref().unwrap_or(out);
    let given = dest.to_string_lossy();
    let source = source.or(Some((&given, None)));
    let meta = std::fs::metadata(out).ok();
    // scratchsmith captures this stream of syft, so nobody reads the SBOM there.
    if meta.as_ref().is_some_and(output::is_own_stream) {
        return supplychain::generate_sbom(&view.root, format, out, source);
    }
    // What a pipe gets cannot be changed after it.
    let pipe = meta.is_some_and(|m| !m.is_file());
    let private = view.dir.path().join("sbom.json");
    let file = if pipe { &private } else { out };
    let loss = supplychain::generate_sbom(&view.root, format, file, source)?;
    let writing = || SbomFile(printable(out));
    let sbom = std::fs::read_to_string(file).with_context(writing)?;
    let sbom = output::renamed(sbom, &view.root, dest);
    if pipe {
        output::write_within(out.to_path_buf(), sbom, output::SBOM_LIMIT)?;
    } else {
        std::fs::write(out, sbom).with_context(writing)?;
    }
    Ok(loss)
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::super::tests::{glibc_id, mirror_libraries, NO_GLIBC_ID};
    use super::super::{pack, Sink};
    use super::*;
    use crate::packages::PackagesSelection;
    use crate::report::PackReport;
    use crate::resolver::Root;
    use crate::supplychain::{SbomRequest, ScanRequest};
    use crate::test_support::{optional, required, rerun};
    use std::ffi::OsString;
    use std::fs::Permissions;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

    const VERSION: &str = "3.0.11-1~deb12u1";
    const LINK_MODES: [SymlinkMode; 3] = [
        SymlinkMode::Preserve,
        SymlinkMode::CopyUnsafe,
        SymlinkMode::SkipUnsafe,
    ];

    fn runs(tool: &str) -> Option<()> {
        let out = std::process::Command::new(tool).arg("version").output();
        out.is_ok_and(|out| out.status.success()).then_some(())
    }

    fn base() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        only_ours(&base);
        (tmp, base)
    }

    // Under a umask of 002, the group could write to it, and then no view goes there.
    fn only_ours(dir: &Path) {
        std::fs::set_permissions(dir, Permissions::from_mode(0o755)).unwrap();
    }

    fn put(at: &Path, text: &str) {
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, text).unwrap();
    }

    fn record(name: &str) -> String {
        format!(
            "Package: {name}\nStatus: install ok installed\nVersion: {VERSION}\n\
             Architecture: amd64\nMaintainer: x\nDescription: x\n\n"
        )
    }

    // A tree with one link of each kind, beside a directory that is not in the tree.
    fn tree(base: &Path) -> PathBuf {
        let tree = base.join("rootfs");
        put(&base.join("host/file"), "host");
        put(&tree.join("usr/lib/file"), "lib");
        put(&tree.join("p/inner/file"), "inner");
        for (value, at) in [
            ("/usr", "u"),
            ("../../../../usr/lib", "p/climbs"),
            ("/p/to-usr/lib", "chain"),
            ("/usr", "p/to-usr"),
            ("/", "root"),
            ("/", "p/inner/root"),
            ("..", "p/q"),
            ("p/q/../../..", "l"),
            ("p/q/usr/lib/file", "file"),
            ("/loop-b", "loop-a"),
            ("/loop-a", "loop-b"),
            ("/loop-a/x", "through-a-loop"),
            ("/usr/lib/none", "dangling"),
            ("/no/such/dir", "no-dir"),
            ("/usr/lib/file/x", "below-a-file"),
        ] {
            symlink(value, tree.join(at)).unwrap();
        }
        symlink(base.join("host"), tree.join("outside")).unwrap();
        tree
    }

    fn listing(tree: &Path) -> Vec<(PathBuf, u64, u32, Option<PathBuf>)> {
        let entries = crate::walk(tree).sort_by_file_name().into_iter();
        let entries = entries.map(|entry| {
            let entry = entry.unwrap();
            let meta = entry.path().symlink_metadata().unwrap();
            let value = std::fs::read_link(entry.path()).ok();
            (entry.into_path(), meta.ino(), meta.mode(), value)
        });
        entries.collect()
    }

    #[test]
    fn each_link_of_a_view_leads_inside_it_where_the_image_leads() {
        let (_tmp, base) = base();
        let tree = tree(&base);
        let view = View::make(&tree, None).unwrap();
        let root = std::fs::canonicalize(view.root()).unwrap();
        let mut links = 0;
        for entry in crate::walk(&root) {
            let path = entry.unwrap().into_path();
            let Ok(value) = std::fs::read_link(&path) else {
                continue;
            };
            links += 1;
            assert!(value.is_relative(), "{path:?} -> {value:?}");
            let up = value.iter().filter(|part| *part == "..").count();
            let depth = path.strip_prefix(&root).unwrap().iter().count() - 1;
            assert!(up <= depth, "{path:?} -> {value:?}");
            if let Ok(real) = std::fs::canonicalize(&path) {
                assert!(real.starts_with(&root), "{path:?} leads to {real:?}");
            }
        }
        assert_eq!(links, 12);
        for (link, real) in [
            ("u", "usr"),
            ("p/climbs", "usr/lib"),
            ("chain", "usr/lib"),
            ("root", ""),
            ("p/inner/root", ""),
            ("p/q", ""),
            ("l", ""),
            ("file", "usr/lib/file"),
        ] {
            let leads = std::fs::canonicalize(root.join(link)).unwrap();
            assert_eq!(
                leads,
                root.join(real).components().collect::<PathBuf>(),
                "{link}"
            );
        }
        for absent in ["through-a-loop", "no-dir", "below-a-file", "outside"] {
            assert!(root.join(absent).symlink_metadata().is_err(), "{absent}");
        }
        let value = std::fs::read_link(root.join("dangling")).unwrap();
        assert_eq!(value, Path::new("usr/lib/none"));
    }

    #[test]
    fn a_view_shares_the_files_and_leaves_the_tree_as_it_is() {
        let (_tmp, base) = base();
        let tree = tree(&base);
        let before = listing(&tree);
        let view = View::make(&tree, None).unwrap();
        let ino = |path: PathBuf| std::fs::metadata(path).unwrap().ino();
        let file = "usr/lib/file";
        assert_eq!(ino(view.root().join(file)), ino(tree.join(file)));
        assert_eq!(listing(&tree), before);
        view.close().unwrap();
        // The other way is a panic or an early return, which only drops it.
        drop(View::make(&tree, None).unwrap());
        let mut left: Vec<_> = std::fs::read_dir(&base).unwrap().collect();
        left.retain(|entry| {
            !["host", "rootfs"]
                .map(OsString::from)
                .contains(&entry.as_ref().unwrap().file_name())
        });
        assert!(left.is_empty(), "{left:?}");
        assert_eq!(listing(&tree), before);
    }

    #[test]
    fn a_view_in_the_output_directory_does_not_hold_itself() {
        let (_tmp, base) = base();
        let out = base.join("out");
        let output = Output::open(&out).unwrap();
        only_ours(&out);
        put(&out.join("usr/file"), "x");
        let view = View::make(&out, Some(&output)).unwrap();
        assert!(view.root().starts_with(&out), "{:?}", view.root());
        let mut names: Vec<_> = listing(view.root()).into_iter().map(|e| e.0).collect();
        names.remove(0);
        assert_eq!(names, ["usr", "usr/file"].map(|at| view.root().join(at)));
        view.close().unwrap();
        assert_eq!(listing(&out).len(), 3);
    }

    #[test]
    fn a_view_on_another_file_system_has_copies() {
        let (_tmp, base) = base();
        let tree = tree(&base);
        let device = |path: &Path| std::fs::metadata(path).map(|m| m.dev()).ok();
        let other = ["/dev/shm", "/var/tmp"].map(Path::new);
        let other = other
            .into_iter()
            .find(|dir| device(dir).is_some_and(|dev| Some(dev) != device(&tree)));
        let other = optional!(other, "no second file system");
        let dir = optional!(tempfile::tempdir_in(other).ok(), "no second file system");
        let view = View::fill(&tree, dir).unwrap();
        for file in ["usr/lib/file", "p/inner/file"] {
            let read = |root: &Path| std::fs::read(root.join(file)).unwrap();
            assert_eq!(read(view.root()), read(&tree));
        }
    }

    // `--add-file` entries that lead from the image to the package database below `outside`, through
    // two links. The image holds each target too, so every mode keeps the links.
    fn links_to(outside: &Path, sources: &Path) -> Vec<AddFile> {
        let lib = outside.join("var/lib");
        put(&lib.join("dpkg/status"), &record("openssl"));
        put(&sources.join("other"), "x");
        std::fs::create_dir_all(sources).unwrap();
        symlink(&lib, sources.join("l")).unwrap();
        symlink("/x/l/dpkg", sources.join("d")).unwrap();
        vec![
            added(
                &sources.join("other"),
                lib.join("dpkg/other").to_str().unwrap(),
            ),
            added(&sources.join("l"), "/x/l"),
            added(&sources.join("d"), "/d"),
        ]
    }

    fn added(src: &Path, dst: &str) -> AddFile {
        AddFile {
            src: src.to_path_buf(),
            dst: dst.into(),
            bare: false,
        }
    }

    fn sbom_at(path: PathBuf, format: SbomFormat) -> SbomRequest {
        SbomRequest {
            path,
            default_path: false,
            format,
        }
    }

    // No package record but the ones of the test.
    fn options(add_files: Vec<AddFile>) -> PackOptions {
        PackOptions {
            add_files,
            symlinks: SymlinkMode::Preserve,
            packages: PackagesSelection {
                report: false,
                sbom: false,
                image: false,
                explicit: true,
            },
            ..PackOptions::default()
        }
    }

    // The packages of the test records in the SBOM.
    fn packages(sbom: &Path) -> Vec<String> {
        let json = std::fs::read(sbom).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&json).unwrap();
        let all = json["components"].as_array().into_iter().flatten();
        let all = all.filter(|c| c["version"] == VERSION);
        all.map(|c| c["name"].as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn the_sbom_lists_nothing_that_only_a_kept_link_reaches() {
        let id = required!(glibc_id(), NO_GLIBC_ID);
        required!(runs("syft"), "no syft");
        for mode in LINK_MODES {
            for with_root in [false, true] {
                let (_tmp, base) = base();
                let root = base.join("root");
                let mut opts = options(links_to(&base.join("outside"), &root.join("src")));
                let mut program = id.to_path_buf();
                if with_root {
                    mirror_libraries(id, &root);
                    program = root.join("id");
                    std::fs::copy(id, &program).unwrap();
                    opts.sysroot = Root::new(root.clone());
                }
                opts.symlinks = mode;
                opts.sbom = Some(sbom_at(base.join("sbom.json"), SbomFormat::CyclonedxJson));
                let out = base.join("out");
                pack(&program, &opts, Sink::Rootfs(out.clone())).unwrap();
                let shown = format!("{mode:?}, --sysroot {with_root}");
                let value = std::fs::read_link(out.join("x/l")).unwrap();
                assert_eq!(value, base.join("outside/var/lib"), "{shown}");
                let found = packages(&base.join("sbom.json"));
                assert_eq!(found, [""; 0], "{shown}");
            }
        }
    }

    #[test]
    fn a_record_of_the_image_behind_a_kept_link_is_in_the_sbom() {
        let id = required!(glibc_id(), NO_GLIBC_ID);
        required!(runs("syft"), "no syft");
        let (_tmp, base) = base();
        put(&base.join("status"), &record("in-the-image"));
        // syft looks for no record at this path itself.
        symlink("/data/records", base.join("link")).unwrap();
        let mut opts = options(vec![
            added(&base.join("status"), "/data/records"),
            added(&base.join("link"), "/var/lib/dpkg/status"),
        ]);
        opts.sbom = Some(sbom_at(base.join("sbom.json"), SbomFormat::CyclonedxJson));
        pack(id, &opts, Sink::Rootfs(base.join("out"))).unwrap();
        assert_eq!(packages(&base.join("sbom.json")), ["in-the-image"]);
    }

    #[test]
    fn the_scan_counts_the_same_with_and_without_kept_links() {
        let id = required!(glibc_id(), NO_GLIBC_ID);
        optional!(runs("grype"), "no grype");
        let (_tmp, base) = base();
        put(&base.join("os"), "ID=debian\nVERSION_ID=\"12\"\n");
        put(
            &base.join("lock"),
            r#"{"name":"app","version":"1.0.0","lockfileVersion":3,"packages":{
            "node_modules/lodash":{"version":"4.17.4"}}}"#,
        );
        let links = links_to(&base.join("outside"), &base.join("src"));
        let scan = |links: &[AddFile], name: &str| {
            let mut files = vec![
                added(&base.join("os"), "/etc/os-release"),
                added(&base.join("lock"), "/app/package-lock.json"),
            ];
            files.extend_from_slice(links);
            let mut opts = options(files);
            opts.scan = Some(ScanRequest { fail_on: None });
            pack(id, &opts, Sink::Rootfs(base.join(name)))
                .unwrap()
                .scan
                .unwrap()
        };
        let plain = scan(&[], "plain");
        assert!(plain.high > 0, "{plain:?}");
        assert_eq!(scan(&links, "linked"), plain);
    }

    #[test]
    fn the_layer_keeps_the_link_and_the_digest_of_a_pack_with_no_sbom() {
        use std::io::Read;
        let id = required!(glibc_id(), NO_GLIBC_ID);
        required!(runs("syft"), "no syft");
        let (_tmp, base) = base();
        let mut opts = options(links_to(&base.join("outside"), &base.join("src")));
        // With the records for syft, which are not in the image.
        opts.packages = PackagesSelection::default();
        let archive = |opts: &PackOptions, name: &str| {
            let at = base.join(name);
            pack(id, opts, Sink::OciArchive(at.clone())).unwrap();
            std::fs::read(at).unwrap()
        };
        let plain = archive(&opts, "plain.tar");
        opts.sbom = Some(sbom_at(base.join("sbom.json"), SbomFormat::CyclonedxJson));
        let with_sbom = archive(&opts, "sbom.tar");
        assert!(plain == with_sbom, "the SBOM changed the archive");
        let mut value = None;
        for blob in tar::Archive::new(&*with_sbom).entries().unwrap() {
            let mut bytes = Vec::new();
            blob.unwrap().read_to_end(&mut bytes).unwrap();
            let mut layer = tar::Archive::new(flate2::read::GzDecoder::new(&*bytes));
            for entry in layer.entries().unwrap().map_while(Result::ok) {
                if entry.path().unwrap() == Path::new("x/l") {
                    value = entry.link_name().unwrap().map(std::borrow::Cow::into_owned);
                }
            }
        }
        assert_eq!(value, Some(base.join("outside/var/lib")));
    }

    fn pack_named(base: &Path, link: bool, sink: Sink, sbom: SbomRequest) -> Result<PackReport> {
        // A CycloneDX SBOM names the path of a record.
        let mut files = vec![
            added(&base.join("plain"), "/etc/plain"),
            added(&base.join("plain"), "/var/lib/dpkg/status"),
        ];
        if link {
            files.push(added(&base.join("link"), "/etc/link"));
        }
        let mut opts = options(files);
        opts.sbom = Some(sbom);
        pack(glibc_id().unwrap(), &opts, sink)
    }

    // Once in a private folder, and once in the output directory itself.
    #[test]
    fn the_sbom_from_a_view_names_what_it_names_without_one() {
        const CHILD: &str = "SCRATCHSMITH_TEST_VIEW_NAMES";
        required!(glibc_id(), NO_GLIBC_ID);
        required!(runs("syft"), "no syft");
        if let Some(base) = std::env::var_os(CHILD) {
            let base = Path::new(&base);
            for format in [SbomFormat::CyclonedxJson, SbomFormat::SpdxJson] {
                let texts = [false, true].map(|link| {
                    let (out, file) = (base.join("out"), base.join("sbom.json"));
                    let sbom = sbom_at(file.clone(), format);
                    pack_named(base, link, Sink::Rootfs(out.clone()), sbom).unwrap();
                    assert_eq!(
                        listing(&out)
                            .iter()
                            .filter(|e| e.0.ends_with("etc/link"))
                            .count(),
                        usize::from(link)
                    );
                    std::fs::remove_dir_all(&out).unwrap();
                    std::fs::read_to_string(file).unwrap()
                });
                let [plain, viewed] = texts.map(|text| {
                    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
                    let mut names = Vec::new();
                    strings(&json, &mut names);
                    names.retain(|s| s.contains(base.to_str().unwrap()) || s.contains(".tmp"));
                    // The namespace of an SPDX document ends in a new id.
                    names.retain(|s| !s.starts_with("https://"));
                    names
                });
                let a_file = plain
                    .iter()
                    .any(|name| name.ends_with("/out/var/lib/dpkg/status"));
                assert!(a_file || format != SbomFormat::CyclonedxJson, "{plain:?}");
                assert_eq!(viewed, plain, "{format:?}");
            }
            return;
        }
        for temp in [std::env::temp_dir(), "/no/such/directory".into()] {
            let (_tmp, base) = base();
            put(&base.join("plain"), &record("named"));
            symlink("/etc/plain", base.join("link")).unwrap();
            let in_place = !temp.exists();
            let child = rerun(
                "pack::view::tests::the_sbom_from_a_view_names_what_it_names_without_one",
                [(CHILD, base), ("TMPDIR", temp)],
            );
            let said = String::from_utf8(child.expect("the child failed").stderr).unwrap();
            assert_eq!(
                said.contains("so the pack stages it in"),
                in_place,
                "{said}"
            );
        }
    }

    fn strings(json: &serde_json::Value, all: &mut Vec<String>) {
        match json {
            serde_json::Value::String(text) => all.push(text.clone()),
            serde_json::Value::Array(items) => items.iter().for_each(|item| strings(item, all)),
            serde_json::Value::Object(map) => map.values().for_each(|item| strings(item, all)),
            _ => {}
        }
    }

    // A stand-in for syft logs its arguments. In the output directory itself, the paths are known.
    #[test]
    fn only_a_kept_link_changes_the_tree_that_syft_gets_and_no_view_stays() {
        const CHILD: &str = "SCRATCHSMITH_TEST_VIEW_ARGS";
        required!(glibc_id(), NO_GLIBC_ID);
        if let Some(base) = std::env::var_os(CHILD) {
            let base = Path::new(&base);
            for (link, fails) in [(false, false), (true, false), (true, true)] {
                let name = format!("out-{link}-{fails}");
                let (out, file) = (base.join(&name), base.join("sbom.json"));
                let _ = std::fs::remove_file(base.join("fail"));
                if fails {
                    put(&base.join("fail"), "");
                }
                std::fs::create_dir(&out).unwrap();
                only_ours(&out);
                let sbom = sbom_at(file.clone(), SbomFormat::CyclonedxJson);
                let packed = pack_named(base, link, Sink::Rootfs(out.clone()), sbom);
                assert_eq!(packed.is_err(), fails, "{:?}", packed.err());
                let args = std::fs::read_to_string(base.join("args")).unwrap();
                let (dir, rest) = args.trim_end().split_once(' ').unwrap();
                let (out, file) = (out.display(), file.display());
                if link {
                    assert!(dir.starts_with(&format!("dir:{out}/.tmp")), "{args}");
                    assert!(dir.ends_with("/rootfs"), "{args}");
                    assert_eq!(
                        rest,
                        format!("-o cyclonedx-json={file} --source-name {out} -vvv")
                    );
                } else {
                    assert_eq!(args, format!("dir:{out} -o cyclonedx-json={file} -vvv\n"));
                }
                let left = std::fs::read_dir(base.join(&name)).unwrap();
                let mut left = left.map(|e| e.unwrap().file_name().into_string().unwrap());
                assert!(left.all(|name| !name.starts_with(".tmp")), "{name}");
            }
            return;
        }
        let (_tmp, base) = base();
        put(&base.join("plain"), "x");
        symlink("/etc/plain", base.join("link")).unwrap();
        let script = format!(
            "#!/bin/sh\necho \"$*\" > '{0}/args'\necho '{{}}' > '{0}/sbom.json'\ntest ! -e '{0}/fail'\n",
            base.display()
        );
        // A child writes it, so no other test thread can hold it open for writing at its exec.
        let wrote = std::process::Command::new("/bin/sh")
            .args(["-c", r#"printf '%s' "$1" > "$0" && chmod 755 "$0""#])
            .arg(base.join("syft"))
            .arg(script)
            .status();
        assert!(wrote.unwrap().success());
        let mut path = base.clone().into_os_string();
        path.push(":");
        path.push(std::env::var_os("PATH").unwrap_or_default());
        rerun(
            "pack::view::tests::only_a_kept_link_changes_the_tree_that_syft_gets_and_no_view_stays",
            [
                (CHILD, base.into_os_string()),
                ("PATH", path),
                ("TMPDIR", "/no/such/directory".into()),
            ],
        )
        .unwrap();
    }

    #[test]
    fn an_sbom_for_a_pipe_from_a_view_names_the_staged_tree() {
        let id = required!(glibc_id(), NO_GLIBC_ID);
        required!(runs("syft"), "no syft");
        let (_tmp, base) = base();
        put(&base.join("plain"), "x");
        symlink("/etc/plain", base.join("link")).unwrap();
        let pipe = base.join("pipe");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &pipe,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            0,
        )
        .unwrap();
        let read = std::thread::spawn({
            let pipe = pipe.clone();
            move || std::fs::read_to_string(pipe).unwrap()
        });
        let mut opts = options(vec![
            added(&base.join("plain"), "/etc/plain"),
            added(&base.join("link"), "/etc/link"),
        ]);
        opts.sbom = Some(sbom_at(pipe, SbomFormat::CyclonedxJson));
        pack(id, &opts, Sink::OciArchive(base.join("image.tar"))).unwrap();
        let json: serde_json::Value = serde_json::from_str(&read.join().unwrap()).unwrap();
        let name = json["metadata"]["component"]["name"].as_str().unwrap();
        let staged = Path::new(name);
        assert_eq!(staged.file_name(), Some("rootfs".as_ref()), "{name}");
        // One private folder, and not the one of the view in it.
        assert_eq!(name.matches("/.tmp").count(), 1, "{name}");
    }
}
