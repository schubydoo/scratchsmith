//! What syft and grype read when the staged tree holds a link that `--symlinks` kept (TASK-812). It
//! leads to a place in the image, but syft and grype could follow it to files of the host, and then
//! list what is not in the image. So they get a second tree of the same files, in which each link leads
//! where the image's own leads.

use super::output::{self, PrivateFile, SbomFile, Subject};
use super::{Goes, PackOptions};
use crate::display::printable;
use crate::stager::{self, AddFile, SymlinkMode};
use crate::supplychain::{self, Loss, SbomFormat};
use anyhow::{bail, Context, Result};
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

// The values of the `--add-file` links in `dest` that have the value of their source. scratchsmith
// makes the value of every other link, and it stays in the tree.
fn kept_links(dest: &Path, files: &[AddFile], mode: SymlinkMode) -> Vec<PathBuf> {
    if mode == SymlinkMode::CopyAll {
        return Vec::new();
    }
    let staged = |file: &AddFile| stager::staged_path(dest, &file.dst, false).ok();
    let value = |file| std::fs::read_link(staged(file)?).ok();
    files.iter().filter_map(value).collect()
}

/// The second tree, with each file of the staged tree, and each link that leads to a place in it. A
/// drop removes it.
pub(super) struct View {
    dir: crate::tempdir::PrivateDir,
    root: PathBuf,
}

// The entries that a view cannot hold, by their path in the image, with the reason.
type LeftOut = Vec<(PathBuf, std::io::Error)>;

// Two copies, as the stage is there too, also for a pack that now stages in its output directory.
const ROOM: &str = "Set TMPDIR to a writable directory with room for two copies of the rootfs";

// Where a view can go, the first choice first. The first place is on the file system of the staged
// files, but its paths are longer than theirs. Those in the directory that holds a private stage are
// as long as theirs.
fn places(dest: &Path, goes: Goes) -> Vec<PathBuf> {
    let (own, output) = match goes {
        Goes::Stays {
            within: Some(output),
            ..
        } => (Vec::new(), Some(output)),
        // The private directory of the stage, and the one that holds it.
        _ => (dest.ancestors().skip(1).take(2).collect(), None),
    };
    let mut places: Vec<_> = own.into_iter().map(Path::to_path_buf).collect();
    for dir in output::spare_dirs(output) {
        // syft lists nothing in a tree below `/dev`.
        let is_output = output.is_some_and(|output| output.path == dir);
        if (is_output || !dir.starts_with("/dev")) && !places.contains(&dir) {
            places.push(dir);
        }
    }
    places
}

impl View {
    /// The view of the staged tree at `dest`, if syft or grype runs and the tree keeps a link. If no
    /// place can hold it, there is a warning in its place, and the tools read `dest` itself.
    ///
    /// # Errors
    ///
    /// Fails then for a `--scan-fail-on` gate if a kept link has a `..` in its value: grype can miss
    /// the file behind it, and a gate must not pass what grype did not see. With no such link, grype
    /// sees each file, so the gate goes on.
    pub(super) fn for_tools(
        dest: &Path,
        opts: &PackOptions,
        goes: Goes,
        warnings: &mut Vec<String>,
    ) -> Result<Option<Self>> {
        let (tools, results) = match (&opts.sbom, &opts.scan) {
            (Some(_), Some(_)) => ("syft and grype", "the SBOM and the scan"),
            (Some(_), None) => ("syft", "the SBOM"),
            (None, Some(_)) => ("grype", "the scan"),
            (None, None) => return Ok(None),
        };
        let links = kept_links(dest, &opts.add_files, opts.symlinks);
        if links.is_empty() {
            return Ok(None);
        }
        let why = match Self::make(dest, &places(dest, goes), warnings) {
            Ok(view) => return Ok(Some(view)),
            Err(why) => why,
        };
        // Both tools take a `..` off the text of the value, also after another link.
        let misses = links
            .iter()
            .any(|value| value.components().any(|part| part == Component::ParentDir));
        let or_miss = if misses {
            ", or miss files that it holds"
        } else {
            ""
        };
        let why = format!(
            "cannot make a tree for {tools} in which each link leads where it leads in the image, so \
             {results} can list files that the image does not hold{or_miss}: {why}"
        );
        if misses && opts.scan.is_some_and(|scan| scan.gate().is_some()) {
            bail!("--scan-fail-on cannot pass this pack: {why}");
        }
        // A deprecation, so on standard error like every other.
        crate::stderr::once(format_args!("warning: {why}. {}", super::WILL_FAIL));
        warnings.push(why);
        Ok(None)
    }

    // In the first of `places` that can hold each entry. The error is about the place that leaves out
    // the fewest, with what to do.
    fn make(
        dest: &Path,
        places: &[PathBuf],
        warnings: &mut Vec<String>,
    ) -> std::result::Result<Self, String> {
        let mut fewest: Option<(&Path, LeftOut)> = None;
        let mut failed = None;
        for place in places {
            let mut failed_at = |e: &std::io::Error| {
                failed.get_or_insert(format!("{}: {e}", printable(place)));
            };
            let dir = match crate::tempdir::private_tempdir_in(place, ".tmp") {
                Ok(dir) => dir,
                Err(e) => {
                    failed_at(&e);
                    continue;
                }
            };
            let root = dir.path().join("rootfs");
            let view = Self { dir, root };
            match view.fill(dest) {
                Ok(left_out) if left_out.is_empty() => return Ok(view),
                Ok(left_out) => {
                    if fewest
                        .as_ref()
                        .is_none_or(|(_, f)| left_out.len() < f.len())
                    {
                        fewest = Some((place, left_out));
                    }
                }
                Err(e) => failed_at(&e),
            }
            warnings.extend(view.close());
        }
        if let Some((place, left_out)) = fewest {
            return Err(cannot_hold(place, &left_out));
        }
        let why = failed.unwrap_or_else(|| "no directory that other users cannot change".into());
        Err(format!("{why}. {ROOM}"))
    }

    // The walk goes by path. In an output directory that another user can write to, that user can swap
    // an entry meanwhile, as before there was a view.
    fn fill(&self, dest: &Path) -> std::io::Result<LeftOut> {
        std::fs::create_dir(&self.root)?;
        let mut left_out = Vec::new();
        // In the output directory itself, a view is below `dest`, which can be another path to there.
        let own = self.dir.path().file_name();
        let walk = crate::walk(dest).min_depth(1).into_iter();
        for entry in walk.filter_entry(|e| e.depth() != 1 || own != Some(e.file_name())) {
            let in_image =
                |path: &Path| Path::new("/").join(path.strip_prefix(dest).unwrap_or(path));
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => {
                    let at = in_image(e.path().unwrap_or(dest));
                    let e = std::io::Error::from(e);
                    // `Readable` named what it could not make readable.
                    if !is_told(&e) {
                        left_out.push((at, e));
                    }
                    continue;
                }
            };
            let (kind, image) = (entry.file_type(), in_image(entry.path()));
            let at = self.root.join(image.strip_prefix("/").unwrap_or(&image));
            if kind.is_dir() {
                match std::fs::create_dir(&at) {
                    // So is the path of each file in it.
                    Err(e) if e.kind() == ErrorKind::InvalidFilename => {}
                    made => made?,
                }
            } else if kind.is_file() {
                if let Err(e) = link_or_copy(entry.path(), &at) {
                    left_out.push((image, e));
                }
            } else if kind.is_symlink() {
                // One that leads to no place in the image has no value.
                if let Some(value) = stager::link_value_inside(dest, &image) {
                    if let Err(e) = std::os::unix::fs::symlink(value, &at) {
                        left_out.push((image, e));
                    }
                }
            }
        }
        Ok(left_out)
    }

    pub(super) fn root(&self) -> &Path {
        &self.root
    }

    /// Remove the view. If that fails, there is a warning, as it can be in the output directory.
    pub(super) fn close(self) -> Option<String> {
        let shown = printable(self.dir.path());
        let e = self.dir.close().err()?;
        Some(format!(
            "cannot remove the temporary directory {shown}: {e}. Remove it"
        ))
    }
}

fn cannot_hold(place: &Path, left_out: &LeftOut) -> String {
    let (first, why) = &left_out[0];
    let more = match left_out.len() {
        1 => String::new(),
        n => format!(" and {} more", n - 1),
    };
    let fix = if why.kind() == ErrorKind::InvalidFilename {
        "Give it a shorter path in the image"
    } else {
        ROOM
    };
    let (first, place) = (printable(first), printable(place));
    // An error of the walk quotes a path of its own.
    let why = why.to_string();
    let why = crate::display::escape_if_line_breaking(&why);
    format!("cannot put {first}{more} into {place} ({why}). {fix}")
}

// Whether `Readable` named the entry of this error, or it is gone.
fn is_told(e: &std::io::Error) -> bool {
    matches!(e.kind(), ErrorKind::PermissionDenied | ErrorKind::NotFound)
}

// A hard link takes no room, but some file systems have none, and none leads to another one.
fn link_or_copy(from: &Path, to: &Path) -> std::io::Result<()> {
    if std::fs::hard_link(from, to).is_ok() {
        return Ok(());
    }
    let mut file = match crate::image::open_staged_file(from) {
        Err(e) if is_told(&e) => return Ok(()),
        file => file?,
    };
    let mut copy = std::fs::File::create_new(to)?;
    std::io::copy(&mut file, &mut copy)?;
    copy.set_permissions(file.metadata()?.permissions())
}

/// `path` as syft reads it: a leading `~` is the home directory.
pub(super) fn at_home(path: &Path) -> PathBuf {
    let below = path.strip_prefix("~").ok();
    let at_home = below.and_then(|below| Some(std::env::home_dir()?.join(below)));
    at_home.unwrap_or_else(|| path.to_path_buf())
}

/// As [`supplychain::generate_sbom`], from `view` if there is one, and with the text of the SBOM. The
/// path of the tree is out of it only in the forms that `name_program` and `named_in_image` know: syft's
/// `source.base-path` gives another. With `in_place`, `dest` is the output directory and not a private
/// stage. `docker` is for [`output::docker_sbom`].
pub(super) fn generate_sbom(
    dest: &Path,
    view: Option<&View>,
    format: SbomFormat,
    out: &Path,
    docker: Option<&Path>,
    subject: Subject,
    in_place: bool,
) -> Result<(Option<Loss>, Result<String>)> {
    let root = view.map_or(dest, View::root);
    let own = view.is_some() || !in_place;
    let out = &*at_home(out);
    let meta = std::fs::metadata(out).ok();
    // scratchsmith captures this stream of syft, so nobody reads the SBOM there.
    if meta.as_ref().is_some_and(output::is_own_stream) {
        let loss = supplychain::generate_sbom(root, format, out, docker, subject.flags())?;
        return Ok((loss, Ok(String::new())));
    }
    let writing = || SbomFile(printable(out));
    // What a pipe gets cannot be changed after it.
    let pipe = meta.as_ref().is_some_and(|m| !m.is_file());
    // syft can write a file that this user cannot read back.
    let unread = !pipe && meta.is_some() && std::fs::File::open(out).is_err();
    let private = (pipe || unread).then(|| PrivateFile::new(own.then_some(root), out));
    let private = private.transpose().with_context(writing)?;
    let file = private
        .as_ref()
        .map_or_else(|| out.to_path_buf(), PrivateFile::path);
    let loss = supplychain::generate_sbom(root, format, &file, docker, subject.flags())?;
    let sbom = match std::fs::read_to_string(&file) {
        // syft was content with the file. Only a caller that needs the text fails.
        Err(e) if private.is_none() => return Ok((loss, Err(e).with_context(writing))),
        sbom => sbom.with_context(writing)?,
    };
    let sbom = match subject {
        Subject::Program(name) => output::name_program(sbom, root, own, name),
        Subject::Source(..) => sbom,
    };
    let sbom = output::named_in_image(sbom, root, own);
    if pipe {
        // The user named this path. For the default one, `out` is a private file.
        let text = sbom.clone().into();
        output::write_within(out.to_path_buf(), text, true, output::SBOM_LIMIT)?;
    } else {
        std::fs::write(out, &sbom).with_context(writing)?;
    }
    Ok((loss, Ok(sbom)))
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::super::output::Output;
    use super::super::tests::{
        fetched_by, glibc_id, mirror_libraries, unshared_tempdir, NO_GLIBC_ID,
    };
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
        let tmp = unshared_tempdir();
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

    fn make(tree: &Path, places: &[PathBuf]) -> std::result::Result<View, String> {
        let mut warnings = Vec::new();
        let made = View::make(tree, places, &mut warnings);
        assert_eq!(warnings, [""; 0]);
        made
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

    // An error of the walk quotes a path of the tree.
    #[test]
    fn the_cause_of_a_view_that_cannot_be_made_is_escaped() {
        let why = std::io::Error::other("on /a\nerror: b\x1b[2J");
        let said = cannot_hold(Path::new("/tmp/view"), &vec![(PathBuf::from("/a"), why)]);
        assert!(said.contains(r"(on /a\nerror: b\u{1b}[2J)"), "{said:?}");
    }

    #[test]
    fn each_link_of_a_view_leads_inside_it_where_the_image_leads() {
        let (_tmp, base) = base();
        let tree = tree(&base);
        let view = make(&tree, std::slice::from_ref(&base)).unwrap();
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
        let view = make(&tree, std::slice::from_ref(&base)).unwrap();
        let ino = |path: PathBuf| std::fs::metadata(path).unwrap().ino();
        let file = "usr/lib/file";
        assert_eq!(ino(view.root().join(file)), ino(tree.join(file)));
        assert_eq!(listing(&tree), before);
        assert_eq!(view.close(), None);
        // The other way is a panic or an early return, which only drops it.
        drop(make(&tree, std::slice::from_ref(&base)).unwrap());
        let mut left: Vec<_> = std::fs::read_dir(&base).unwrap().collect();
        left.retain(|entry| {
            !["host", "rootfs"]
                .map(OsString::from)
                .contains(&entry.as_ref().unwrap().file_name())
        });
        assert!(left.is_empty(), "{left:?}");
        assert_eq!(listing(&tree), before);
        let view = make(&tree, std::slice::from_ref(&base)).unwrap();
        std::fs::remove_dir_all(view.dir.path()).unwrap();
        let said = view.close().unwrap();
        assert!(
            said.starts_with("cannot remove the temporary directory "),
            "{said}"
        );
    }

    #[test]
    fn a_view_in_the_output_directory_does_not_hold_itself() {
        let (_tmp, base) = base();
        let out = base.join("out");
        let output = Output::open(&out).unwrap();
        only_ours(&out);
        put(&out.join("usr/file"), "x");
        let in_place = Goes::Stays {
            warned: true,
            within: Some(&output),
        };
        let view = make(&out, &places(&out, in_place)).unwrap();
        assert!(view.root().starts_with(&out), "{:?}", view.root());
        let mut names: Vec<_> = listing(view.root()).into_iter().map(|e| e.0).collect();
        names.remove(0);
        assert_eq!(names, ["usr", "usr/file"].map(|at| view.root().join(at)));
        assert_eq!(view.close(), None);
        assert_eq!(listing(&out).len(), 3);
    }

    fn other_file_system(base: &Path) -> Option<tempfile::TempDir> {
        let device = |path: &Path| std::fs::metadata(path).map(|m| m.dev()).ok();
        let other = ["/dev/shm", "/var/tmp"].map(Path::new);
        let other = other
            .into_iter()
            .find(|dir| device(dir).is_some_and(|dev| Some(dev) != device(base)));
        tempfile::tempdir_in(other?).ok()
    }

    #[test]
    fn a_view_on_another_file_system_has_copies() {
        let (_tmp, base) = base();
        let tree = tree(&base);
        std::fs::set_permissions(tree.join("usr/lib/file"), Permissions::from_mode(0o751)).unwrap();
        let dir = optional!(other_file_system(&base), "no second file system");
        let view = make(&tree, &[dir.path().to_path_buf()]).unwrap();
        for file in ["usr/lib/file", "p/inner/file"] {
            let read = |root: &Path| std::fs::read(root.join(file)).unwrap();
            assert_eq!(read(view.root()), read(&tree));
            let mode = |root: &Path| std::fs::metadata(root.join(file)).unwrap().mode();
            assert_eq!(mode(view.root()), mode(&tree));
        }
    }

    // A directory below `at` whose own path has `len` bytes.
    fn long_dir(at: &Path, len: usize) -> PathBuf {
        let mut dir = at.to_path_buf();
        while dir.as_os_str().len() < len {
            let left = len - dir.as_os_str().len() - 1;
            // Never a rest of one byte, which has no room for a `/` and a name.
            let name = if left == 201 { 199 } else { left.min(200) };
            dir.push("d".repeat(name));
        }
        assert_eq!(dir.as_os_str().len(), len);
        dir
    }

    #[test]
    fn the_view_of_a_private_stage_goes_there_or_else_beside_it() {
        let private = Goes::Stays {
            warned: false,
            within: None,
        };
        let places = places(Path::new("/x/temp/.tmp123456/rootfs"), private);
        assert_eq!(
            places[..2],
            ["/x/temp/.tmp123456", "/x/temp"].map(PathBuf::from)
        );
        assert!(
            places.iter().all(|dir| !dir.starts_with("/dev")),
            "{places:?}"
        );
    }

    #[test]
    fn an_entry_that_a_place_cannot_hold_sends_the_view_to_the_next_one() {
        let (_tmp, base) = base();
        let tree = tree(&base);
        let (long, wide) = (long_dir(&base, 4070), base.join("wide"));
        std::fs::create_dir_all(&long).unwrap();
        std::fs::create_dir(&wide).unwrap();
        // Two files, and four links whose own paths are too long.
        let said = make(&tree, std::slice::from_ref(&long)).err().unwrap();
        assert!(said.contains(" and 5 more into "), "{said}");
        assert!(
            said.ends_with("Give it a shorter path in the image"),
            "{said}"
        );
        assert_eq!(listing(&long).len(), 1);
        for places in [[&long, &wide], [&wide, &long]] {
            let view = make(&tree, &places.map(PathBuf::clone)).unwrap();
            assert!(view.root().starts_with(&wide), "{:?}", view.root());
        }
        // The value of the one link is too long in each place.
        let deep = base.join("deep");
        let dir = deep.join("d/".repeat(200));
        std::fs::create_dir_all(&dir).unwrap();
        put(&deep.join(far().strip_prefix("/").unwrap()), "x");
        symlink(far(), dir.join("link")).unwrap();
        let said = make(&deep, &[long, wide]).err().unwrap();
        assert!(said.contains("/d/link into "), "{said}");
        let err = make(&tree, &[base.join("none")]).err().unwrap();
        assert!(err.contains("/none: No such file"), "{err}");
        assert!(err.ends_with(ROOM), "{err}");
        let err = make(&tree, &[]).err().unwrap();
        assert!(
            err.starts_with("no directory that other users cannot change. "),
            "{err}"
        );
    }

    // The copy stops at the largest size of a file, as on a file system with no room.
    #[test]
    fn a_failed_copy_sends_the_view_to_the_next_place() {
        const CHILD: &str = "SCRATCHSMITH_TEST_VIEW_COPY";
        if let Some(base) = std::env::var_os(CHILD) {
            let base = Path::new(&base);
            let tree = base.join("rootfs");
            // SAFETY: no handler, so nothing of this process runs in one.
            unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) };
            let limit = rustix::process::Resource::Fsize;
            let before = rustix::process::getrlimit(limit);
            let mut most = before;
            most.current = Some(4096);
            rustix::process::setrlimit(limit, most).unwrap();
            let other = std::fs::read_link(base.join("other")).unwrap();
            let said = make(&tree, std::slice::from_ref(&other)).err().unwrap();
            assert!(said.starts_with("cannot put /large into "), "{said}");
            assert!(said.ends_with(ROOM), "{said}");
            assert_eq!(std::fs::read_dir(&other).unwrap().count(), 0);
            let view = make(&tree, &[other, base.to_path_buf()]).unwrap();
            assert!(view.root().starts_with(base) && view.root().join("large").exists());
            // A coverage build writes its profile at the exit, and it is larger.
            rustix::process::setrlimit(limit, before).unwrap();
            return;
        }
        let (_tmp, base) = base();
        put(&base.join("rootfs/large"), &"x".repeat(9000));
        put(&base.join("rootfs/small"), "x");
        let other = optional!(other_file_system(&base), "no second file system");
        symlink(other.path(), base.join("other")).unwrap();
        rerun(
            "pack::view::tests::a_failed_copy_sends_the_view_to_the_next_place",
            [(CHILD, base)],
        )
        .unwrap();
    }

    // The view of a private stage can be as deep as the stage, so it holds the longest path of a file.
    #[test]
    fn a_long_destination_packs_with_no_warning() {
        let id = required!(glibc_id(), NO_GLIBC_ID);
        required!(runs("syft"), "no syft");
        let (_tmp, base) = base();
        put(&base.join("plain"), "x");
        symlink("/etc/plain", base.join("link")).unwrap();
        let stage = std::env::temp_dir().join(".tmp123456/rootfs");
        let long = long_dir(Path::new("/"), 4095 - stage.as_os_str().len());
        let mut opts = options(vec![
            added(&base.join("plain"), "/etc/plain"),
            added(&base.join("link"), "/etc/link"),
            added(&base.join("plain"), long.to_str().unwrap()),
        ]);
        opts.sbom = Some(sbom_at(base.join("sbom.json"), SbomFormat::CyclonedxJson));
        let report = pack(id, &opts, Sink::OciArchive(base.join("image.tar"))).unwrap();
        let said = report.warnings.join("\n");
        assert!(!said.contains("cannot"), "{said}");
    }

    const STATUS: &str = "/var/lib/dpkg/status";
    const NO_VIEW: &str = "cannot make a tree for syft in which each link leads where it leads in the \
                           image, so the SBOM can list files that the image does not hold: cannot put ";

    // The record, and the link through which syft finds it, at `link`.
    fn record_behind(base: &Path, link: &str) -> Vec<AddFile> {
        put(&base.join("status"), &record("in-the-image"));
        // syft looks for no record at this path itself.
        symlink("/data/records", base.join("link")).unwrap();
        vec![
            added(&base.join("status"), "/data/records"),
            added(&base.join("link"), link),
        ]
    }

    // A link holds 4,095 bytes. In a view, one 200 directories down to this path takes 600 of `../` more
    // than the path. Short paths need 1,400 directories, and the removal of a tree holds a file open for
    // each one (TASK-951).
    fn far() -> PathBuf {
        long_dir(Path::new("/"), 3700)
    }

    #[test]
    fn a_link_too_deep_for_a_view_warns_and_the_sbom_has_its_record() {
        let id = required!(glibc_id(), NO_GLIBC_ID);
        required!(runs("syft"), "no syft");
        let (_tmp, base) = base();
        let link = format!("{}{STATUS}", "/d".repeat(200));
        let mut files = record_behind(&base, &link);
        files[0].dst = far();
        std::fs::remove_file(base.join("link")).unwrap();
        symlink(far(), base.join("link")).unwrap();
        let mut opts = options(files);
        opts.sbom = Some(sbom_at(base.join("sbom.json"), SbomFormat::CyclonedxJson));
        let report = pack(id, &opts, Sink::OciArchive(base.join("image.tar"))).unwrap();
        let said = report.warnings.join("\n");
        assert!(said.contains(&format!("{NO_VIEW}{link} into ")), "{said}");
        assert_eq!(packages(&base.join("sbom.json")), ["in-the-image"]);
    }

    #[test]
    fn a_link_too_long_for_a_view_in_place_warns_and_the_gate_follows_the_findings() {
        const CHILD: &str = "SCRATCHSMITH_TEST_VIEW_LEFT_OUT";
        let id = required!(glibc_id(), NO_GLIBC_ID);
        required!(runs("syft"), "no syft");
        if let Some(base) = std::env::var_os(CHILD) {
            let base = Path::new(&base);
            let out = |name: &str| base.join(name);
            // The longest path in the output directory, whose own is shorter than that of each view.
            let long = 4095 - out("a").as_os_str().len() - STATUS.len();
            let link = format!("{}{STATUS}", long_dir(Path::new("/"), long).display());
            let mut opts = options(record_behind(base, &link));
            opts.sbom = Some(sbom_at(base.join("sbom.json"), SbomFormat::CyclonedxJson));
            let report = pack(id, &opts, Sink::Rootfs(out("a"))).unwrap();
            let said = report.warnings.join("\n");
            assert!(said.contains(&format!("{NO_VIEW}{link} into ")), "{said}");
            assert_eq!(packages(&base.join("sbom.json")), ["in-the-image"]);

            optional!(runs("grype"), "no grype");
            opts.scan = Some(ScanRequest {
                fail_on: Some(crate::supplychain::Severity::Low),
                project_fail_on: None,
            });
            let report = pack(id, &opts, Sink::Rootfs(out("b"))).unwrap();
            let said = report.warnings.join("\n");
            let only = "so the SBOM and the scan can list files that the image does not hold: ";
            assert!(said.contains(only), "{said}");
            put(&base.join("lock"), LODASH);
            opts.add_files
                .push(added(&base.join("lock"), "/app/package-lock.json"));
            let err = pack(id, &opts, Sink::Rootfs(out("c"))).unwrap_err();
            assert!(
                !format!("{err:#}").contains("cannot make a tree"),
                "{err:#}"
            );
            return;
        }
        let tmp = tempfile::tempdir_in("/tmp").unwrap();
        only_ours(tmp.path());
        rerun(
            "pack::view::tests::a_link_too_long_for_a_view_in_place_warns_and_the_gate_follows_the_findings",
            [
                (CHILD, tmp.path().to_path_buf()),
                ("TMPDIR", "/no/such/directory".into()),
            ],
        )
        .unwrap();
    }

    // syft opens the file only to write.
    #[test]
    fn an_sbom_file_that_its_owner_cannot_read_gets_the_sbom() {
        let id = required!(glibc_id(), NO_GLIBC_ID);
        required!(runs("syft"), "no syft");
        let (_tmp, base) = base();
        let mut opts = options(record_behind(&base, STATUS));
        let file = base.join("sbom.json");
        put(&file, "");
        std::fs::set_permissions(&file, Permissions::from_mode(0o200)).unwrap();
        opts.sbom = Some(sbom_at(file.clone(), SbomFormat::CyclonedxJson));
        pack(id, &opts, Sink::OciArchive(base.join("image.tar"))).unwrap();
        std::fs::set_permissions(&file, Permissions::from_mode(0o600)).unwrap();
        assert_eq!(packages(&file), ["in-the-image"]);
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

    const LODASH: &str = r#"{"name":"app","version":"1.0.0","lockfileVersion":3,"packages":{
        "node_modules/lodash":{"version":"4.17.4"}}}"#;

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
        let mut opts = options(record_behind(&base, STATUS));
        opts.sbom = Some(sbom_at(base.join("sbom.json"), SbomFormat::CyclonedxJson));
        pack(id, &opts, Sink::Rootfs(base.join("out"))).unwrap();
        assert_eq!(packages(&base.join("sbom.json")), ["in-the-image"]);
    }

    // A record behind a link whose value has a `..` after another link. syft takes the `..` after the
    // other link off the text of the value, and does not follow that link first, as the image does.
    fn record_behind_a_dotdot(base: &Path) -> Vec<AddFile> {
        put(&base.join("status"), &record("in-the-image"));
        symlink("/data/sub", base.join("l")).unwrap();
        symlink("/x/l/../dpkg", base.join("d")).unwrap();
        vec![
            added(&base.join("status"), "/data/sub/file"),
            added(&base.join("status"), "/data/dpkg/status"),
            added(&base.join("l"), "/x/l"),
            added(&base.join("d"), "/y/var/lib/dpkg"),
        ]
    }

    #[test]
    fn a_record_behind_a_dotdot_after_a_kept_link_is_in_the_sbom() {
        let id = required!(glibc_id(), NO_GLIBC_ID);
        required!(runs("syft"), "no syft");
        let (_tmp, base) = base();
        let mut opts = options(record_behind_a_dotdot(&base));
        opts.sbom = Some(sbom_at(base.join("sbom.json"), SbomFormat::CyclonedxJson));
        pack(id, &opts, Sink::Rootfs(base.join("out"))).unwrap();
        assert_eq!(packages(&base.join("sbom.json")), ["in-the-image"]);
    }

    #[test]
    fn with_no_view_a_dotdot_in_a_kept_link_fails_the_gate_and_else_warns() {
        let id = required!(glibc_id(), NO_GLIBC_ID);
        required!(runs("syft"), "no syft");
        let (_tmp, base) = base();
        let mut files = record_behind_a_dotdot(&base);
        // Too deep for each view.
        let deep = format!("{}/link", "/d".repeat(200));
        symlink(far(), base.join("far")).unwrap();
        files.push(added(&base.join("status"), far().to_str().unwrap()));
        files.push(added(&base.join("far"), &deep));
        let mut opts = options(files);
        // 2.7.7 skipped the link with the `..` here (TASK-947).
        opts.symlinks = SymlinkMode::SkipUnsafe;
        opts.sbom = Some(sbom_at(base.join("sbom.json"), SbomFormat::CyclonedxJson));
        let report = pack(id, &opts, Sink::Rootfs(base.join("warns"))).unwrap();
        let said = report.warnings.join("\n");
        let misses = format!(", or miss files that it holds: cannot put {deep} into ");
        assert!(said.contains(&misses), "{said}");
        // So the warning is true.
        assert_eq!(packages(&base.join("sbom.json")), [""; 0]);

        optional!(runs("grype"), "no grype");
        opts.scan = Some(ScanRequest {
            fail_on: None,
            project_fail_on: None,
        });
        let report = pack(id, &opts, Sink::Rootfs(base.join("scans"))).unwrap();
        assert!(report.warnings.join("\n").contains(&misses));
        opts.scan = Some(ScanRequest {
            fail_on: Some(crate::supplychain::Severity::Critical),
            project_fail_on: None,
        });
        let err = pack(id, &opts, Sink::Rootfs(base.join("fails"))).unwrap_err();
        let err = err.to_string();
        let gate = "--scan-fail-on cannot pass this pack: cannot make a tree for syft and grype";
        assert!(err.starts_with(gate) && err.contains(&misses), "{err}");
        assert!(
            err.ends_with("Give it a shorter path in the image"),
            "{err}"
        );
    }

    #[test]
    fn the_scan_counts_the_same_with_and_without_kept_links() {
        let id = required!(glibc_id(), NO_GLIBC_ID);
        optional!(runs("grype"), "no grype");
        let (_tmp, base) = base();
        put(&base.join("os"), "ID=debian\nVERSION_ID=\"12\"\n");
        put(&base.join("lock"), LODASH);
        let links = links_to(&base.join("outside"), &base.join("src"));
        let scan = |links: &[AddFile], name: &str| {
            let mut files = vec![
                added(&base.join("os"), "/etc/os-release"),
                added(&base.join("lock"), "/app/package-lock.json"),
            ];
            files.extend_from_slice(links);
            let mut opts = options(files);
            opts.scan = Some(ScanRequest {
                fail_on: None,
                project_fail_on: None,
            });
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

    // The names of the file components.
    fn file_names(sbom: &serde_json::Value) -> Vec<&str> {
        let all = sbom["components"].as_array().into_iter().flatten();
        let files = all.filter(|c| c["type"] == "file");
        files.map(|c| c["name"].as_str().unwrap()).collect()
    }

    // A library with a package note is a file component too, as on Ubuntu.
    fn assert_one_record(sbom: &serde_json::Value) {
        let mut files = file_names(sbom);
        files.retain(|name| name.ends_with(STATUS));
        assert_eq!(files, [STATUS]);
    }

    // The subject is the program, and no text has a path of the host: each one here has a `.tmp` in it.
    fn assert_names_no_host_path(sbom: &serde_json::Value, subject: &str) {
        let spdx = sbom.get("spdxVersion").is_some();
        let name = if spdx {
            &sbom["name"]
        } else {
            &sbom["metadata"]["component"]["name"]
        };
        assert_eq!(name, subject);
        let mut all = Vec::new();
        strings(sbom, &mut all);
        all.retain(|text| text.contains(".tmp"));
        assert_eq!(all, [""; 0]);
    }

    fn packed_name() -> String {
        let id = std::fs::canonicalize(glibc_id().unwrap()).unwrap();
        id.file_name().unwrap().to_str().unwrap().into()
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
                    if format == SbomFormat::CyclonedxJson {
                        assert_one_record(&json);
                    }
                    assert_names_no_host_path(&json, &packed_name());
                    let mut names = Vec::new();
                    strings(&json, &mut names);
                    names.retain(|s| s.ends_with(STATUS) || *s == packed_name());
                    names
                });
                assert!(plain.len() > 1, "{plain:?}");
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
                let out_dir = out.clone();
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
                } else {
                    assert_eq!(dir, format!("dir:{out}"));
                }
                assert_eq!(rest, format!("-o cyclonedx-json={file} -vvv"));
                let left = std::fs::read_dir(out_dir).unwrap();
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
        crate::test_support::write_program(&base.join("syft"), script);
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

    // Where a pack in place finds no directory for the SBOM, syft writes to a file in memory.
    #[test]
    fn an_sbom_in_memory_from_a_view_names_the_program() {
        use std::os::fd::AsRawFd;
        required!(runs("syft"), "no syft");
        let (_tmp, base) = base();
        let tree = tree(&base);
        let view = make(&tree, std::slice::from_ref(&base)).unwrap();
        let memory =
            rustix::fs::memfd_create("sbom.json", rustix::fs::MemfdFlags::CLOEXEC).unwrap();
        let file = PathBuf::from(format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            memory.as_raw_fd()
        ));
        let (format, source) = (SbomFormat::CyclonedxJson, Subject::Program("app"));
        let (_, text) =
            generate_sbom(&tree, Some(&view), format, &file, None, source, true).unwrap();
        let json = std::fs::read(&file).unwrap();
        let text = text.unwrap();
        assert_eq!(String::from_utf8(json).unwrap(), text);
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_names_no_host_path(&json, "app");
        // The id shows that the file got the changed text.
        let id = <sha2::Sha256 as sha2::Digest>::digest(r#""app"@null"#);
        let id = &crate::image::hex(id)[..16];
        assert_eq!(json["metadata"]["component"]["bom-ref"], id);
    }

    #[test]
    fn an_sbom_for_a_pipe_from_a_view_names_the_program() {
        let id = required!(glibc_id(), NO_GLIBC_ID);
        required!(runs("syft"), "no syft");
        let (_tmp, base) = base();
        put(&base.join("plain"), &record("named"));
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
            added(&base.join("plain"), "/var/lib/dpkg/status"),
            added(&base.join("link"), "/etc/link"),
        ]);
        // The user named the link, so it is followed.
        symlink("pipe", base.join("named")).unwrap();
        opts.sbom = Some(sbom_at(base.join("named"), SbomFormat::CyclonedxJson));
        pack(id, &opts, Sink::OciArchive(base.join("image.tar"))).unwrap();
        let json: serde_json::Value = serde_json::from_str(&read.join().unwrap()).unwrap();
        assert_one_record(&json);
        assert_names_no_host_path(&json, &packed_name());
    }

    // TASK-1215: in each pack, the tree has a new path, and the SBOM can become public.
    #[test]
    fn two_packs_of_a_program_give_one_sbom_that_names_no_host_path() {
        use crate::fetch::Ecosystem;
        let id = required!(glibc_id(), NO_GLIBC_ID);
        required!(runs("syft"), "no syft");
        let (_tmp, base) = base();
        put(&base.join("plain"), &record("named"));
        // The name that the user typed is no part of it.
        let link = base.join("other-name");
        symlink(id, &link).unwrap();
        for ecosystem in [None, Some(Ecosystem::Go), Some(Ecosystem::Github)] {
            let source = ecosystem.map(|from| {
                let mut source = fetched_by(from);
                source.report.name = "example.com/app".into();
                source.report.version = "v1.0.0".into();
                source
            });
            for format in [SbomFormat::CyclonedxJson, SbomFormat::SpdxJson] {
                let file = base.join("sbom.json");
                let mut opts = options(vec![added(&base.join("plain"), STATUS)]);
                opts.sbom = Some(sbom_at(file.clone(), format));
                opts.source.clone_from(&source);
                let sboms = [id, &link].map(|program| {
                    let sink = Sink::OciArchive(base.join("image.tar"));
                    pack(program, &opts, sink).unwrap();
                    let json = std::fs::read(&file).unwrap();
                    let mut json: serde_json::Value = serde_json::from_slice(&json).unwrap();
                    let name = source.as_ref().map(|s| s.report.name.clone());
                    assert_names_no_host_path(&json, &name.unwrap_or_else(packed_name));
                    // syft makes these new in each run.
                    for key in ["serialNumber", "documentNamespace"] {
                        json.as_object_mut().unwrap().remove(key);
                    }
                    json["metadata"]["timestamp"] = "".into();
                    json["creationInfo"]["created"] = "".into();
                    json
                });
                assert_eq!(sboms[0], sboms[1], "{ecosystem:?} {format:?}");
            }
        }
    }
}
