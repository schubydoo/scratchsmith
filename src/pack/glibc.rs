//! The glibc version gaps: the `GLIBC_` versions that a packed object needs and the staged
//! libraries do not define.

use super::object_of;
use crate::display;
use crate::resolver;
use crate::stager::AddFile;
use std::collections::HashMap;
use std::path::Path;

// Resolution matches sonames, not symbol versions, so a binary built against a newer glibc
// than this host's resolves, stages and packs, and then ld.so refuses to start it ("version
// `GLIBC_2.38' not found"). Read the `GLIBC_` versions that the binary and each staged library
// need, and warn for each one the staged object it names does not define. A warning, not a
// failure: failing would change the exit code, which the v2 line keeps.
pub(super) fn glibc_version_warnings(
    binary: &Path,
    added: &[AddFile],
    resolution: &resolver::Resolution,
) -> Vec<String> {
    // The binary and an added file are read here. An object that cannot be read here was read
    // by the resolver a moment ago, so this is rare, and the pack does not depend on it: say
    // nothing rather than fail. A library and the loader are not read again: their versions
    // are the ones the resolver read (TASK-455).
    let root = resolution.root();
    let none = resolver::SymbolVersions::default();
    let kept = |path: &Path| object_of(resolution, path).map_or(&none, |o| &o.versions);
    let read = |path: &Path| {
        resolver::read_in_root(root, path)
            .ok()
            .and_then(|bytes| resolver::symbol_versions(&bytes).ok())
            .unwrap_or_default()
    };
    let own = read(binary);
    // An added file is read where `--add-binary` found it, in the root under `--sysroot`.
    let added_own: Vec<_> = added
        .iter()
        .map(|a| {
            let versions = resolver::locate_in(root, &a.src).map(|src| read(&src));
            versions.unwrap_or_default()
        })
        .collect();
    let mut objects = vec![(binary, &own)];
    objects.extend(added.iter().map(|a| a.src.as_path()).zip(&added_own));
    let mut provided = HashMap::new();
    for lib in &resolution.libs {
        let versions = kept(&lib.path);
        provided.insert(lib.soname.clone(), versions.defined.as_slice());
        objects.push((&lib.path, versions));
    }
    // The loader is a DT_NEEDED entry too (`__tls_get_addr` is in GLIBC_2.3 of
    // ld-linux-x86-64.so.2), named by the file name that PT_INTERP gives it.
    if let Some(interp) = &resolution.interpreter {
        if let Some(name) = interp.image_path.file_name() {
            let name = name.to_string_lossy().into_owned();
            provided.insert(name, kept(&interp.source).defined.as_slice());
        }
    }
    glibc_gaps(&objects, &provided)
}

// One warning for each object that needs a `GLIBC_` version its named object does not
// define, naming the highest such version. An object it names that is not staged is skipped:
// the resolver already failed the pack on it, or it is a loader this pack did not resolve. So
// is one that defines no versions (no DT_VERDEF, or none in what the resolver read): ld.so
// accepts any version from it.
fn glibc_gaps(
    objects: &[(&Path, &resolver::SymbolVersions)],
    provided: &HashMap<String, &[String]>,
) -> Vec<String> {
    let staged = provided.get("libc.so.6").and_then(|defined| {
        defined
            .iter()
            .filter_map(|v| resolver::glibc_release(v))
            .max()
    });
    let dotted = |release: &[u32]| {
        release
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(".")
    };
    let mut warnings = Vec::new();
    for (path, versions) in objects {
        let missing = versions.needed.iter().filter(|(file, version)| {
            version.starts_with("GLIBC_")
                && provided
                    .get(file)
                    .is_some_and(|defined| !defined.is_empty() && !defined.contains(version))
        });
        // The highest numbered version names the glibc to pack on. A name with no number
        // (`GLIBC_ABI_DT_RELR`) is reported only when it is the only one missing.
        let Some((file, version)) =
            missing.max_by_key(|(_, version)| resolver::glibc_release(version))
        else {
            continue;
        };
        let staged_note = staged
            .as_ref()
            .map(|r| {
                format!(
                    " (the newest version the staged libc.so.6 defines is GLIBC_{})",
                    dotted(r)
                )
            })
            .unwrap_or_default();
        let fix = match resolver::glibc_release(version) {
            Some(r) => format!("Pack on a host whose glibc is {} or newer", dotted(&r)),
            None => "Pack on a host with a newer glibc".to_string(),
        };
        warnings.push(format!(
            "{} needs {version} from {file}, which the staged {file} does not define{staged_note}, \
             so it will not start. {fix}",
            display::printable(path),
            version = display::escape_for_display(version),
            file = display::escape_for_display(file),
        ));
    }
    warnings
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use crate::pack::tests::{glibc_id, read_object, with_read_libs, NO_GLIBC_ID};
    use crate::resolver::{Root, Sysroot};
    use crate::test_support::required;
    use std::path::PathBuf;

    #[test]
    fn a_glibc_version_the_staged_object_lacks_warns_once_per_object() {
        let versions = |needed: &[(&str, &str)]| resolver::SymbolVersions {
            needed: needed
                .iter()
                .map(|(f, v)| (f.to_string(), v.to_string()))
                .collect(),
            defined: Vec::new(),
        };
        let defines = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        let provided = HashMap::from([
            (
                "libc.so.6".to_string(),
                defines(&["libc.so.6", "GLIBC_2.2.5", "GLIBC_2.34", "GLIBC_2.35"]),
            ),
            ("ld-linux-x86-64.so.2".to_string(), defines(&["GLIBC_2.3"])),
            ("libplain.so.1".to_string(), Vec::new()),
        ]);
        let objects = [
            // Needs two versions libc lacks: named once, by the higher one.
            (
                PathBuf::from("/app/new"),
                versions(&[
                    ("libc.so.6", "GLIBC_2.34"),
                    ("libc.so.6", "GLIBC_2.38"),
                    ("libc.so.6", "GLIBC_2.36"),
                ]),
            ),
            // Everything it needs is there, from libc and from the loader.
            (
                PathBuf::from("/app/old"),
                versions(&[
                    ("libc.so.6", "GLIBC_2.2.5"),
                    ("ld-linux-x86-64.so.2", "GLIBC_2.3"),
                ]),
            ),
            // Not glibc's, and from a file this pack did not stage: neither is checked here.
            (
                PathBuf::from("/app/cxx"),
                versions(&[
                    ("libstdc++.so.6", "GLIBCXX_3.4.30"),
                    ("libgone.so.1", "GLIBC_2.99"),
                ]),
            ),
            // ld.so accepts any version from an object that defines none.
            (
                PathBuf::from("/app/plain"),
                versions(&[("libplain.so.1", "GLIBC_2.99")]),
            ),
            // A version with no number still breaks the start.
            (
                PathBuf::from("/app/relr"),
                versions(&[("libc.so.6", "GLIBC_ABI_DT_RELR")]),
            ),
        ];
        let objects: Vec<_> = objects.iter().map(|(p, v)| (p.as_path(), v)).collect();
        let provided = provided
            .iter()
            .map(|(name, defined)| (name.clone(), defined.as_slice()))
            .collect();
        let warnings = glibc_gaps(&objects, &provided);
        assert_eq!(
            warnings,
            [
                "/app/new needs GLIBC_2.38 from libc.so.6, which the staged libc.so.6 does not \
                 define (the newest version the staged libc.so.6 defines is GLIBC_2.35), so it \
                 will not start. Pack on a host whose glibc is 2.38 or newer",
                "/app/relr needs GLIBC_ABI_DT_RELR from libc.so.6, which the staged libc.so.6 \
                 does not define (the newest version the staged libc.so.6 defines is \
                 GLIBC_2.35), so it will not start. Pack on a host with a newer glibc",
            ]
        );
        // A path is escaped: the text report prints warnings as they are.
        let odd_versions = versions(&[("libc.so.6", "GLIBC_2.99")]);
        let odd = vec![(Path::new("/app/a\nb"), &odd_versions)];
        let warnings = glibc_gaps(&odd, &provided);
        assert!(warnings[0].starts_with("/app/a\\nb needs"), "{warnings:?}");
    }

    #[test]
    fn a_binary_built_for_this_hosts_glibc_packs_with_no_version_warning() {
        let id = required!(glibc_id(), NO_GLIBC_ID);
        let resolution = resolver::resolve(id, &Sysroot::new("/")).unwrap();
        assert_eq!(
            glibc_version_warnings(id, &[], &resolution),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_binary_that_needs_a_newer_glibc_than_the_staged_one_is_named() {
        // /usr/bin/id with one needed `GLIBC_2.x` name rewritten to `GLIBC_2.99`, in place
        // and at the same length, so only the version it needs changes.
        let id = required!(glibc_id(), NO_GLIBC_ID);
        let bytes = id_needing_glibc_2_99(id);
        let dir = tempfile::tempdir().unwrap();
        let binary = dir.path().join("id");
        std::fs::write(&binary, &bytes).unwrap();
        let resolution = resolver::resolve(id, &Sysroot::new("/")).unwrap();
        let warnings = glibc_version_warnings(&binary, &[], &resolution);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        // From libc.so.6 on most hosts, but the loader is the other glibc object it can name.
        let expected = format!("{} needs GLIBC_2.99 from ", binary.display());
        assert!(warnings[0].starts_with(&expected), "{warnings:?}");
        assert!(
            warnings[0].ends_with("glibc is 2.99 or newer"),
            "{warnings:?}"
        );
    }

    #[test]
    fn the_glibc_check_judges_what_the_resolver_read_of_each_library() {
        let dir = tempfile::tempdir().unwrap();
        let libc = read_object(None, &[], &["libc.so.6", "GLIBC_2.2.5", "GLIBC_2.17"]);
        let lib = read_object(None, &[("libc.so.6", "GLIBC_2.99")], &[]);
        let res = with_read_libs(dir.path(), vec![("libc.so.6", libc), ("libx.so.1", lib)]);
        let warnings = glibc_version_warnings(&dir.path().join("exe"), &[], &res);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("GLIBC_2.99"), "{warnings:?}");
    }

    // `id`, needing GLIBC_2.99 in place of one two-digit GLIBC_2.x version.
    fn id_needing_glibc_2_99(id: &Path) -> Vec<u8> {
        let mut bytes = std::fs::read(id).unwrap();
        let at = bytes
            .windows(11)
            .position(|w| {
                w.starts_with(b"GLIBC_2.") && w[8..10].iter().all(u8::is_ascii_digit) && w[10] == 0
            })
            .expect("id needs a two-digit GLIBC_2.x version");
        bytes[at + 8..at + 10].copy_from_slice(b"99");
        bytes
    }

    // TASK-563. The glibc version check reads the binary inside the root.
    #[test]
    fn the_glibc_version_check_reads_the_binary_in_the_root() {
        let bin = required!(glibc_id(), NO_GLIBC_ID);
        let (_tmp, root, host) = crate::resolver::tests::climbing_root();
        let id = id_needing_glibc_2_99(bin);
        std::fs::write(host.join("id"), &id).unwrap();
        std::fs::create_dir_all(root.join("in")).unwrap();
        std::fs::write(root.join("in/id"), &id).unwrap();
        let mut resolution = resolver::resolve(bin, &Sysroot::new("/")).unwrap();
        resolution.sysroot = Root::new(root.clone());
        let warnings = glibc_version_warnings(&root.join("in/id"), &[], &resolution);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        let warnings = glibc_version_warnings(&root.join("d/id"), &[], &resolution);
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    // TASK-563. The glibc version check finds an added file inside the root.
    #[test]
    fn the_glibc_version_check_finds_an_added_file_in_the_root() {
        let bin = required!(glibc_id(), NO_GLIBC_ID);
        let (_tmp, root, host) = crate::resolver::tests::climbing_root();
        let id = id_needing_glibc_2_99(bin);
        std::fs::write(host.join("id"), &id).unwrap();
        std::fs::create_dir_all(root.join("in")).unwrap();
        std::fs::write(root.join("in/id"), &id).unwrap();
        std::fs::copy(bin, root.join("in/plain")).unwrap();
        let mut resolution = resolver::resolve(bin, &Sysroot::new("/")).unwrap();
        resolution.sysroot = Root::new(root.clone());
        let warn = |added: &str| {
            let added = [AddFile {
                src: root.join(added),
                dst: PathBuf::from("/x"),
            }];
            glibc_version_warnings(&root.join("in/plain"), &added, &resolution)
        };
        assert_eq!(warn("in/id").len(), 1);
        assert_eq!(warn("d/id"), Vec::<String>::new());
    }
}
