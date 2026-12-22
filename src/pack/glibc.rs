//! The version gaps that glibc's loader refuses: the `GLIBC_`, `GLIBCXX_` and `CXXABI_` versions
//! that a packed object needs and the staged libraries do not define.

use super::object_of;
use crate::display;
use crate::resolver;
use std::collections::HashMap;
use std::path::Path;

// Resolution matches sonames, not symbol versions, so a binary built against a newer glibc
// than this host's resolves, stages and packs, and then ld.so refuses to start it ("version
// `GLIBC_2.38' not found"). A C++ binary and libstdc++ are the same case (TASK-701). Read the
// versions that the binary and each staged library need, and warn for each one the staged object
// it names does not define. A warning, not a failure: failing would change the exit code, which
// the v2 line keeps.
// `objects` is the binary and each added file, as named to the user, with the versions from the
// one read of it. Nothing is read here: a library's versions, and the loader's, are the ones the
// resolver read (TASK-455, TASK-614).
pub(super) fn glibc_version_warnings(
    objects: &[(&Path, &resolver::SymbolVersions)],
    resolution: &resolver::Resolution,
) -> Vec<String> {
    let none = resolver::SymbolVersions::default();
    let kept = |path: &Path| object_of(resolution, path).map_or(&none, |o| &o.versions);
    let mut objects = objects.to_vec();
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

const GLIBC: &str = "GLIBC_";
// glibc's own versions, and the two sets of libstdc++. Each set has an order of its own.
const FAMILIES: [&str; 3] = [GLIBC, "GLIBCXX_", "CXXABI_"];

// `glibc_release` for a version of any family. A name with no number, such as
// `CXXABI_FLOAT128`, is `None`.
fn release(family: &str, version: &str) -> Option<Vec<u32>> {
    let number = version.strip_prefix(family)?;
    resolver::glibc_release(&format!("{GLIBC}{number}"))
}

// One warning for each object and family where the object needs a version its named object does
// not define, naming the highest such version. An object it names that is not staged is skipped:
// the resolver already failed the pack on it, or it is a loader this pack did not resolve. So
// is one that defines no versions (no DT_VERDEF, or none in what the resolver read): ld.so
// accepts any version from it.
fn glibc_gaps(
    objects: &[(&Path, &resolver::SymbolVersions)],
    provided: &HashMap<String, &[String]>,
) -> Vec<String> {
    let newest = |file: &str, family: &str| {
        let defined = provided.get(file)?;
        defined.iter().filter_map(|v| release(family, v)).max()
    };
    let dotted = |release: &[u32]| {
        release
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(".")
    };
    let mut warnings = Vec::new();
    let checks = objects
        .iter()
        .flat_map(|(path, versions)| FAMILIES.map(|family| (path, versions, family)));
    for (path, versions, family) in checks {
        let missing = versions.needed.iter().filter(|(file, version)| {
            version.starts_with(family)
                && provided
                    .get(file)
                    .is_some_and(|defined| !defined.is_empty() && !defined.contains(version))
        });
        // The highest numbered version names the library to pack with. A name with no number
        // (`GLIBC_ABI_DT_RELR`) is reported only when it is the only one missing.
        let Some((file, version)) = missing.max_by_key(|(_, version)| release(family, version))
        else {
            continue;
        };
        let number = release(family, version);
        // libc.so.6 names glibc's release, whichever of its files lacks the version.
        let holder = if family == GLIBC { "libc.so.6" } else { file };
        let newest = newest(holder, family);
        let version = display::escape_for_display(version);
        let file = display::escape_for_display(file);
        let staged_note = newest
            .map(|r| {
                format!(
                    " (the newest version the staged {} defines is {family}{})",
                    display::escape_for_display(holder),
                    dotted(&r)
                )
            })
            .unwrap_or_default();
        let fix = match number {
            _ if family != GLIBC => format!("Pack on a host whose {file} defines {version}"),
            Some(r) => format!("Pack on a host whose glibc is {} or newer", dotted(&r)),
            None => "Pack on a host with a newer glibc".to_string(),
        };
        warnings.push(format!(
            "{} needs {version} from {file}, which the staged {file} does not define{staged_note}, \
             so it will not start. {fix}",
            display::printable(path),
        ));
    }
    warnings
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
pub(super) mod tests {
    use super::*;
    use crate::pack::tests::{glibc_id, read_object, with_read_libs, NO_GLIBC_ID};
    use crate::resolver::Sysroot;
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
        let defines = |names: &[&str]| names.iter().map(ToString::to_string).collect::<Vec<_>>();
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
            // From files this pack did not stage: neither is checked here.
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
    fn a_libstdcxx_version_the_staged_one_lacks_warns_once_per_family() {
        let dir = tempfile::tempdir().unwrap();
        let cxx = "libstdc++.so.6";
        let staged = [
            "libstdc++.so.6",
            "GLIBCXX_3.4",
            "GLIBCXX_3.4.9",
            "GLIBCXX_3.4.30",
            "GLIBCXX_LDBL_3.4",
            "CXXABI_1.3",
            "CXXABI_1.3.13",
            "CXXABI_TM_1",
        ];
        let res = with_read_libs(dir.path(), vec![(cxx, read_object(None, &[], &staged))]);
        let warn = |needed: &[&str]| {
            let needed: Vec<_> = needed.iter().map(|v| (cxx, *v)).collect();
            let read = read_object(None, &needed, &[]);
            glibc_version_warnings(&[(Path::new("/app"), &read.versions)], &res)
        };
        // Every version is there, the names with no number too.
        assert_eq!(warn(&staged[1..]), Vec::<String>::new());
        // By number, 3.4.32 is above 3.4.4. Each family has its own line.
        assert_eq!(
            warn(&[
                "GLIBCXX_3.4.32",
                "GLIBCXX_3.4.4",
                "CXXABI_1.3.15",
                "CXXABI_FLOAT128",
            ]),
            [
                "/app needs GLIBCXX_3.4.32 from libstdc++.so.6, which the staged libstdc++.so.6 \
                 does not define (the newest version the staged libstdc++.so.6 defines is \
                 GLIBCXX_3.4.30), so it will not start. Pack on a host whose libstdc++.so.6 \
                 defines GLIBCXX_3.4.32",
                "/app needs CXXABI_1.3.15 from libstdc++.so.6, which the staged libstdc++.so.6 \
                 does not define (the newest version the staged libstdc++.so.6 defines is \
                 CXXABI_1.3.13), so it will not start. Pack on a host whose libstdc++.so.6 \
                 defines CXXABI_1.3.15",
            ]
        );
        // A missing name with no number still stops the start.
        let float = warn(&["CXXABI_1.3", "CXXABI_FLOAT128"]);
        assert_eq!(float.len(), 1, "{float:?}");
        assert!(
            float[0].starts_with("/app needs CXXABI_FLOAT128 from libstdc++.so.6,"),
            "{float:?}"
        );
        // A version name is the file's own text, so it is escaped.
        let odd = warn(&["CXXABI_\x1b[2J"]);
        assert!(odd[0].contains("needs CXXABI_\\u{1b}[2J from"), "{odd:?}");
        assert!(!odd[0].contains('\x1b'), "{odd:?}");
    }

    #[test]
    fn a_binary_built_for_this_hosts_glibc_packs_with_no_version_warning() {
        let id = required!(glibc_id(), NO_GLIBC_ID);
        let resolution = resolver::resolve(id, &Sysroot::new("/")).unwrap();
        assert_eq!(
            glibc_version_warnings(&[(id, &versions_of(id))], &resolution),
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
        let warnings = glibc_version_warnings(&[(&binary, &versions_of(&binary))], &resolution);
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
        let warnings = glibc_version_warnings(&[], &res);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("GLIBC_2.99"), "{warnings:?}");
    }

    // `id`, needing GLIBC_2.99 in place of one two-digit GLIBC_2.x version.
    pub(in crate::pack) fn id_needing_glibc_2_99(id: &Path) -> Vec<u8> {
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

    // The versions of the one read a pack makes of `path`.
    fn versions_of(path: &Path) -> resolver::SymbolVersions {
        let (read, _) = resolver::read_start(Path::new("/"), path).unwrap();
        read.object.versions
    }
}
