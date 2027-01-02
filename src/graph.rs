//! Print a binary's resolved dependency tree (the `graph` subcommand). Reuses the
//! resolver's transitive resolution and its recorded parent->child edges. A read-only
//! audit view: it stages nothing.

use crate::display;
use crate::proc::DirAtSignal;
use crate::report::{DepGraphReport, DepNode};
use crate::resolver::{self, keep_new, push_unique, Resolution, Root, Sysroot};
use anyhow::{bail, Result};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

/// Resolve `binary` against `root`, the host or the `--sysroot` (honoring `--include` like
/// `pack`), and build its dependency graph: one node per resolved object, keyed by real path,
/// with edges pointing at real paths. Keying by path (not soname) means every edge resolves to
/// a node and two objects never collide on one key.
///
/// # Errors
///
/// Fails if `binary` is missing or is not a readable ELF, or if the resolver refuses it or one
/// of its libraries. A library that is not found is no error: the report lists it as missing.
pub fn build(binary: &Path, includes: &[String], root: &Root) -> Result<DepGraphReport> {
    // A binary under the root is found as the root sees it, as the resolver finds it, so the
    // graph's root node is the file the resolver read (TASK-339).
    let real = if root.is_host() {
        binary.to_path_buf()
    } else {
        resolver::locate(root.path(), binary)?
    };
    let resolution = resolver::resolve_with_includes(&real, &Sysroot::of(root.clone()), includes)?;
    resolution.print_deprecations();
    resolution.print_hints();
    // Not `print_arch_warnings`: the report has those. A deprecation goes to standard error too.
    // The notes are in both.
    resolution.print_deprecated();
    resolution.print_notes();
    resolution.print_other_loads();
    Ok(report(&real, resolution))
}

// Pull the image of `--sysroot-image` for the architecture of `binary`, which is read first: a wrong
// file fails before a large download.
pub(crate) fn pull_sysroot(binary: &Path, image: &str) -> Result<(Root, DirAtSignal)> {
    let host = Path::new("/");
    let real = resolver::locate(host, binary)?;
    let (start, _) = resolver::read_start(host, &real, &real)?;
    crate::registry::sysroot(image, start.object.info.machine)
}

// The graph of one resolution, split from `build` so a test can feed a resolution by hand.
fn report(binary: &Path, resolution: Resolution) -> DepGraphReport {
    // The resolver canonicalizes the binary; its edges' `from` uses that path, so match it.
    let root_id = std::fs::canonicalize(binary)
        .unwrap_or_else(|_| binary.to_path_buf())
        .display()
        .to_string();

    // Display name per object id: the binary's file name for the root, else the soname the
    // loader searched for (the name it is staged under).
    let mut name_by_id: BTreeMap<String, String> = BTreeMap::new();
    name_by_id.insert(root_id.clone(), file_name(binary));
    for lib in &resolution.libs {
        name_by_id
            .entry(lib.path.display().to_string())
            .or_insert_with(|| lib.soname.clone());
    }
    // musl's loader is also its libc, which the binary and its libraries need by name, and it
    // is staged only as the interpreter. Give it a node so those edges do not dangle.
    if let (Some(_), Some(interp)) = (&resolution.musl, &resolution.interpreter) {
        if resolution
            .edges
            .iter()
            .any(|e| e.to.as_ref() == Some(&interp.source))
        {
            name_by_id
                .entry(interp.source.display().to_string())
                .or_insert_with(|| file_name(&interp.image_path));
        }
    }

    // Group edges by parent: resolved children become `needs` (child ids), unresolved
    // sonames become that node's `missing`.
    let mut needs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut missing_by: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for e in &resolution.edges {
        let from = e.from.display().to_string();
        match &e.to {
            Some(to) => needs
                .entry(from)
                .or_default()
                .push(to.display().to_string()),
            None => missing_by.entry(from).or_default().push(e.soname.clone()),
        }
    }
    // A parent can list a soname twice.
    for names in needs.values_mut().chain(missing_by.values_mut()) {
        keep_new(names, 0, &mut HashSet::new());
    }

    let mut nodes: Vec<DepNode> = name_by_id
        .into_iter()
        .map(|(id, name)| DepNode {
            needs: needs.remove(&id).unwrap_or_default(),
            missing: missing_by.remove(&id).unwrap_or_default(),
            name,
            id,
        })
        .collect();
    // Root first, then the rest by id — a stable, testable order.
    nodes.sort_by(|a, b| (a.id != root_id, &a.id).cmp(&(b.id != root_id, &b.id)));

    DepGraphReport {
        root: root_id,
        interpreter: resolution.interpreter_path(),
        libc: resolution.libc(),
        sysroot: resolution.sysroot.path().display().to_string(),
        sysroot_image: resolution.sysroot.image().map(str::to_owned),
        nodes,
        warnings: warnings(&resolution),
        missing_shown: resolution.missing_for_display(),
        missing: resolution.missing,
        notes: resolution.notes.into_iter().map(String::from).collect(),
    }
}

// The arch warnings, in the words of `pack`. Then a warning for each needed name found as written
// whose `$` token the loader expands: it does not open the file that the graph shows.
fn warnings(resolution: &Resolution) -> Vec<String> {
    let warnings = resolution.arch_warnings.iter();
    let mut warnings: Vec<String> = warnings.map(ToString::to_string).collect();
    for (edge, paths, named) in resolution.opened_elsewhere() {
        let paths: Vec<_> = paths[..named].iter().map(|p| p.to_string_lossy()).collect();
        let verb = if resolver::is_bare(&paths[0]) {
            "looks for"
        } else {
            "opens"
        };
        let warning =
            format!(
            "{} needs `{}`, which the loader in the image {verb} as {}. The graph shows {}, found \
             at the name as written",
            display::printable(&edge.from),
            display::escape_for_display(&edge.soname),
            paths.iter().map(|p| display::quoted(p)).collect::<Vec<_>>().join(" or "),
            display::printable(edge.to.as_deref().unwrap_or(Path::new(""))),
        );
        push_unique(&mut warnings, warning);
    }
    warnings
}

/// Fail loudly when the graph has unresolved dependencies, so a text-mode CI gate
/// (`scratchsmith graph app`) does not pass on an image that could not be built. Callers
/// print the report first, then call this for the exit code.
///
/// # Errors
///
/// Fails if the report lists a missing dependency.
pub fn check_complete(report: &DepGraphReport) -> Result<()> {
    if report.missing.is_empty() {
        Ok(())
    } else {
        bail!("unresolved dependencies: {}", report.missing_shown);
    }
}

// The final path component as a String; the whole path when it has none.
fn file_name(path: &Path) -> String {
    path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    )
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use crate::test_support::required;

    #[test]
    fn file_name_falls_back_to_full_path() {
        assert_eq!(file_name(Path::new("/usr/bin/id")), "id");
        // "/" has no final component, so the whole path is the name.
        assert_eq!(file_name(Path::new("/")), "/");
    }

    // The loader gets a node only in a musl resolution with an edge to it. A glibc resolution
    // never has one, so its graph is unchanged.
    #[test]
    fn the_musl_loader_gets_a_node_only_when_an_edge_lands_on_it() {
        use crate::resolver::{DepEdge, MuslSearch, ResolvedInterp, ResolvedLib};
        use std::path::PathBuf;
        let loader = PathBuf::from("/lib/ld-musl-x86_64.so.1");
        let lib = PathBuf::from("/usr/lib/libz.so.1.3");
        let bin = Path::new("/nonexistent/app");
        let edge = |from: &Path, soname: &str, to: &Path| DepEdge {
            from: from.to_path_buf(),
            soname: soname.into(),
            to: Some(to.to_path_buf()),
            ..DepEdge::default()
        };
        let resolution = |musl: bool, edges: Vec<DepEdge>| Resolution {
            interpreter: Some(ResolvedInterp {
                image_path: loader.clone(),
                source: loader.clone(),
            }),
            libs: vec![ResolvedLib {
                soname: "libz.so.1".into(),
                path: lib.clone(),
            }],
            edges,
            musl: musl.then(MuslSearch::default),
            ..Resolution::default()
        };
        let both = vec![
            edge(bin, "libz.so.1", &lib),
            edge(bin, "libc.musl-x86_64.so.1", &loader),
            edge(&lib, "libc.musl-x86_64.so.1", &loader),
        ];
        let graph = report(bin, resolution(true, both.clone()));
        let names: Vec<_> = graph.nodes.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, ["app", "ld-musl-x86_64.so.1", "libz.so.1"]);
        let loader_id = loader.display().to_string();
        assert!(graph.nodes[0].needs.contains(&loader_id));
        assert_eq!(graph.nodes[2].needs, [loader_id]);

        // No edge to the loader, or not musl: no loader node.
        let graph = report(bin, resolution(true, vec![edge(bin, "libz.so.1", &lib)]));
        assert_eq!(graph.nodes.len(), 2);
        let graph = report(bin, resolution(false, both));
        assert!(graph.nodes.iter().all(|n| n.name != "ld-musl-x86_64.so.1"));
    }

    // A musl binary needs its libc, which is the loader. The graph lists the loader as a node.
    #[test]
    fn a_musl_binary_s_libc_edge_lands_on_the_loader_node() {
        let musl_gcc = std::process::Command::new("musl-gcc")
            .arg("--version")
            .output();
        required!(musl_gcc.ok(), "musl-gcc is not installed");
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("m.c");
        std::fs::write(&src, "int main(void){return 0;}\n").unwrap();
        let exe = tmp.path().join("m");
        let built = std::process::Command::new("musl-gcc")
            .arg("-o")
            .arg(&exe)
            .arg(&src)
            .status()
            .unwrap();
        assert!(built.success());
        let report = build(&exe, &[], &Root::host()).unwrap();
        assert_eq!(report.sysroot, "/");
        let root = &report.nodes[0];
        assert_eq!(root.needs.len(), 1, "{:?}", report.nodes);
        let loader = report
            .nodes
            .iter()
            .find(|n| n.id == root.needs[0])
            .unwrap_or_else(|| panic!("no node for {}: {:?}", root.needs[0], report.nodes));
        assert_eq!(loader.name, "ld-musl-x86_64.so.1");
        assert_eq!(report.missing, [] as [String; 0]);
    }

    #[test]
    fn a_node_lists_each_need_once_in_order() {
        let edge = |soname: &str, to: Option<&str>| resolver::DepEdge {
            from: "/app".into(),
            soname: soname.into(),
            to: to.map(Into::into),
            ..resolver::DepEdge::default()
        };
        let edges = vec![
            edge("z", None),
            edge("libb.so", Some("/b")),
            edge("a", None),
            edge("liba.so", Some("/a")),
            edge("z", None),
            edge("other", Some("/b")),
        ];
        let resolution = Resolution {
            edges,
            ..Resolution::default()
        };
        let graph = report(Path::new("/app"), resolution);
        assert_eq!(graph.nodes[0].needs, ["/b", "/a"]);
        assert_eq!(graph.nodes[0].missing, ["z", "a"]);
    }

    // TASK-482. A host pack reports its sysroot as `/`, and a `--sysroot` pack as the root.
    #[test]
    fn the_report_names_the_host_root_as_slash() {
        let host = report(Path::new("/app"), Resolution::default());
        assert_eq!(host.sysroot, "/");
        let json = serde_json::to_value(&host).unwrap();
        assert_eq!(json["sysroot"], "/");
        let res = Resolution {
            sysroot: Root::new("/srv/root"),
            ..Resolution::default()
        };
        assert_eq!(report(Path::new("/app"), res).sysroot, "/srv/root");
    }

    #[test]
    fn check_complete_fails_only_when_missing() {
        let mut report = DepGraphReport {
            sysroot: "/".into(),
            sysroot_image: None,
            root: "/app".into(),
            interpreter: None,
            libc: None,
            nodes: vec![],
            missing: vec![],
            warnings: vec![],
            notes: vec![],
            missing_shown: String::new(),
        };
        assert!(check_complete(&report).is_ok());
        report.missing = vec!["libx.so".into()];
        report.missing_shown = "\"libx.so\"".into();
        let err = check_complete(&report).unwrap_err();
        assert!(err.to_string().contains("libx.so"), "{err}");
    }

    // `pack` prints the resolution's text, and `graph` the report's.
    #[test]
    fn graph_and_pack_give_one_text_for_the_missing_names() {
        use crate::resolver::{DepEdge, MuslSearch};
        let (app, lib) = ("/srv/root/app/exe", "/srv/root/lib/liba.so");
        let loader = "lib2/ld-musl-x86_64.so.1";
        let needs = [
            (app, loader),
            (app, "libbare.so"),
            (app, "../x.so"),
            (lib, "../x.so"),
            (app, "/opt/y.so"),
        ];
        let edges = needs.map(|(from, name)| DepEdge {
            from: from.into(),
            soname: name.into(),
            ..DepEdge::default()
        });
        let resolution = Resolution {
            missing: [loader, "libbare.so", "../x.so", "/opt/y.so"]
                .map(String::from)
                .into(),
            edges: edges.into(),
            musl: Some(MuslSearch::default()),
            sysroot: Root::new("/srv/root"),
            ..Resolution::default()
        };
        let shown = resolution.missing_for_display();
        assert_eq!(shown.matches("read as").count(), 3, "{shown}");
        let err = check_complete(&report(Path::new(app), resolution)).unwrap_err();
        assert_eq!(err.to_string(), format!("unresolved dependencies: {shown}"));
    }
}
