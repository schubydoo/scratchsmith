use super::*;
use crate::report::tests::sorted_keys;

fn node(id: &str, name: &str, needs: &[&str], missing: &[&str]) -> DepNode {
    DepNode {
        id: id.into(),
        name: name.into(),
        needs: needs.iter().map(ToString::to_string).collect(),
        missing: missing.iter().map(ToString::to_string).collect(),
    }
}

#[test]
fn dep_graph_text_renders_diamond_and_missing() {
    // app -> libA -> libC and app -> libB -> libC (a diamond), plus a missing dep.
    let report = DepGraphReport {
        sysroot: "/".into(),
        sysroot_image: None,
        root: "/app".into(),
        interpreter: Some("/lib64/ld.so".into()),
        libc: Some(crate::resolver::Libc::Glibc),
        nodes: vec![
            node("/app", "app", &["/libA", "/libB"], &["libghost.so"]),
            node("/libA", "libA.so", &["/libC"], &[]),
            node("/libB", "libB.so", &["/libC"], &[]),
            node("/libC", "libC.so", &[], &[]),
        ],
        missing: vec!["libghost.so".into()],
        warnings: vec![],
        notes: vec![],
        missing_shown: String::new(),
    };
    let text = report.to_text();
    assert!(text.starts_with("binary: app (/app)\n"), "{text}");
    // libC is expanded under its first parent, then marked a repeat under the second.
    assert!(text.contains("libC.so (/libC)"), "{text}");
    assert!(text.contains("libC.so (*)"), "diamond not marked: {text}");
    assert!(text.contains("libghost.so (missing)"), "{text}");
    // The exact tree: glyphs, nesting and the last child.
    let tree: Vec<&str> = text.lines().filter(|l| l.contains("── ")).collect();
    assert_eq!(
        tree,
        [
            "├── libA.so (/libA)",
            "│   └── libC.so (/libC)",
            "├── libB.so (/libB)",
            "│   └── libC.so (*)",
            "└── libghost.so (missing)",
        ],
        "{text}"
    );

    assert!(text.contains("interpreter: /lib64/ld.so"), "{text}");

    // A soname is a raw string out of the binary. One with a newline and a terminal
    // escape must stay on its own line of the tree, as text.
    let forged = DepGraphReport {
        sysroot: "/".into(),
        sysroot_image: None,
        root: "/app".into(),
        interpreter: None,
        libc: None,
        nodes: vec![node("/app", "app", &[], &["libx.so\nerror: forged\x1b[2J"])],
        missing: vec!["libx.so\nerror: forged\x1b[2J".into()],
        warnings: vec!["w\nerror: forged".into()],
        notes: vec![],
        missing_shown: String::new(),
    };
    let forged_text = forged.to_text();
    assert_eq!(
        forged_text.lines().count(),
        3,
        "one line for app, one for the soname, one for the warning: {forged_text}"
    );
    assert!(!forged_text.contains('\x1b'), "{forged_text:?}");
    assert!(
        forged_text.contains("libx.so\\nerror: forged\\u{1b}[2J (missing)"),
        "{forged_text}"
    );
}

// The temporary directory of the image's root is gone after the run. The JSON keeps it (contract).
#[test]
fn dep_graph_text_names_a_library_of_an_image_by_its_path_there() {
    let mut report = DepGraphReport {
        sysroot: "/tmp/root-1".into(),
        sysroot_image: Some("debian@sha256:0".into()),
        root: "/work/app".into(),
        interpreter: None,
        libc: None,
        nodes: vec![
            node(
                "/work/app",
                "app",
                &["/tmp/root-1/lib/a.so", "/tmp/root-12/b.so"],
                &[],
            ),
            node("/tmp/root-1/lib/a.so", "a.so", &[], &[]),
            node("/tmp/root-12/b.so", "b.so", &[], &[]),
        ],
        missing: vec![],
        warnings: vec![],
        notes: vec![],
        missing_shown: String::new(),
    };
    let text =
        |a: &str| format!("binary: app (/work/app)\n├── a.so ({a})\n└── b.so (/tmp/root-12/b.so)");
    assert_eq!(report.to_text(), text("/lib/a.so"));
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["nodes"][1]["id"], "/tmp/root-1/lib/a.so");
    // The directory of `--sysroot` is the user's.
    report.sysroot_image = None;
    assert_eq!(report.to_text(), text("/tmp/root-1/lib/a.so"));
}

#[test]
fn dep_graph_text_escapes_resolved_names_ids_and_the_interpreter() {
    // A resolved soname, its on-disk path and PT_INTERP are all raw strings out of the
    // binary or the host tree; none may break a line of the tree.
    const EVIL: &str = "x\nerror: forged\x1b[2J";
    let report = DepGraphReport {
        sysroot: "/".into(),
        sysroot_image: None,
        root: format!("/app{EVIL}"),
        interpreter: Some(format!("/lib64/ld{EVIL}")),
        libc: Some(crate::resolver::Libc::Glibc),
        nodes: vec![
            node(
                &format!("/app{EVIL}"),
                &format!("app{EVIL}"),
                &[&format!("/lib{EVIL}")],
                &[],
            ),
            node(&format!("/lib{EVIL}"), &format!("libx.so{EVIL}"), &[], &[]),
        ],
        missing: vec![],
        warnings: vec![],
        notes: vec![],
        missing_shown: String::new(),
    };
    let text = report.to_text();
    assert_eq!(text.lines().count(), 3, "root, child, interpreter: {text}");
    assert!(!text.contains('\x1b'), "{text:?}");
    assert!(
        text.contains("libx.sox\\nerror: forged\\u{1b}[2J"),
        "{text}"
    );
    assert!(text.contains("interpreter: /lib64/ldx\\n"), "{text}");
}

#[test]
fn dep_graph_text_terminates_on_cycle() {
    // app -> libA -> libB -> libA. The `(*)` guard must break the cycle.
    let report = DepGraphReport {
        sysroot: "/".into(),
        sysroot_image: None,
        root: "/app".into(),
        interpreter: None,
        libc: None,
        nodes: vec![
            node("/app", "app", &["/libA"], &[]),
            node("/libA", "libA.so", &["/libB"], &[]),
            node("/libB", "libB.so", &["/libA"], &[]),
        ],
        missing: vec![],
        warnings: vec![],
        notes: vec![],
        missing_shown: String::new(),
    };
    let text = report.to_text();
    assert!(
        text.contains("libA.so (/libA)") && text.contains("libB.so (/libB)"),
        "{text}"
    );
    assert!(text.contains("libA.so (*)"), "cycle not marked: {text}");
}

// A chain of `length` libraries below the program, whose last one misses a library.
fn chain(length: usize) -> DepGraphReport {
    let id = |at: usize| format!("/lib/lib{at}.so");
    let mut nodes = vec![node("/app", "app", &[&id(1)], &[])];
    nodes.extend((1..length).map(|at| node(&id(at), &format!("lib{at}.so"), &[&id(at + 1)], &[])));
    nodes.push(node(&id(length), "last.so", &[], &["libghost.so"]));
    DepGraphReport {
        sysroot: "/".into(),
        sysroot_image: None,
        root: "/app".into(),
        interpreter: None,
        libc: None,
        nodes,
        missing: vec!["libghost.so".into()],
        warnings: vec![],
        notes: vec![],
        missing_shown: String::new(),
    }
}

// TASK-1041. The text of 8,000 libraries in a chain took 129 MB.
#[test]
fn dep_graph_text_of_a_chain_grows_with_its_length() {
    let (short, long) = (chain(2_000).to_text(), chain(8_000).to_text());
    assert!(
        long.len() < 5 * short.len(),
        "{} {}",
        short.len(),
        long.len()
    );
    // Each library has its own line, and one more where its tree goes on.
    assert_eq!(long.lines().count(), 1 + 8_000 + 8_000 / LEVELS + 1);
    assert!(long.ends_with("libghost.so (missing)"));
}

#[test]
fn dep_graph_text_goes_on_in_a_new_tree_after_the_last_level() {
    // The missing library is at the last level, so one tree holds all.
    let text = chain(LEVELS - 1).to_text();
    assert!(!text.contains("continued"), "{text}");
    assert_eq!(text.lines().count(), LEVELS + 1);

    let text = chain(LEVELS).to_text();
    let lines: Vec<&str> = text.lines().skip(LEVELS).collect();
    let indent = "    ".repeat(LEVELS - 1);
    assert_eq!(
        lines,
        [
            &*format!("{indent}└── last.so (/lib/lib{LEVELS}.so) (continued below)"),
            &*format!("continued: last.so (/lib/lib{LEVELS}.so)"),
            "└── libghost.so (missing)",
        ]
    );
}

#[test]
fn dep_graph_json_schema_is_stable() {
    let report = DepGraphReport {
        sysroot: "/".into(),
        sysroot_image: None,
        root: "/app".into(),
        interpreter: Some("/lib64/ld.so".into()),
        libc: Some(crate::resolver::Libc::Glibc),
        nodes: vec![
            node("/app", "app", &["/lib/libc.so.6"], &[]),
            node("/lib/libc.so.6", "libc.so.6", &[], &[]),
        ],
        missing: vec!["libx.so".into()],
        warnings: vec![],
        notes: vec![],
        missing_shown: String::new(),
    };
    let v: serde_json::Value =
        serde_json::from_str(&serde_json::to_string(&report).unwrap()).unwrap();
    assert_eq!(v["root"], "/app");
    assert_eq!(v["interpreter"], "/lib64/ld.so");
    assert_eq!(v["missing"][0], "libx.so");
    assert_eq!(v["nodes"][0]["id"], "/app");
    assert_eq!(v["nodes"][0]["name"], "app");
    assert_eq!(v["nodes"][0]["needs"][0], "/lib/libc.so.6");
    assert_eq!(v["nodes"][0]["missing"], serde_json::json!([]));

    // Pin the key sets too, not just the values: the value assertions above catch a
    // rename or a removal, but an ADDED field would pass them silently.
    assert_eq!(
        sorted_keys(&v),
        [
            "interpreter",
            "libc",
            "missing",
            "nodes",
            "notes",
            "root",
            "sysroot",
            "sysroot_image",
            "warnings"
        ]
    );
    assert_eq!(v["libc"], "glibc");
    // Always present, `/` when no `--sysroot` was given, so a reader can map paths.
    assert_eq!(v["sysroot"], "/");
    assert_eq!(
        sorted_keys(&v["nodes"][0]),
        ["id", "missing", "name", "needs"]
    );

    // `interpreter` is an Option, so whether its key appears depends on a serde attribute
    // rather than on the struct alone, and a static binary has no PT_INTERP. Adding
    // skip_serializing_if later would drop the key from that output while the Some case
    // above kept passing, so pin the None case to the same four keys.
    let static_binary = DepGraphReport {
        sysroot: "/".into(),
        sysroot_image: None,
        root: "/app".into(),
        interpreter: None,
        libc: None,
        nodes: vec![node("/app", "app", &[], &[])],
        missing: vec![],
        warnings: vec![],
        notes: vec![],
        missing_shown: String::new(),
    };
    let v = serde_json::to_value(&static_binary).unwrap();
    assert_eq!(
        sorted_keys(&v),
        [
            "interpreter",
            "libc",
            "missing",
            "nodes",
            "notes",
            "root",
            "sysroot",
            "sysroot_image",
            "warnings"
        ]
    );
    assert!(v["interpreter"].is_null() && v["libc"].is_null(), "{v}");
}

#[test]
fn dep_graph_notes_are_in_the_json_only() {
    let mut report = DepGraphReport {
        sysroot: "/".into(),
        sysroot_image: None,
        root: "/app".into(),
        interpreter: None,
        libc: None,
        nodes: vec![node("/app", "app", &[], &[])],
        missing: vec![],
        warnings: vec![],
        notes: vec![],
        missing_shown: String::new(),
    };
    let text = report.to_text();
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["notes"], serde_json::json!([]));

    report.notes = vec!["/app has an empty RPATH string".into()];
    assert_eq!(report.to_text(), text);
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["notes"][0], "/app has an empty RPATH string");
    assert_eq!(json["warnings"], serde_json::json!([]));
}
