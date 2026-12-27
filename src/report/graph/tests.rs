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

#[test]
fn dep_graph_text_escapes_resolved_names_ids_and_the_interpreter() {
    // A resolved soname, its on-disk path and PT_INTERP are all raw strings out of the
    // binary or the host tree; none may break a line of the tree.
    const EVIL: &str = "x\nerror: forged\x1b[2J";
    let report = DepGraphReport {
        sysroot: "/".into(),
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

#[test]
fn dep_graph_json_schema_is_stable() {
    let report = DepGraphReport {
        sysroot: "/".into(),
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
            "warnings"
        ]
    );
    assert!(v["interpreter"].is_null() && v["libc"].is_null(), "{v}");
}

#[test]
fn dep_graph_notes_are_in_the_json_only() {
    let mut report = DepGraphReport {
        sysroot: "/".into(),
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
