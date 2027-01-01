use super::*;
use crate::display::breaks_a_line;
use crate::report::tests::sorted_keys;

#[test]
fn diff_report_text_and_json() {
    let report = DiffReport {
        added: vec![DiffFile {
            path: "lib/libnew.so.1".into(),
            size: 10,
        }],
        removed: vec![DiffFile {
            path: "lib/libgone.so.1".into(),
            size: 4,
        }],
        changed: vec!["bin/app".into()],
        size_before: 100,
        size_after: 200,
        ..Default::default()
    };
    assert!(report.has_changes());
    let text = report.to_text();
    assert!(text.contains("+ lib/libnew.so.1"), "{text}");
    assert!(text.contains("- lib/libgone.so.1"), "{text}");
    assert!(text.contains("~ bin/app"), "{text}");
    assert!(text.contains("size:") && text.contains("(+"), "{text}");

    let v: serde_json::Value =
        serde_json::from_str(&serde_json::to_string(&report).unwrap()).unwrap();
    assert_eq!(v["added"][0]["path"], "lib/libnew.so.1");
    assert_eq!(v["added"][0]["size"], 10);
    assert_eq!(v["removed"][0]["path"], "lib/libgone.so.1");
    assert_eq!(v["changed"][0], "bin/app");
    assert_eq!(v["size_before"], 100);
    assert_eq!(v["size_after"], 200);
}

#[test]
fn diff_report_no_changes_text() {
    let report = DiffReport {
        added: vec![],
        removed: vec![],
        changed: vec![],
        size_before: 5,
        size_after: 5,
        ..Default::default()
    };
    assert!(!report.has_changes());
    assert!(report.to_text().contains("no changes"));
}

#[test]
fn diff_report_text_escapes_crafted_file_names() {
    // A path is an on-disk name, and after `unpack` of an image someone else built, its
    // tar headers chose it. One with a newline, a carriage return, a terminal escape, a
    // line separator or a bidi isolate must stay on its own line of the report, as text.
    let forged = "lib/x\nerror: forged\r\x1b[2J\u{2028}\u{2067}y";
    let report = DiffReport {
        added: vec![DiffFile {
            path: forged.into(),
            size: 10,
        }],
        removed: vec![DiffFile {
            path: forged.into(),
            size: 4,
        }],
        changed: vec![forged.into()],
        special_files: vec![DiffSpecial {
            path: forged.into(),
            before: None,
            after: Some(SpecialFile {
                kind: SpecialKind::Fifo,
                device: None,
            }),
        }],
        size_before: 4,
        size_after: 10,
        ..Default::default()
    };
    let text = report.to_text();
    assert!(
        text.lines().all(|l| !l.chars().any(breaks_a_line)),
        "{text:?}"
    );
    let shown = "lib/x\\nerror: forged\\r\\u{1b}[2J\\u{2028}\\u{2067}y";
    assert_eq!(
        text,
        format!("+ {shown} (10 B)\n- {shown} (4 B)\n~ {shown}\n+ {shown} (FIFO)\nsize: 4 B -> 10 B (+6 B)")
    );

    // The JSON keeps the real name: serde escapes it, and a consumer needs the bytes.
    let v = serde_json::to_value(&report).unwrap();
    assert_eq!(v["added"][0]["path"], forged);
    assert_eq!(v["removed"][0]["path"], forged);
    assert_eq!(v["changed"][0], forged);
}

#[test]
fn an_escaped_name_reads_as_a_raw_one_the_tree_could_hold() {
    // Escaping only what breaks a line leaves one collision: a real newline reads `\n`,
    // and so does a name holding a backslash and an `n`, printed as it is. Accepted, not
    // marked: the escaped text is itself a name the hostile tree could have used, so it
    // prints no line the tree could not already print, and a visual collision is there
    // anyway (a zero-width space). The JSON keeps the two apart.
    let hostile = "lib/a\nb";
    let honest = "lib/a\\nb";
    let report = |path: &str| DiffReport {
        added: vec![DiffFile {
            path: path.into(),
            size: 1,
        }],
        removed: vec![],
        changed: vec![],
        size_before: 0,
        size_after: 1,
        ..Default::default()
    };
    assert_eq!(report(hostile).to_text(), report(honest).to_text());
    let shown = crate::display::escape_if_line_breaking(hostile);
    assert_eq!(report(&shown).to_text(), report(hostile).to_text());

    let json = |path| serde_json::to_value(report(path)).unwrap();
    assert_eq!(json(hostile)["added"][0]["path"], hostile);
    assert_eq!(json(honest)["added"][0]["path"], honest);
}

#[test]
fn diff_report_schema_is_stable() {
    // The `diff --format json` output is a SemVer-covered contract (v1.2): CI gates on it
    // alongside `--exit-code`. Pin the top-level key set and the `added[]`/`removed[]`
    // sub-schema, so an added, removed, or renamed field is caught here, never silent drift.
    let report = DiffReport {
        added: vec![DiffFile {
            path: "lib/libnew.so.1".into(),
            size: 10,
        }],
        removed: vec![DiffFile {
            path: "lib/libgone.so.1".into(),
            size: 4,
        }],
        changed: vec!["bin/app".into()],
        size_before: 100,
        size_after: 200,
        ..Default::default()
    };
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(
        sorted_keys(&json),
        [
            "added",
            "changed",
            "dirs_added",
            "dirs_removed",
            "escaped_paths",
            "mode_changed",
            "removed",
            "size_after",
            "size_before",
            "special_files"
        ]
    );
    assert_eq!(sorted_keys(&json["added"][0]), ["path", "size"]);
    assert_eq!(sorted_keys(&json["removed"][0]), ["path", "size"]);
    let with_mode = DiffReport {
        mode_changed: vec![DiffMode {
            path: "bin/app".into(),
            before: "0755".into(),
            after: "0644".into(),
        }],
        ..Default::default()
    };
    let json = serde_json::to_value(&with_mode).unwrap();
    assert_eq!(
        sorted_keys(&json["mode_changed"][0]),
        ["after", "before", "path"]
    );
    let with_escaped = DiffReport {
        escaped_paths: vec![EscapedPath {
            field: DiffList::ModeChanged,
            index: 0,
        }],
        ..Default::default()
    };
    let json = serde_json::to_value(&with_escaped).unwrap();
    let entry = serde_json::json!({"field": "mode_changed", "index": 0});
    assert_eq!(json["escaped_paths"], serde_json::json!([entry]));
}

#[test]
fn diff_report_text_shows_modes_and_empty_directories() {
    let report = DiffReport {
        mode_changed: vec![DiffMode {
            path: "bin/app".into(),
            before: "0755".into(),
            after: "0644".into(),
        }],
        dirs_added: vec!["tmp".into()],
        dirs_removed: vec!["var/old".into()],
        ..Default::default()
    };
    assert!(report.has_changes());
    assert_eq!(
        report.to_text(),
        "~ bin/app (mode 0755 -> 0644)\n+ tmp/ (empty directory)\n- var/old/ (empty directory)\nsize: 0 B -> 0 B (+0 B)"
    );
}

#[test]
fn a_special_file_has_a_kind_and_a_device_number() {
    let file = |kind, device: Option<&str>| {
        let device = device.map(String::from);
        Some(SpecialFile { kind, device })
    };
    let report = DiffReport {
        special_files: vec![
            DiffSpecial {
                path: "dev/sda".into(),
                before: file(SpecialKind::BlockDevice, Some("8:0")),
                after: file(SpecialKind::CharacterDevice, Some("1:3")),
            },
            DiffSpecial {
                path: "run/s".into(),
                before: file(SpecialKind::Socket, None),
                after: None,
            },
        ],
        ..Default::default()
    };
    assert_eq!(
        report.to_text(),
        "~ dev/sda (block device 8:0 -> character device 1:3)\n- run/s (socket)\nsize: 0 B -> 0 B (+0 B)"
    );
    assert_eq!(
        serde_json::to_value(&report).unwrap()["special_files"],
        serde_json::json!([
            {
                "path": "dev/sda",
                "before": {"kind": "block_device", "device": "8:0"},
                "after": {"kind": "character_device", "device": "1:3"},
            },
            {"path": "run/s", "before": {"kind": "socket", "device": null}, "after": null},
        ])
    );
}

#[test]
fn the_size_delta_keeps_its_sign_past_i64_max() {
    // A sparse file claims up to 8 EiB on tmpfs or XFS, so two of them pass `i64::MAX`.
    let report = |size_before, size_after| DiffReport {
        size_before,
        size_after,
        ..Default::default()
    };
    let huge = 10_000_000_000_000_000_000;
    let grown = report(0, huge).to_text();
    assert!(grown.ends_with("(+10000000000.0 GB)"), "{grown}");
    let shrunk = report(huge, 0).to_text();
    assert!(shrunk.ends_with("(-10000000000.0 GB)"), "{shrunk}");
}
