use super::*;
use crate::report::tests::sorted_keys;

#[test]
fn unpack_report_schema_is_stable() {
    // The `unpack --format json` output is a SemVer-covered contract (v1.2). Pin the exact
    // key set so an auditor scripting against an image it did not build cannot break on a
    // silent rename.
    let report = UnpackReport {
        source: "app.tar".into(),
        dir: "/tmp/rootfs".into(),
        layers: 2,
        files: 17,
        stripped_setid: vec!["/usr/bin/su".into()],
        privileged_paths: vec![PrivilegedPath {
            path: "/usr/bin/su".into(),
            mode: 0o4755,
            uid: Some(0),
            gid: None,
        }],
        file_capabilities: vec![FileCapabilities {
            path: "/usr/bin/ping".into(),
            permitted: 1 << 13 | 1 << 7 | 1 << 40 | 1 << 41 | 1 << 63,
            inheritable: 0,
            effective: true,
            root_id: None,
        }],
        file_capabilities_complete: true,
        whiteouts_ambiguous: false,
        warnings: vec!["not in the JSON".into()],
    };
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(
        sorted_keys(&json),
        [
            "dir",
            "file_capabilities",
            "file_capabilities_complete",
            "files",
            "layers",
            "privileged_paths",
            "source",
            "stripped_setid",
            "whiteouts_ambiguous"
        ]
    );
    assert_eq!(
        json["privileged_paths"],
        serde_json::json!([{ "path": "/usr/bin/su", "mode": "4755", "uid": 0, "gid": null }])
    );
    let names = [
        "cap_setuid",
        "cap_net_raw",
        "cap_checkpoint_restore",
        "cap_41",
        "cap_63",
    ];
    assert_eq!(
        json["file_capabilities"],
        serde_json::json!([{
            "path": "/usr/bin/ping",
            "permitted": names,
            "inheritable": [],
            "effective": true,
            "root_id": null,
        }])
    );
}

// A directory or a link counts too, so the text does not say files.
#[test]
fn the_text_counts_entries() {
    let text = |files| {
        let report = UnpackReport {
            source: "app.tar".into(),
            dir: "rootfs".into(),
            layers: 1,
            files,
            stripped_setid: vec![],
            privileged_paths: vec![],
            file_capabilities: vec![],
            file_capabilities_complete: true,
            whiteouts_ambiguous: false,
            warnings: vec![],
        };
        report.to_text()
    };
    assert_eq!(
        text(1),
        "unpacked 1 layer (1 entry) from app.tar into rootfs"
    );
    assert_eq!(
        text(3),
        "unpacked 1 layer (3 entries) from app.tar into rootfs"
    );
}

#[test]
fn a_privileged_path_reads_differently_from_every_other_name() {
    use std::os::unix::ffi::OsStrExt;
    let shown = |name: &[u8], mode| {
        let path = PrivilegedPath {
            path: std::ffi::OsStr::from_bytes(name).into(),
            mode,
            uid: None,
            gid: None,
        };
        let json = serde_json::to_value(&path).unwrap();
        let text = |key: &str| json[key].as_str().unwrap().to_owned();
        (text("path"), text("mode"), path.warning())
    };
    // A literal backslash is no byte that is not UTF-8.
    assert_eq!(shown(br"/a\xfe", 0o4755).0, r"/a\\xfe");
    let (path, mode, warning) = shown(b"/a\xfe", 0o2011);
    assert_eq!((path.as_str(), mode.as_str()), (r"/a\xfe", "2011"));
    assert!(warning.contains("\"/a\u{fffd}\" (mode 2011,"), "{warning}");
    assert_eq!(shown("/\u{e9}".as_bytes(), 0o4755).0, "/\u{e9}");
}

#[test]
fn file_capabilities_show_an_escaped_path() {
    use std::os::unix::ffi::OsStrExt;
    let shown = |name: &[u8], root_id| {
        let file = FileCapabilities {
            path: std::ffi::OsStr::from_bytes(name).into(),
            permitted: 1 << 13 | 1 << 41,
            inheritable: 0,
            effective: false,
            root_id,
        };
        let json = serde_json::to_value(&file).unwrap();
        (json["path"].as_str().unwrap().to_owned(), file.warning())
    };
    assert_eq!(shown(br"/a\xfe", None).0, r"/a\\xfe");
    assert_eq!(shown(b"/a\xfe", None).0, r"/a\xfe");
    assert_eq!(
        shown(b"/a\nerror: forged", Some(1000)).1,
        "did not set the file capabilities of \"/a\\nerror: forged\" (permitted cap_net_raw cap_41, \
         inheritable none, effective no, root ID 1000)"
    );
}
