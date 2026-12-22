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
        warnings: vec!["not in the JSON".into()],
    };
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(
        sorted_keys(&json),
        [
            "dir",
            "files",
            "layers",
            "privileged_paths",
            "source",
            "stripped_setid"
        ]
    );
    assert_eq!(
        json["privileged_paths"],
        serde_json::json!([{ "path": "/usr/bin/su", "mode": "4755", "uid": 0, "gid": null }])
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
    assert_eq!(shown("/caf\u{e9}".as_bytes(), 0o4755).0, "/caf\u{e9}");
}
