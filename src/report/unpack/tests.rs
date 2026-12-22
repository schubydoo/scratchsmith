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
            mode: "4755".into(),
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
