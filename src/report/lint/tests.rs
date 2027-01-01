use super::*;
use crate::report::tests::sorted_keys;

#[test]
fn lint_report_schema_is_stable() {
    // `lint --format json` is a contract (v2.1): pin the top-level and `hardening` key
    // sets, so an added, removed or renamed field is caught here.
    let report = LintReport {
        binary: "./app".into(),
        hardening: crate::lint::Hardening {
            pie: true,
            relro: crate::lint::Relro::Full,
            nx: true,
            canary: true,
            fortify: false,
        },
        fail_on: vec!["no-fortify".into()],
        violations: vec!["no-fortify".into()],
        libc: Some(crate::resolver::Libc::Glibc),
        canary_detectable: true,
        fortify_detectable: true,
    };
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(
        sorted_keys(&json),
        [
            "binary",
            "canary_detectable",
            "fail_on",
            "fortify_detectable",
            "hardening",
            "libc",
            "violations"
        ]
    );
    assert_eq!(json["libc"], "glibc");
    assert_eq!(
        sorted_keys(&json["hardening"]),
        ["canary", "fortify", "nx", "pie", "relro"]
    );
    assert_eq!(json["hardening"]["relro"], "full");
}
