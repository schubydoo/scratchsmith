use super::*;
use crate::unpack::archive::{read_archive, Layout};
use crate::unpack::fixtures::{blob_path, hex_of, rewrite_in_place, tar_of};
use crate::unpack::json::CONFIG_PARSES;

// The blobs of an archive at `path` that holds `config`.
fn blobs_with(path: &std::path::Path, config: &[u8]) -> Blobs {
    let entries = [
        ("index.json", b"{}".as_slice()),
        (&blob_path(config), config),
    ];
    std::fs::write(path, tar_of(&entries)).unwrap();
    let Layout { blobs, .. } = read_archive(path, tempfile::tempfile().unwrap()).unwrap();
    blobs
}

// TASK-849: a config that was parsed before is still checked where `manifest.json` and the diff IDs
// use it, and a kept list of diff IDs does not replace that check.
#[test]
fn a_config_rewritten_after_it_was_parsed_is_refused_at_its_next_use() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("img.tar");
    let old = br#"{"os":"linux","rootfs":{"diff_ids":["sha256:aa"]}}"#;
    let new = br#"{"os":"linux","rootfs":{"diff_ids":["sha256:bb"]}}"#;
    let digest = hex_of(old);
    let blobs = blobs_with(&path, old);
    let mut configs = Configs::new(&blobs);
    configs.platform(&digest, |_| true).unwrap();
    rewrite_in_place(&path, old, new);
    let changed =
        format!("blob sha256:{digest} changed in the archive after unpack verified it; refusing");
    let err = configs.checked_platform(&digest, |_| true).err().unwrap();
    assert_eq!(err.to_string(), changed);
    let err = configs.diff_ids(&digest).unwrap_err();
    assert_eq!(err.to_string(), changed);
}

// TASK-849: the diff IDs are the same whether they were kept at the first parse or not, for each
// shape of config, and a kept list saves the second parse.
#[test]
fn kept_diff_ids_equal_those_of_a_second_parse() {
    let tmp = tempfile::tempdir().unwrap();
    for (config, ids) in [
        (
            r#"{"rootfs":{"diff_ids":["a","b"]}}"#,
            serde_json::json!(["a", "b"]),
        ),
        (r#"{"rootfs":{"diff_ids":7}}"#, serde_json::json!(7)),
        (r#"{"rootfs":{}}"#, serde_json::Value::Null),
        (r#"{"rootfs":[]}"#, serde_json::Value::Null),
        ("{}", serde_json::Value::Null),
        ("[1]", serde_json::Value::Null),
    ] {
        let digest = hex_of(config);
        let blobs = blobs_with(&tmp.path().join("img.tar"), config.as_bytes());
        for keep in [true, false] {
            let mut configs = Configs::new(&blobs);
            configs.platform(&digest, |_| keep).unwrap();
            let parsed = CONFIG_PARSES.get();
            assert_eq!(configs.diff_ids(&digest).unwrap(), ids, "{config} {keep}");
            let again = usize::from(!keep && config.starts_with('{'));
            assert_eq!(CONFIG_PARSES.get() - parsed, again, "{config} {keep}");
        }
    }
}
