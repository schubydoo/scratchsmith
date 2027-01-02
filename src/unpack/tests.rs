use super::*;
use crate::unpack::fixtures::{
    archive_of, assert_escaped, config_of, digest_of, gzip_of, hex_of, layer_descriptor,
    oci_archive, one_layer_archive, piped, raw_name, rewrite_in_place, tar_entries, tar_of,
    tar_raw, EVIL, GZIP_LAYER, TAR,
};
use std::path::PathBuf;

// TASK-571: a gzip or uncompressed layer rewritten between the passes is refused before
// anything of it is applied.
#[test]
fn a_layer_rewritten_between_the_passes_is_refused() {
    // Stored deflate blocks, so two inputs of one length give gzip blobs of one length.
    let stored_gzip = |data: &[u8]| {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::none());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    };
    let (honest, forged) = (tar_of(&[("a", b"honest")]), tar_of(&[("a", b"forged")]));
    for (media, old, new) in [
        (TAR, honest.clone(), forged.clone()),
        (GZIP_LAYER, stored_gzip(&honest), stored_gzip(&forged)),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let archive = one_layer_archive(tmp.path(), media, &old);
        let digest = hex_of(&old);
        BETWEEN_PASSES.set(Some(Box::new(move |archive: &Path| {
            rewrite_in_place(archive, &old, &new);
        })));
        let dest = tmp.path().join("out");
        let err = format!("{:#}", run(&archive, &dest).unwrap_err());
        assert_eq!(
            err,
            format!(
                "blob sha256:{digest} changed in the archive after unpack verified it; refusing"
            ),
            "{media}"
        );
        assert!(!dest.join("a").exists(), "{media}");
    }
}

// TASK-571: an archive file cut short between the passes is named in the refusal.
#[test]
fn an_archive_cut_short_between_the_passes_is_named() {
    let tmp = tempfile::tempdir().unwrap();
    let layer = tar_of(&[("a", b"x")]);
    let archive = one_layer_archive(tmp.path(), TAR, &layer);
    let digest = hex_of(&layer);
    BETWEEN_PASSES.set(Some(Box::new(move |archive: &Path| {
        let bytes = std::fs::read(archive).unwrap();
        let at = bytes.windows(layer.len()).position(|w| w == layer).unwrap();
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(archive)
            .unwrap();
        file.set_len((at + 10) as u64).unwrap();
    })));
    let dest = tmp.path().join("out");
    let err = format!("{:#}", run(&archive, &dest).unwrap_err());
    assert_eq!(
        err,
        format!("reading a layer: the OCI archive ends before the end of blob sha256:{digest}; refusing")
    );
    assert!(!dest.join("a").exists());
}

#[test]
fn run_errors_escape_media_types_and_digests() {
    let tmp = tempfile::tempdir().unwrap();
    let layer = tar_of(&[("a", b"x")]);
    let config = config_of(serde_json::json!({}), &[&layer]);
    let manifest = serde_json::to_vec(&serde_json::json!({
        "config": { "digest": digest_of(&config) },
        "layers": [layer_descriptor(EVIL, &layer)],
    }))
    .unwrap();
    let manifest_digest = digest_of(&manifest);
    // An unsupported media type, a digest naming no blob, a digest that is not sha256.
    for digest in [manifest_digest, format!("sha256:{EVIL}"), EVIL.to_string()] {
        let index = serde_json::json!({ "manifests": [{ "digest": digest }] });
        let archive = oci_archive(tmp.path(), &index, &[&manifest, &config, &layer]);
        assert_escaped(&run(&archive, &tmp.path().join("out")).unwrap_err());
    }
}

#[test]
fn run_refuses_an_index_and_a_manifest_without_layers() {
    // One directory each: `oci_archive` always writes `img.tar`.
    let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let index = archive_of(a.path(), &serde_json::json!({ "manifests": [] }), &[]);
    let bare = archive_of(b.path(), &serde_json::json!({ "config": {} }), &[]);
    assert_ne!(
        std::fs::read(&index).unwrap(),
        std::fs::read(&bare).unwrap()
    );

    let err = run(&index, &a.path().join("out")).unwrap_err();
    assert!(
        format!("{err:#}").contains("multi-arch image index"),
        "{err:#}"
    );
    let err = run(&bare, &b.path().join("out")).unwrap_err();
    assert!(format!("{err:#}").contains("has no layers"), "{err:#}");
}

#[test]
fn run_applies_an_uncompressed_layer() {
    let tmp = tempfile::tempdir().unwrap();
    let layer = tar_of(&[("a", b"x")]);
    let manifest = serde_json::json!({
        "layers": [layer_descriptor(TAR, &layer)],
    });
    let archive = archive_of(tmp.path(), &manifest, &[&layer]);
    let dest = tmp.path().join("out");
    let report = run(&archive, &dest).unwrap();
    assert_eq!((report.layers, report.files), (1, 1));
    assert_eq!(std::fs::read(dest.join("a")).unwrap(), b"x");
}

#[test]
fn run_twice_into_one_directory_succeeds() {
    let tmp = tempfile::tempdir().unwrap();
    let layer = tar_entries(&[
        ("a", None, 0o644, "x"),
        ("b", Some(tar::EntryType::Link), 0o644, "a"),
    ]);
    let manifest = serde_json::json!({
        "layers": [layer_descriptor(TAR, &layer)],
    });
    let archive = archive_of(tmp.path(), &manifest, &[&layer]);
    let dest = tmp.path().join("out");
    run(&archive, &dest).unwrap();
    assert_eq!(run(&archive, &dest).unwrap().files, 2);
}

// TASK-570: a missing archive is named as such, even where no spool file can be made.
#[test]
fn a_missing_archive_is_named_before_the_spool_is_made() {
    let tmp = tempfile::tempdir().unwrap();
    // proc takes no file, not even from root.
    let dest = Path::new("/proc/no-such-dir-570/out");
    let err = format!("{:#}", run(&tmp.path().join("nope.tar"), dest).unwrap_err());
    assert!(err.contains("opening") && err.contains("nope.tar"), "{err}");
}

// An archive whose manifest lists the one blob `times` times, as layers of `media`.
fn archive_listing_one_layer(dir: &Path, media: &str, blob: &[u8], times: usize) -> PathBuf {
    let layer = layer_descriptor(media, blob);
    let manifest = serde_json::json!({ "layers": vec![layer; times] });
    archive_of(dir, &manifest, &[blob])
}

#[test]
fn one_gzip_layer_listed_many_times_stops_at_the_total_budget() {
    // TASK-237. Each listing of the same gzip layer inflates again, so the total
    // bounds it. 100 KiB of zeros compresses to about 100 bytes.
    let tmp = tempfile::tempdir().unwrap();
    let tar = tar_of(&[("z", &vec![0u8; 100 * 1024])]);
    let len = tar.len() as u64;
    let blob = gzip_of(&tar);
    assert!(blob.len() * 50 < tar.len(), "{} bytes", blob.len());
    let archive = archive_listing_one_layer(tmp.path(), GZIP_LAYER, &blob, 4);

    // Room for exactly three listings: each one is counted again.
    let err = run_within(&archive, &tmp.path().join("out"), None, 3 * len).unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains(&format!("decompress past {} bytes", 3 * len)) && msg.contains("in all"),
        "{msg}"
    );
    // With room for all four, it unpacks.
    let report = run_within(&archive, &tmp.path().join("ok"), None, 4 * len).unwrap();
    assert_eq!((report.layers, report.files), (4, 4));
}

// TASK-930: one layer may take the whole total, and not a byte more.
#[test]
fn one_layer_may_take_the_whole_total() {
    let tar = tar_of(&[("z", &vec![0u8; 100 * 1024])]);
    let len = tar.len() as u64;
    for (media, blob) in [(GZIP_LAYER, gzip_of(&tar)), (TAR, tar)] {
        let tmp = tempfile::tempdir().unwrap();
        let archive = one_layer_archive(tmp.path(), media, &blob);
        let out = tmp.path().join("out");
        let err = run_within(&archive, &out, None, len - 1).unwrap_err();
        let want = format!("the image's layers decompress past {} bytes", len - 1);
        assert!(err.to_string().starts_with(&want), "{media}: {err:#}");
        assert!(!out.join("z").exists(), "{media}: refused before it writes");
        let report = run_within(&archive, &out, None, len).unwrap();
        assert_eq!((report.layers, report.files), (1, 1), "{media}");
    }
}

// TASK-1203: the error of `unpack` names the flag. That of a pull does not, because `pack` has a
// `--max-size` of another meaning.
#[test]
fn only_an_error_of_unpack_names_the_flag() {
    let tmp = tempfile::tempdir().unwrap();
    let layer = tar_of(&[("a", b"x")]);
    let archive = one_layer_archive(tmp.path(), TAR, &layer);
    let (bytes, out) = (layer.len() as u64 - 1, tmp.path().join("out"));
    let unpack = run_within(&archive, &out, None, bytes);
    let pull = open_to_owner_within(&archive, &out, bytes);
    for (result, end) in [
        (
            unpack,
            "bomb). If you trust the archive, set a higher --max-size",
        ),
        (pull, "bomb)"),
    ] {
        let err = result.unwrap_err();
        assert!(err.to_string().ends_with(end), "{err:#}");
    }
}

// TASK-1203: a value that `parse_size` saturates overflows in no limit, from a file or a pipe.
#[test]
fn the_largest_max_size_unpacks() {
    let layer = tar_of(&[("a", b"x")]);
    for blob in [gzip_of(&layer), layer] {
        let tmp = tempfile::tempdir().unwrap();
        let media = if blob.starts_with(&[0x1f]) {
            GZIP_LAYER
        } else {
            TAR
        };
        let archive = one_layer_archive(tmp.path(), media, &blob);
        let pipe = piped(tmp.path(), std::fs::read(&archive).unwrap());
        for (from, out) in [(&archive, "file"), (&pipe, "pipe")] {
            let report = run_within(from, &tmp.path().join(out), None, u64::MAX).unwrap();
            assert_eq!(report.files, 1, "{media} {out}");
        }
    }
}

// TASK-1203: a blob and a pipe are held to `--max-size` too, before anything is written.
#[test]
fn a_blob_and_a_pipe_follow_the_max_size() {
    let tmp = tempfile::tempdir().unwrap();
    let layer = tar_of(&[("a", &vec![0u8; 17 << 20])]);
    let archive = one_layer_archive(tmp.path(), TAR, &layer);
    let out = tmp.path().join("out");
    let digest = hex_of(&layer);
    let advice = "If you trust the archive, set a higher --max-size";
    let err = run_within(&archive, &out, None, 1 << 10).unwrap_err();
    assert_eq!(
        err.to_string(),
        format!(
            "OCI archive entry \"blobs/sha256/{digest}\" is larger than 16778240 bytes (16385 KiB); \
             refusing. {advice}"
        )
    );
    let bytes = std::fs::read(&archive).unwrap();
    let len = bytes.len() as u64;
    let pipe = piped(tmp.path(), bytes);
    let err = format!("{:#}", run_within(&pipe, &out, None, 17 << 20).unwrap_err());
    assert!(
        err.contains(&format!(
            "the piped OCI archive runs past 17825792 bytes (17 MiB); refusing. {advice}"
        )),
        "{err}"
    );
    assert!(!out.exists(), "refused before it writes");
    std::fs::remove_file(&pipe).unwrap();
    let pipe = piped(tmp.path(), std::fs::read(&archive).unwrap());
    assert_eq!(run_within(&pipe, &out, None, len).unwrap().files, 1);
}

#[test]
fn an_uncompressed_layer_counts_toward_the_total_budget() {
    let tmp = tempfile::tempdir().unwrap();
    let tar = tar_of(&[("a", b"x")]);
    let len = tar.len() as u64;
    let archive = archive_listing_one_layer(tmp.path(), TAR, &tar, 2);
    let err = run_within(&archive, &tmp.path().join("out"), None, 2 * len - 1).unwrap_err();
    assert!(format!("{err:#}").contains("in all"), "{err:#}");
    assert_eq!(
        run_within(&archive, &tmp.path().join("ok"), None, 2 * len)
            .unwrap()
            .layers,
        2
    );
}

// TASK-362 (F66): a gzip blob of empty members inflates to nothing, yet unpack reads all
// of it again for each listing. Each listing costs at least its stored length.
#[test]
fn a_gzip_layer_that_inflates_to_nothing_still_counts_its_stored_bytes() {
    let tmp = tempfile::tempdir().unwrap();
    let blob = gzip_of(b"").repeat(500);
    let len = blob.len() as u64;
    let archive = archive_listing_one_layer(tmp.path(), GZIP_LAYER, &blob, 4);
    let err = run_within(&archive, &tmp.path().join("out"), None, 4 * len - 1).unwrap_err();
    assert!(format!("{err:#}").contains("in all"), "{err:#}");
    let report = run_within(&archive, &tmp.path().join("ok"), None, 4 * len).unwrap();
    assert_eq!((report.layers, report.files), (4, 0));
}

// TASK-362 (F66): no runtime stacks more than about 500 layers.
#[test]
fn a_manifest_with_more_layers_than_a_runtime_stacks_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let tar = tar_of(&[("a", b"x")]);
    let archive = archive_listing_one_layer(tmp.path(), TAR, &tar, MAX_LAYERS + 1);
    let err = run(&archive, &tmp.path().join("out")).unwrap_err();
    assert!(
        format!("{err:#}").contains("lists 501 layers, over the limit of 500"),
        "{err:#}"
    );
    assert!(!tmp.path().join("out").exists(), "refused before it writes");
    let archive = archive_listing_one_layer(tmp.path(), TAR, &tar, MAX_LAYERS);
    assert_eq!(
        run(&archive, &tmp.path().join("ok")).unwrap().layers,
        MAX_LAYERS
    );
}

// TASK-326 (F42): Docker and containerd pick the decompression from a layer's bytes.
#[test]
fn a_layer_whose_bytes_read_as_compressed_data_another_way_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    // An uncompressed layer whose first entry's name starts with each magic: tar reads the
    // entry, a runtime decompresses the blob.
    for magic in [
        &[0x1f, 0x8b, 0x08][..],
        &[0x28, 0xb5, 0x2f, 0xfd],
        &[0x5a, 0x2a, 0x4d, 0x18],
        b"BZh",
        &[0xfd, b'7', b'z', b'X', b'Z', 0x00],
    ] {
        let blob = tar_raw(vec![raw_name(&[magic, b"a"].concat(), b"x")]);
        let archive = one_layer_archive(tmp.path(), TAR, &blob);
        let err = run(&archive, &tmp.path().join("out")).unwrap_err();
        assert!(
            format!("{err:#}").contains("bytes start as"),
            "{magic:?}: {err:#}"
        );
    }
    // Declared gzip, but zstd bytes.
    let archive = one_layer_archive(tmp.path(), GZIP_LAYER, &[0x28, 0xb5, 0x2f, 0xfd, 0]);
    let err = run(&archive, &tmp.path().join("out")).unwrap_err();
    assert!(format!("{err:#}").contains("start as zstd"), "{err:#}");
    // A plain tar and a gzip layer still unpack.
    let tar = tar_of(&[("a", b"x")]);
    for (media, blob) in [(TAR, tar.clone()), (GZIP_LAYER, gzip_of(&tar))] {
        let archive = one_layer_archive(tmp.path(), media, &blob);
        run(&archive, &tmp.path().join(format!("ok-{}", blob.len()))).unwrap();
    }
}

// TASK-489: a layer over what is left is refused as that, before its media type is read.
#[test]
fn a_stored_layer_over_the_total_is_refused_before_its_media_type() {
    let tmp = tempfile::tempdir().unwrap();
    let layer = tar_of(&[("a", b"x")]);
    let archive = one_layer_archive(tmp.path(), "text/plain", &layer);
    let out = tmp.path().join("out");
    let len = layer.len() as u64;
    let err = run_within(&archive, &out, None, len - 1).unwrap_err();
    assert!(err.to_string().contains("decompress past"), "{err:#}");
    let err = run_within(&archive, &out, None, len).unwrap_err();
    assert!(
        err.to_string().contains("unsupported layer media type"),
        "{err:#}"
    );
}
