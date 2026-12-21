use super::*;
use crate::image::hex;
use crate::unpack::fixtures::{
    archive_of, assert_escaped, file_and_hard_link, gzip_of, oci_archive, one_layer_archive,
    rewrite_in_place, tar_of, EVIL, GZIP_LAYER, TAR,
};
use sha2::{Digest, Sha256};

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
        let digest = hex(Sha256::digest(&old));
        BETWEEN_PASSES.set(Some(Box::new(move |archive: &Path| {
            rewrite_in_place(archive, &old, &new)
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
    let digest = hex(Sha256::digest(&layer));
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
    let manifest = serde_json::to_vec(&serde_json::json!({
        "layers": [{
            "mediaType": EVIL,
            "digest": format!("sha256:{}", hex(Sha256::digest(&layer))),
        }],
    }))
    .unwrap();
    let manifest_digest = format!("sha256:{}", hex(Sha256::digest(&manifest)));
    // An unsupported media type, a digest naming no blob, a digest that is not sha256.
    for digest in [manifest_digest, format!("sha256:{EVIL}"), EVIL.to_string()] {
        let index = serde_json::json!({ "manifests": [{ "digest": digest }] });
        let archive = oci_archive(tmp.path(), &index, &[&manifest, &layer]);
        assert_escaped(&run(&archive, &tmp.path().join("out")).unwrap_err());
    }
}

#[test]
fn an_index_of_several_manifests_warns_and_names_the_one_applied() {
    // TASK-240. Only the first manifest is applied, so say which.
    let tmp = tempfile::tempdir().unwrap();
    let layer = tar_of(&[("a", b"x")]);
    let manifest = serde_json::to_vec(&serde_json::json!({
        "layers": [{
            "mediaType": TAR,
            "digest": format!("sha256:{}", hex(Sha256::digest(&layer))),
        }],
    }))
    .unwrap();
    let digest = hex(Sha256::digest(&manifest));
    let index = serde_json::json!({ "manifests": [
        { "digest": format!("sha256:{digest}"),
          "platform": { "os": "linux", "architecture": "arm64", "variant": "v8" } },
        { "digest": format!("sha256:{digest}"),
          "platform": { "os": "linux", "architecture": "amd64" } },
    ]});
    let archive = oci_archive(tmp.path(), &index, &[&manifest, &layer]);
    let report = run(&archive, &tmp.path().join("out")).unwrap();
    let [warning] = &report.warnings[..] else {
        panic!("one warning: {:?}", report.warnings);
    };
    assert_eq!(
        warning,
        &format!(
            "the archive's index lists 2 manifests; unpack applied only the first, \
             sha256:{digest} for \"linux/arm64/v8\""
        )
    );

    // One manifest, as `pack --oci-archive` writes: no warning. No platform: no `for`.
    let one = serde_json::json!({ "manifests": [{ "digest": format!("sha256:{digest}") }] });
    let archive = oci_archive(tmp.path(), &one, &[&manifest, &layer]);
    assert!(run(&archive, &tmp.path().join("one"))
        .unwrap()
        .warnings
        .is_empty());
    assert_eq!(platform_of(&one["manifests"][0]), "");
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
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": format!("sha256:{}", hex(Sha256::digest(&layer))),
        }],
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
    let layer = file_and_hard_link();
    let manifest = serde_json::json!({
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": format!("sha256:{}", hex(Sha256::digest(&layer))),
        }],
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
    let layer = serde_json::json!({
        "mediaType": media,
        "digest": format!("sha256:{}", hex(Sha256::digest(blob))),
    });
    let manifest = serde_json::json!({ "layers": vec![layer; times] });
    archive_of(dir, &manifest, &[blob])
}

#[test]
fn one_gzip_layer_listed_many_times_stops_at_the_total_budget() {
    // TASK-237. Each listing of the same gzip layer inflates again, so the total, not the
    // layer cap, bounds it. 100 KiB of zeros compresses to about 100 bytes.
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
        let mut h = tar::Header::new_gnu();
        h.as_old_mut().name[..magic.len()].copy_from_slice(magic);
        h.as_old_mut().name[magic.len()] = b'a';
        h.set_size(1);
        h.set_mode(0o644);
        h.set_cksum();
        let mut ar = tar::Builder::new(Vec::new());
        ar.append(&h, &b"x"[..]).unwrap();
        let blob = ar.into_inner().unwrap();
        let archive =
            one_layer_archive(tmp.path(), "application/vnd.oci.image.layer.v1.tar", &blob);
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
    for (media, blob) in [
        ("application/vnd.oci.image.layer.v1.tar", tar.clone()),
        (GZIP_LAYER, gzip_of(&tar)),
    ] {
        let archive = one_layer_archive(tmp.path(), media, &blob);
        run(&archive, &tmp.path().join(format!("ok-{}", blob.len()))).unwrap();
    }
}
