use super::*;
use crate::unpack::fixtures::{
    assert_escaped, blob_path, config_of, digest_of, hex_of, layer_descriptor, loads, oci_archive,
    padded, tar_of, test_image, test_image_with, TestImage, EVIL, TAR,
};
use crate::unpack::json::CONFIG_PARSES;
use crate::unpack::limits::MAX_JSON_BYTES;
use crate::unpack::{run, run_for};
use std::path::{Path, PathBuf};

// TASK-427: a manifest.json name under blobs/sha256/ with no digest, or with a `/` in it,
// is not a blob.
#[test]
fn a_manifest_json_name_with_no_digest_or_a_slash_is_not_a_blob() {
    let tmp = tempfile::tempdir().unwrap();
    let image = test_image("amd64", "shown");
    for (i, config) in ["blobs/sha256/", "blobs/sha256/a/b"]
        .into_iter()
        .enumerate()
    {
        let mut loaded = loads(&image);
        loaded["Config"] = serde_json::json!(config);
        let archive = docker_save(tmp.path(), &[&image], &serde_json::json!([loaded]), &[]);
        let err = run(&archive, &tmp.path().join(format!("out{i}"))).unwrap_err();
        assert!(
            format!("{err:#}").contains("which is not a blob in the archive"),
            "{config}: {err:#}"
        );
    }
}

#[test]
fn first_few_lists_sixteen_then_counts_the_rest() {
    let few = |n: usize| first_few((0..n).map(|i| i.to_string()));
    assert_eq!(few(0), "");
    assert_eq!(few(2), "0, 1");
    assert_eq!(few(16).split(", ").count(), 16);
    let many = few(20);
    assert!(many.ends_with("14, 15 and 4 more"), "{many}");
}

// TASK-248: three images, one file each, so the file shows which one unpacked. amd64 names
// its platform on the descriptor, arm64/v8 only in its config (as `pack --oci-archive` wrote
// up to 2.3.0), and arm/v7 sits one level down in an image index (as skopeo writes).
fn multi_platform_archive(dir: &Path) -> PathBuf {
    let mut blobs: Vec<Vec<u8>> = Vec::new();
    let image = |name: &str, config: serde_json::Value| -> (String, Vec<Vec<u8>>) {
        let layer = tar_of(&[(name, name.as_bytes())]);
        let config = config_of(config, &[&layer]);
        let manifest = serde_json::to_vec(&serde_json::json!({
            "config": { "digest": digest_of(&config) },
            "layers": [layer_descriptor(TAR, &layer)],
        }))
        .unwrap();
        let digest = digest_of(&manifest);
        (digest, vec![manifest, config, layer])
    };
    let (amd64, b) = image("amd64", serde_json::json!({}));
    blobs.extend(b);
    let (arm64, b) = image(
        "arm64",
        serde_json::json!({ "os": "linux", "architecture": "arm64", "variant": "v8" }),
    );
    blobs.extend(b);
    let (nested, b) = image("armv7", serde_json::json!({}));
    blobs.extend(b);
    let inner = serde_json::to_vec(&serde_json::json!({
        "manifests": [{
            "digest": nested,
            "platform": { "os": "linux", "architecture": "arm", "variant": "v7" },
        }],
    }))
    .unwrap();
    let inner_digest = digest_of(&inner);
    blobs.push(inner);
    let index = serde_json::json!({ "manifests": [
        { "digest": amd64, "platform": { "os": "linux", "architecture": "amd64" } },
        { "digest": arm64 },
        { "digest": inner_digest },
    ]});
    let refs: Vec<&[u8]> = blobs.iter().map(Vec::as_slice).collect();
    oci_archive(dir, &index, &refs)
}

#[test]
fn a_platform_picks_its_image_from_the_index_a_config_or_a_nested_index() {
    let tmp = tempfile::tempdir().unwrap();
    let archive = multi_platform_archive(tmp.path());
    for (platform, file) in [
        ("linux/amd64", "amd64"),
        ("linux/arm64", "arm64"),
        ("linux/arm64/v8", "arm64"),
        ("linux/arm/v7", "armv7"),
    ] {
        let dest = tmp.path().join(platform.replace('/', "-"));
        let report = run_for(&archive, &dest, Some(&platform.parse().unwrap())).unwrap();
        assert!(
            report.warnings.is_empty(),
            "{platform}: {:?}",
            report.warnings
        );
        let files: Vec<_> = std::fs::read_dir(&dest)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(files, [file], "{platform}");
    }
    // Without a platform, the first image, with the 2.0.2 warning.
    let report = run(&archive, &tmp.path().join("first")).unwrap();
    assert!(tmp.path().join("first/amd64").exists());
    assert!(
        report.warnings[0].contains("lists 3 manifests"),
        "{report:?}"
    );
}

#[test]
fn a_platform_that_no_image_or_several_images_match_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let archive = multi_platform_archive(tmp.path());
    let p: Platform = "linux/riscv64".parse().unwrap();
    let err = run_for(&archive, &tmp.path().join("x"), Some(&p)).unwrap_err();
    assert_eq!(
        err.to_string(),
        "the archive holds no image for linux/riscv64. It holds \"linux/amd64\", \
         \"linux/arm64/v8\", \"linux/arm/v7\""
    );
    let p: Platform = "linux/arm64/v9".parse().unwrap();
    assert!(run_for(&archive, &tmp.path().join("y"), Some(&p)).is_err());

    // Two images of one platform, and an image that names none.
    let layer = tar_of(&[("a", b"a")]);
    let config = br#"{"os":"linux","architecture":"amd64"}"#.to_vec();
    let manifest = |extra: &str| {
        serde_json::to_vec(&serde_json::json!({
            "config": { "digest": digest_of(&config) },
            "layers": [layer_descriptor(TAR, &layer)],
            "annotations": { "x": extra },
        }))
        .unwrap()
    };
    let (one, two) = (manifest("1"), manifest("2"));
    let digest = |b: &[u8]| digest_of(b);
    let index = serde_json::json!({ "manifests": [
        { "digest": digest(&one) }, { "digest": digest(&two) },
    ]});
    let archive = oci_archive(tmp.path(), &index, &[&one, &two, &config, &layer]);
    let p: Platform = "linux/amd64".parse().unwrap();
    let err = run_for(&archive, &tmp.path().join("z"), Some(&p))
        .unwrap_err()
        .to_string();
    assert!(
        err.starts_with("2 images in the archive match linux/amd64: sha256:"),
        "{err}"
    );

    let bare = b"{}".to_vec();
    let lone = serde_json::to_vec(&serde_json::json!({
        "config": { "digest": digest(&bare) },
        "layers": [],
    }))
    .unwrap();
    let index = serde_json::json!({ "manifests": [{ "digest": digest(&lone) }] });
    let archive = oci_archive(tmp.path(), &index, &[&lone, &bare]);
    let err = run_for(&archive, &tmp.path().join("w"), Some(&p)).unwrap_err();
    assert_eq!(
        err.to_string(),
        "the archive holds no image for linux/amd64: none of its images names a platform"
    );
}

// TASK-469: one image whose layer holds a file named `name`, so the file shows which image
// unpacked. Returns its manifest, then the blobs it needs.
fn named_image(name: &str, config: &serde_json::Value) -> (Vec<u8>, [Vec<u8>; 2]) {
    let layer = tar_of(&[(name, name.as_bytes())]);
    let config = config_of(config.clone(), &[&layer]);
    let manifest = serde_json::to_vec(&serde_json::json!({
        "config": { "digest": digest_of(&config) },
        "layers": [layer_descriptor(TAR, &layer)],
    }))
    .unwrap();
    (manifest, [config, layer])
}

// TASK-469: Docker reads `Linux` and `x86_64` in an image's config as linux/amd64.
#[test]
fn a_config_only_x86_64_image_matches_linux_amd64() {
    let tmp = tempfile::tempdir().unwrap();
    let amd64: Platform = "linux/amd64".parse().unwrap();
    let (manifest, [config, layer]) = named_image(
        "who",
        &serde_json::json!({ "os": "Linux", "architecture": "x86_64" }),
    );
    let index = serde_json::json!({ "manifests": [{ "digest": digest_of(&manifest) }] });
    let archive = oci_archive(tmp.path(), &index, &[&manifest, &config, &layer]);
    run_for(&archive, &tmp.path().join("out"), Some(&amd64)).unwrap();
    assert!(tmp.path().join("out/who").exists());
}

// TASK-469: the same alias on the index descriptor's `platform`.
#[test]
fn a_descriptor_that_says_x86_64_matches_linux_amd64() {
    let tmp = tempfile::tempdir().unwrap();
    let amd64: Platform = "linux/amd64".parse().unwrap();
    let (manifest, [config, layer]) = named_image("who", &serde_json::json!({}));
    let index = serde_json::json!({ "manifests": [{
        "digest": digest_of(&manifest),
        "platform": { "os": "linux", "architecture": "x86_64" },
    }]});
    let archive = oci_archive(tmp.path(), &index, &[&manifest, &config, &layer]);
    run_for(&archive, &tmp.path().join("out"), Some(&amd64)).unwrap();
    assert!(tmp.path().join("out/who").exists());
}

// TASK-469: like containerd, `armhf` is arm/v7 and `armel` is arm/v6, so each picks one
// image of an archive that holds both.
#[test]
fn armhf_and_armel_images_read_as_arm_v7_and_v6() {
    let tmp = tempfile::tempdir().unwrap();
    let mut blobs: Vec<Vec<u8>> = Vec::new();
    let mut manifests = Vec::new();
    for arch in ["armhf", "armel"] {
        let (manifest, rest) = named_image(
            arch,
            &serde_json::json!({ "os": "linux", "architecture": arch }),
        );
        manifests.push(serde_json::json!({ "digest": digest_of(&manifest) }));
        blobs.push(manifest);
        blobs.extend(rest);
    }
    let index = serde_json::json!({ "manifests": manifests });
    let refs: Vec<&[u8]> = blobs.iter().map(Vec::as_slice).collect();
    let archive = oci_archive(tmp.path(), &index, &refs);
    for (platform, file) in [
        ("linux/armhf", "armhf"),
        ("linux/arm/v7", "armhf"),
        ("linux/armel", "armel"),
        ("linux/arm/v6", "armel"),
    ] {
        let dest = tmp.path().join(platform.replace('/', "-"));
        run_for(&archive, &dest, Some(&platform.parse().unwrap())).unwrap();
        let files: Vec<_> = std::fs::read_dir(&dest)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(files, [file], "{platform}");
    }
    // Without a variant, both match, and the hint names the variant.
    let p: Platform = "linux/arm".parse().unwrap();
    let err = run_for(&archive, &tmp.path().join("arm"), Some(&p))
        .unwrap_err()
        .to_string();
    assert!(err.contains("Give the variant too"), "{err}");
    assert!(
        err.contains(r#"read as "linux/arm/v7", "linux/arm/v6". Give"#),
        "{err}"
    );
}

// TASK-469: an arm64 image with no variant is arm64/v8 to Docker, so beside an arm64/v8
// image the two are one platform, and a variant cannot tell them apart.
#[test]
fn arm64_and_arm64_v8_images_are_one_platform() {
    let tmp = tempfile::tempdir().unwrap();
    let mut blobs: Vec<Vec<u8>> = Vec::new();
    let mut manifests = Vec::new();
    for (name, config) in [
        (
            "bare",
            serde_json::json!({ "os": "linux", "architecture": "arm64" }),
        ),
        (
            "v8",
            serde_json::json!({ "os": "linux", "architecture": "arm64", "variant": "v8" }),
        ),
    ] {
        let (manifest, rest) = named_image(name, &config);
        manifests.push(serde_json::json!({ "digest": digest_of(&manifest) }));
        blobs.push(manifest);
        blobs.extend(rest);
    }
    let index = serde_json::json!({ "manifests": manifests });
    let refs: Vec<&[u8]> = blobs.iter().map(Vec::as_slice).collect();
    let archive = oci_archive(tmp.path(), &index, &refs);
    let p: Platform = "linux/arm64".parse().unwrap();
    let err = run_for(&archive, &tmp.path().join("x"), Some(&p))
        .unwrap_err()
        .to_string();
    assert!(
        err.ends_with("Docker reads them as one platform, so unpack an archive of one image"),
        "{err}"
    );
}

// An OCI archive of `named_image`s whose index names no platform, so each config decides.
fn config_only_archive(dir: &Path, images: &[(&str, serde_json::Value)]) -> PathBuf {
    let mut blobs: Vec<Vec<u8>> = Vec::new();
    let mut manifests = Vec::new();
    for (name, config) in images {
        let (manifest, rest) = named_image(name, config);
        manifests.push(serde_json::json!({ "digest": digest_of(&manifest) }));
        blobs.push(manifest);
        blobs.extend(rest);
    }
    let index = serde_json::json!({ "manifests": manifests });
    let refs: Vec<&[u8]> = blobs.iter().map(Vec::as_slice).collect();
    oci_archive(dir, &index, &refs)
}

// TASK-557: Docker reads variant `8` as `v8`, so beside an arm64 image the two are one
// platform for linux/arm64/v8.
#[test]
fn an_arm64_and_an_arm64_variant_8_image_are_two_matches() {
    let tmp = tempfile::tempdir().unwrap();
    let archive = config_only_archive(
        tmp.path(),
        &[
            (
                "bare",
                serde_json::json!({ "os": "linux", "architecture": "arm64" }),
            ),
            (
                "eight",
                serde_json::json!({ "os": "linux", "architecture": "arm64", "variant": "8" }),
            ),
        ],
    );
    let p: Platform = "linux/arm64/v8".parse().unwrap();
    let err = run_for(&archive, &tmp.path().join("x"), Some(&p))
        .unwrap_err()
        .to_string();
    assert!(
        err.starts_with("2 images in the archive match linux/arm64/v8: sha256:")
            && err
                .ends_with("Docker reads them as one platform, so unpack an archive of one image"),
        "{err}"
    );
}

// TASK-557: an empty variant is no variant, so beside a bare arm64 image the two are one
// platform for linux/arm64/v8.
#[test]
fn an_arm64_and_an_empty_variant_arm64_image_are_two_matches() {
    let tmp = tempfile::tempdir().unwrap();
    let archive = config_only_archive(
        tmp.path(),
        &[
            (
                "bare",
                serde_json::json!({ "os": "linux", "architecture": "arm64" }),
            ),
            (
                "empty",
                serde_json::json!({ "os": "linux", "architecture": "arm64", "variant": "" }),
            ),
        ],
    );
    let p: Platform = "linux/arm64/v8".parse().unwrap();
    let err = run_for(&archive, &tmp.path().join("x"), Some(&p))
        .unwrap_err()
        .to_string();
    assert!(
        err.starts_with("2 images in the archive match linux/arm64/v8: sha256:")
            && err
                .ends_with("Docker reads them as one platform, so unpack an archive of one image"),
        "{err}"
    );
}

// TASK-557: the no-match error shows Docker's reading beside an archive name it changes.
#[test]
fn the_no_match_error_shows_how_docker_reads_an_alias() {
    let tmp = tempfile::tempdir().unwrap();
    let archive = config_only_archive(
        tmp.path(),
        &[
            (
                "armhf",
                serde_json::json!({ "os": "linux", "architecture": "armhf", "variant": "v6" }),
            ),
            (
                "arm",
                serde_json::json!({ "os": "linux", "architecture": "arm" }),
            ),
        ],
    );
    let p: Platform = "linux/arm/v6".parse().unwrap();
    let err = run_for(&archive, &tmp.path().join("x"), Some(&p))
        .unwrap_err()
        .to_string();
    assert_eq!(
        err,
        "the archive holds no image for linux/arm/v6. It holds \"linux/armhf/v6\" (read as \
         \"linux/arm/v7\"), \"linux/arm\" (read as \"linux/arm/v7\")"
    );
    // Without a variant in the flag, a filled-in default decides nothing, so it is not shown.
    let p: Platform = "linux/s390x".parse().unwrap();
    let err = run_for(&archive, &tmp.path().join("y"), Some(&p))
        .unwrap_err()
        .to_string();
    assert!(
        err.ends_with(r#"(read as "linux/arm/v7"), "linux/arm""#),
        "{err}"
    );
}

// TASK-557: the no-match error shows the flag's reading when it differs from the flag.
#[test]
fn the_no_match_error_shows_how_docker_reads_the_flag() {
    let tmp = tempfile::tempdir().unwrap();
    let archive = config_only_archive(
        tmp.path(),
        &[(
            "v6",
            serde_json::json!({ "os": "linux", "architecture": "arm", "variant": "v6" }),
        )],
    );
    let p: Platform = "linux/armhf/v6".parse().unwrap();
    let err = run_for(&archive, &tmp.path().join("x"), Some(&p))
        .unwrap_err()
        .to_string();
    assert_eq!(
        err,
        "the archive holds no image for linux/armhf/v6 (read as \"linux/arm/v7\"). It holds \
         \"linux/arm/v6\""
    );
    // A flag that Docker reads as written shows no reading.
    let p: Platform = "linux/arm/v7".parse().unwrap();
    let err = run_for(&archive, &tmp.path().join("y"), Some(&p))
        .unwrap_err()
        .to_string();
    assert!(
        err.starts_with("the archive holds no image for linux/arm/v7. It holds"),
        "{err}"
    );
    // Nor does one without a variant: arm64's default, v8, decides nothing.
    let p: Platform = "linux/arm64".parse().unwrap();
    let err = run_for(&archive, &tmp.path().join("z"), Some(&p))
        .unwrap_err()
        .to_string();
    assert_eq!(
        err,
        "the archive holds no image for linux/arm64. It holds \"linux/arm/v6\""
    );
}

// TASK-557: a variant or an OS that Docker reads another way shows its reading too.
#[test]
fn the_no_match_error_shows_docker_s_variant_and_os() {
    let tmp = tempfile::tempdir().unwrap();
    for (i, (config, held)) in [
        (
            serde_json::json!({ "os": "linux", "architecture": "arm64", "variant": "8" }),
            r#""linux/arm64/8" (read as "linux/arm64/v8")"#,
        ),
        (
            serde_json::json!({ "architecture": "amd64" }),
            r#""amd64" (read as "linux/amd64/v1")"#,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let dir = tmp.path().join(i.to_string());
        std::fs::create_dir(&dir).unwrap();
        let archive = config_only_archive(&dir, &[("only", config)]);
        let p: Platform = "linux/s390x".parse().unwrap();
        let err = run_for(&archive, &dir.join("x"), Some(&p))
            .unwrap_err()
            .to_string();
        assert_eq!(
            err,
            format!("the archive holds no image for linux/s390x. It holds {held}")
        );
    }
}

// TASK-557: like containerd, an `arm` image with no variant is arm/v7, the same as `armhf`.
#[test]
fn an_arm_and_an_armhf_image_are_two_matches_for_arm_v7() {
    let tmp = tempfile::tempdir().unwrap();
    let archive = config_only_archive(
        tmp.path(),
        &[
            (
                "arm",
                serde_json::json!({ "os": "linux", "architecture": "arm" }),
            ),
            (
                "armhf",
                serde_json::json!({ "os": "linux", "architecture": "armhf" }),
            ),
        ],
    );
    let p: Platform = "linux/arm/v7".parse().unwrap();
    let err = run_for(&archive, &tmp.path().join("x"), Some(&p))
        .unwrap_err()
        .to_string();
    assert!(
        err.starts_with("2 images in the archive match linux/arm/v7: sha256:")
            && err
                .ends_with("Docker reads them as one platform, so unpack an archive of one image"),
        "{err}"
    );
}

// TASK-557: Docker reads an empty or missing OS as linux, as `docker_manifest_agrees` does,
// so an os-empty twin of a linux image is a second match, not a hidden image.
#[test]
fn an_os_empty_twin_of_a_linux_image_is_a_second_match() {
    let tmp = tempfile::tempdir().unwrap();
    for (i, twin) in [
        serde_json::json!({ "os": "", "architecture": "amd64" }),
        serde_json::json!({ "architecture": "amd64" }),
    ]
    .into_iter()
    .enumerate()
    {
        let dir = tmp.path().join(i.to_string());
        std::fs::create_dir(&dir).unwrap();
        let archive = config_only_archive(
            &dir,
            &[
                (
                    "linux",
                    serde_json::json!({ "os": "linux", "architecture": "amd64" }),
                ),
                ("twin", twin),
            ],
        );
        let p: Platform = "linux/amd64".parse().unwrap();
        let err = run_for(&archive, &dir.join("x"), Some(&p))
            .unwrap_err()
            .to_string();
        assert!(
            err.starts_with("2 images in the archive match linux/amd64: sha256:"),
            "{i}: {err}"
        );
    }
}

// TASK-469: `amd64` and `x86_64` are one platform to Docker, so an archive with both is
// two images for linux/amd64, not one.
#[test]
fn an_amd64_and_an_x86_64_image_are_two_matches() {
    let tmp = tempfile::tempdir().unwrap();
    let archive = config_only_archive(
        tmp.path(),
        &[
            (
                "amd64",
                serde_json::json!({ "os": "linux", "architecture": "amd64" }),
            ),
            (
                "x86_64",
                serde_json::json!({ "os": "linux", "architecture": "x86_64" }),
            ),
        ],
    );
    let p: Platform = "linux/amd64".parse().unwrap();
    let err = run_for(&archive, &tmp.path().join("x"), Some(&p))
        .unwrap_err()
        .to_string();
    assert!(
        err.starts_with("2 images in the archive match linux/amd64: sha256:"),
        "{err}"
    );
    assert!(
        err.ends_with("Docker reads them as one platform, so unpack an archive of one image"),
        "{err}"
    );
}

#[test]
fn platform_text_from_the_archive_is_escaped_and_nesting_is_bounded() {
    let tmp = tempfile::tempdir().unwrap();
    let layer = tar_of(&[("a", b"a")]);
    let manifest = serde_json::to_vec(&serde_json::json!({
        "layers": [layer_descriptor(TAR, &layer)],
    }))
    .unwrap();
    let digest = digest_of(&manifest);
    let index = serde_json::json!({ "manifests": [
        { "digest": digest, "platform": { "os": EVIL, "architecture": "amd64" } },
    ]});
    let archive = oci_archive(tmp.path(), &index, &[&manifest, &layer]);
    let p: Platform = "linux/amd64".parse().unwrap();
    assert_escaped(&run_for(&archive, &tmp.path().join("out"), Some(&p)).unwrap_err());

    // An index inside an index inside index.json.
    let inner =
        serde_json::to_vec(&serde_json::json!({ "manifests": [{ "digest": digest }] })).unwrap();
    let middle = serde_json::to_vec(&serde_json::json!({
        "manifests": [{ "digest": digest_of(&inner) }],
    }))
    .unwrap();
    let index = serde_json::json!({ "manifests": [
        { "digest": digest_of(&middle) },
    ]});
    let archive = oci_archive(tmp.path(), &index, &[&middle, &inner, &manifest, &layer]);
    let err = run_for(&archive, &tmp.path().join("deep"), Some(&p)).unwrap_err();
    assert!(
        err.to_string().contains("more than one level deep"),
        "{err}"
    );
    // Without --platform, a nested index points at the flag.
    let archive = oci_archive(tmp.path(), &index, &[&middle, &inner, &manifest, &layer]);
    let err = run(&archive, &tmp.path().join("plain")).unwrap_err();
    assert!(err.to_string().contains("pass --platform"), "{err}");
}

// A `docker save`-shaped archive: index.json lists `indexed`, manifest.json lists `loaded`,
// and every image's blobs are present.
fn docker_save(
    dir: &Path,
    indexed: &[&TestImage],
    loaded: &serde_json::Value,
    extra: &[&TestImage],
) -> PathBuf {
    let plain: Vec<_> = indexed.iter().map(|i| (*i, None)).collect();
    docker_save_on(dir, &plain, loaded, extra)
}

// As `docker_save`, with an index descriptor `platform` (`os/arch`) for each image that
// gives one.
fn docker_save_on(
    dir: &Path,
    indexed: &[(&TestImage, Option<&str>)],
    loaded: &serde_json::Value,
    extra: &[&TestImage],
) -> PathBuf {
    let index = serde_json::to_vec(&serde_json::json!({
        "manifests": indexed
            .iter()
            .enumerate()
            .map(|(n, (i, platform))| {
                let mut descriptor = serde_json::json!({
                    "digest": digest_of(&i.manifest),
                    "annotations": {
                        "io.containerd.image.name": format!("docker.io/library/app:{n}"),
                        "org.opencontainers.image.ref.name": n.to_string(),
                    },
                });
                if let Some((os, arch)) = platform.and_then(|p| p.split_once('/')) {
                    descriptor["platform"] =
                        serde_json::json!({ "os": os, "architecture": arch });
                }
                descriptor
            })
            .collect::<Vec<_>>(),
    }))
    .unwrap();
    let indexed: Vec<&TestImage> = indexed.iter().map(|(i, _)| *i).collect();
    let loaded = serde_json::to_vec(loaded).unwrap();
    let mut entries: Vec<(String, Vec<u8>)> = vec![
        ("index.json".into(), index),
        ("manifest.json".into(), loaded),
    ];
    for image in indexed.iter().chain(extra) {
        for blob in [&image.manifest, &image.config, &image.layer] {
            entries.push((blob_path(blob), blob.clone()));
        }
    }
    let refs: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    let path = dir.join("save.tar");
    std::fs::write(&path, tar_of(&refs)).unwrap();
    path
}

// TASK-316 (F7): the platform names containerd's `platforms.Normalize` reads as one, and
// the platforms one host runs, as `platforms.Only` matches them.
#[test]
fn config_platforms_compare_as_docker_normalizes_them() {
    let p = |os: &str, arch: &str| HostPlatform {
        os: os.to_owned(),
        architecture: arch.to_owned(),
    };
    let same = [
        (p("linux", "amd64"), p("Linux", "x86_64")),
        (p("linux", "amd64"), p("linux", "x86-64")),
        (p("linux", "arm64"), p("linux", "AArch64")),
        (p("linux", "arm"), p("linux", "armhf")),
        (p("linux", "arm"), p("linux", "armel")),
        (p("linux", "386"), p("linux", "i386")),
        (p("linux", "amd64"), p("", "amd64")),
        (p("darwin", "arm64"), p("macos", "arm64")),
        // One host runs both: 386 on amd64, and arm on arm64.
        (p("linux", "amd64"), p("linux", "i386")),
        (p("linux", "arm64"), p("linux", "armhf")),
    ];
    for (a, b) in &same {
        assert!(
            a.runs_as(b) && b.runs_as(a),
            "{:?} and {:?}",
            a.normalized(),
            b.normalized()
        );
    }
    let different = [
        (p("linux", "amd64"), p("linux", "arm64")),
        (p("linux", "386"), p("linux", "arm")),
        (p("linux", "ppc64le"), p("linux", "s390x")),
        (p("windows", "amd64"), p("linux", "amd64")),
    ];
    for (a, b) in &different {
        assert!(
            !a.runs_as(b),
            "{:?} and {:?}",
            a.normalized(),
            b.normalized()
        );
    }
}

// TASK-316 (F7): `docker load` reads manifest.json when the archive has one. The tests from here
// to `a_manifest_json_path_that_is_no_blob_refuses_the_archive` are its cases.

// What `docker save` writes: both name the same image.
#[test]
fn a_manifest_json_that_names_the_same_image_unpacks() {
    let tmp = tempfile::tempdir().unwrap();
    let shown = test_image("amd64", "shown");
    let archive = docker_save(
        tmp.path(),
        &[&shown],
        &serde_json::json!([loads(&shown)]),
        &[],
    );
    let out = tmp.path().join("out");
    let report = run(&archive, &out).unwrap();
    assert_eq!(std::fs::read(out.join("who")).unwrap(), b"shown");
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
}

// The warning for a manifest.json that names `others`, `place` the applied image.
fn other_image_warning(place: &str, others: &[&TestImage]) -> String {
    let digests: Vec<_> = others.iter().map(|i| digest_of(&i.config)).collect();
    format!(
        "docker load can load another image than the one unpack applied: {place} it, \
         manifest.json names config {}, for another platform",
        digests.join(", ")
    )
}

// manifest.json loads an image the index does not list.
#[test]
fn a_manifest_json_that_names_an_unlisted_image_refuses_the_archive() {
    let tmp = tempfile::tempdir().unwrap();
    let shown = test_image("amd64", "shown");
    let hidden = test_image("amd64", "hidden");
    let archive = docker_save(
        tmp.path(),
        &[&shown],
        &serde_json::json!([loads(&hidden)]),
        &[&hidden],
    );
    let err = run(&archive, &tmp.path().join("out")).unwrap_err();
    assert!(
        format!("{err:#}").contains("index.json does not"),
        "{err:#}"
    );
}

// `docker load` takes `loaded` from manifest.json, and unpack applies another image of `indexed`
// that the same host runs.
#[track_caller]
fn assert_two_images_for_one_host(
    indexed: &[(&TestImage, Option<&str>)],
    loaded: &TestImage,
    platform: Option<&Platform>,
) {
    let tmp = tempfile::tempdir().unwrap();
    let archive = docker_save_on(
        tmp.path(),
        indexed,
        &serde_json::json!([loads(loaded)]),
        &[],
    );
    let err = run_for(&archive, &tmp.path().join("out"), platform).unwrap_err();
    assert!(
        format!("{err:#}").contains("a host running the image unpack applies"),
        "{err:#}"
    );
}

// Both listed, unpack applies the first, docker load the second, for one platform.
#[test]
fn a_manifest_json_that_names_the_second_image_of_a_platform_refuses_the_archive() {
    let shown = test_image("amd64", "shown");
    let hidden = test_image("amd64", "hidden");
    assert_two_images_for_one_host(&[(&shown, None), (&hidden, None)], &hidden, None);
}

// TASK-864: the index labels the applied image amd64 and its config names another platform or none,
// so an amd64 image in manifest.json would run on the user's host with no word from Docker.
#[test]
fn an_applied_image_whose_config_names_another_platform_does_not_hide_the_loaded_one() {
    let loaded = test_image("amd64", "loaded");
    let amd64: Platform = "linux/amd64".parse().unwrap();
    for config in [
        serde_json::json!({ "os": "linux", "architecture": "arm64" }),
        serde_json::json!({ "os": "windows", "architecture": "amd64" }),
        serde_json::json!({}),
    ] {
        let shown = test_image_with(&config, "shown");
        let indexed = [
            (&shown, Some("linux/amd64")),
            (&loaded, Some("linux/s390x")),
        ];
        for platform in [None, Some(&amd64)] {
            assert_two_images_for_one_host(&indexed, &loaded, platform);
        }
    }
}

// The same image alone: `docker save` writes such an archive, and there is no other image to load.
#[test]
fn an_image_whose_config_names_another_platform_unpacks_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let shown = test_image("arm64", "shown");
    let archive = docker_save_on(
        tmp.path(),
        &[(&shown, Some("linux/amd64"))],
        &serde_json::json!([loads(&shown)]),
        &[],
    );
    let amd64: Platform = "linux/amd64".parse().unwrap();
    for (out, platform) in [("plain", None), ("picked", Some(&amd64))] {
        let out = tmp.path().join(out);
        let report = run_for(&archive, &out, platform).unwrap();
        assert_eq!(std::fs::read(out.join("who")).unwrap(), b"shown");
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    }
}

// TASK-864: `docker save` of a two-platform image. manifest.json names only the image for its host,
// so the other one unpacks with a warning.
#[test]
fn a_two_platform_docker_save_archive_unpacks_for_both() {
    let tmp = tempfile::tempdir().unwrap();
    let (amd64, arm64) = (test_image("amd64", "amd64"), test_image("arm64", "arm64"));
    let on = |arch: &str| serde_json::json!({ "os": "linux", "architecture": arch });
    let entries = [
        listed(&digest_of(&amd64.manifest), &on("amd64")),
        listed(&digest_of(&arm64.manifest), &on("arm64")),
    ];
    // The first one held is the one that manifest.json names.
    let archive = partial_save(tmp.path(), &entries, &[&amd64, &arm64]);
    for (arch, warnings) in [
        ("amd64", vec![]),
        ("arm64", vec![other_image_warning("in place of", &[&amd64])]),
    ] {
        let out = tmp.path().join(arch);
        let platform = format!("linux/{arch}").parse().unwrap();
        let report = run_for(&archive, &out, Some(&platform)).unwrap();
        assert_eq!(std::fs::read(out.join("who")).unwrap(), arch.as_bytes());
        assert_eq!(report.warnings, warnings, "{arch}");
    }
}

// TASK-864: `docker load` with the containerd image store keeps one image for a name.
#[test]
fn one_name_for_two_images_in_the_index_refuses_the_archive() {
    const FULL: &str = "io.containerd.image.name";
    const TAG: &str = "org.opencontainers.image.ref.name";
    let tmp = tempfile::tempdir().unwrap();
    let (one, two) = (test_image("amd64", "one"), test_image("amd64", "two"));
    let amd64: Platform = "linux/amd64".parse().unwrap();
    let archive = |images: [&TestImage; 2], key: &str, names: [serde_json::Value; 2]| {
        let mut entries = vec![];
        for ((image, name), arch) in images.iter().zip(names).zip(["amd64", "s390x"]) {
            let mut entry = listed(
                &digest_of(&image.manifest),
                &serde_json::json!({ "os": "linux", "architecture": arch }),
            );
            entry[key] = name;
            entries.push(entry);
        }
        let blobs = [&one, &two].map(|i| [&i.manifest[..], &i.config, &i.layer]);
        oci_archive(
            tmp.path(),
            &serde_json::json!({ "manifests": entries }),
            &blobs.concat(),
        )
    };
    let app = || serde_json::json!({ FULL: "docker.io/library/app:1", TAG: "1" });
    let refused = "index.json gives the name";
    for (what, images, key, names, says) in [
        (
            "one name",
            [&one, &two],
            "annotations",
            [app(), app()],
            Some(refused),
        ),
        (
            "one name, from the second annotation",
            [&one, &two],
            "annotations",
            [
                serde_json::json!({ TAG: "1" }),
                serde_json::json!({ FULL: "", TAG: "1" }),
            ],
            Some(refused),
        ),
        (
            "a key that Go reads as `annotations`",
            [&one, &two],
            "Annotations",
            [app(), app()],
            Some("is read as `annotations`"),
        ),
        (
            "one tag of two names",
            [&one, &two],
            "annotations",
            [
                app(),
                serde_json::json!({ FULL: "docker.io/library/other:1", TAG: "1" }),
            ],
            None,
        ),
        (
            "one image twice",
            [&one, &one],
            "annotations",
            [app(), app()],
            None,
        ),
    ] {
        let archive = archive(images, key, names);
        for platform in [None, Some(&amd64)] {
            let out = tempfile::tempdir_in(tmp.path()).unwrap();
            let result = run_for(&archive, out.path(), platform);
            match says {
                Some(says) => {
                    let err = format!("{:#}", result.unwrap_err());
                    assert!(err.contains(says), "{what}: {err}");
                }
                None => assert!(result.is_ok(), "{what}: {result:?}"),
            }
        }
    }
}

// A multi-platform archive whose manifest.json lists one platform still unpacks another.
#[test]
fn a_manifest_json_for_one_platform_leaves_another_to_unpack() {
    let tmp = tempfile::tempdir().unwrap();
    let shown = test_image("amd64", "shown");
    let arm = test_image("arm64", "arm");
    let archive = docker_save(
        tmp.path(),
        &[&shown, &arm],
        &serde_json::json!([loads(&shown)]),
        &[],
    );
    let arm64: Platform = "linux/arm64".parse().unwrap();
    let out = tmp.path().join("out");
    let report = run_for(&archive, &out, Some(&arm64)).unwrap();
    assert_eq!(std::fs::read(out.join("who")).unwrap(), b"arm");
    assert_eq!(
        report.warnings,
        [other_image_warning("in place of", &[&shown])]
    );
}

// TASK-685: manifest.json may name an image that index.json lists only through a nested index.
#[test]
fn a_manifest_json_that_names_an_image_of_a_nested_index_unpacks() {
    let tmp = tempfile::tempdir().unwrap();
    let shown = test_image("amd64", "shown");
    let arm = test_image("arm64", "arm");
    let inner = serde_json::json!({ "manifests": [{ "digest": digest_of(&arm.manifest) }] });
    // The nested index takes the place of an image's manifest, so that index.json lists it.
    let nested = TestImage {
        manifest: serde_json::to_vec(&inner).unwrap(),
        ..test_image("arm64", "arm")
    };
    let archive = docker_save(
        tmp.path(),
        &[&shown, &nested],
        &serde_json::json!([loads(&arm)]),
        &[&arm],
    );
    let out = tmp.path().join("out");
    let report = run(&archive, &out).unwrap();
    assert_eq!(std::fs::read(out.join("who")).unwrap(), b"shown");
    // After the one for an index of several manifests.
    assert_eq!(
        report.warnings[1..],
        [other_image_warning("in place of", &[&arm])]
    );
}

// The platform is the one docker load reads, from the config: an index descriptor that
// labels the hidden amd64 image arm64 does not hide it.
#[test]
fn a_descriptor_label_does_not_hide_the_image_that_docker_loads() {
    let shown = test_image("amd64", "shown");
    let hidden = test_image("amd64", "hidden");
    assert_two_images_for_one_host(
        &[
            (&shown, Some("linux/amd64")),
            (&hidden, Some("linux/arm64")),
        ],
        &hidden,
        None,
    );
}

// arm64 with no variant and arm64/v8 are one platform to docker. The descriptor labels
// the v8 image s390x, so unpack applies the other one.
#[test]
fn arm64_with_and_without_v8_are_one_platform_to_manifest_json() {
    let arm = test_image("arm64", "arm");
    let v8 = test_image_with(
        &serde_json::json!({ "os": "linux", "architecture": "arm64", "variant": "v8" }),
        "v8",
    );
    let arm64: Platform = "linux/arm64".parse().unwrap();
    assert_two_images_for_one_host(
        &[(&arm, Some("linux/arm64")), (&v8, Some("linux/s390x"))],
        &v8,
        Some(&arm64),
    );
}

// Docker reads `x86_64` and `Linux` as linux/amd64, so a config that spells them so is
// still the platform unpack applies.
#[test]
fn a_platform_spelled_as_an_alias_does_not_hide_the_image_that_docker_loads() {
    let shown = test_image("amd64", "shown");
    let spelled = test_image_with(
        &serde_json::json!({ "os": "Linux", "architecture": "x86_64" }),
        "spelled",
    );
    assert_two_images_for_one_host(&[(&shown, None), (&spelled, None)], &spelled, None);
}

// Docker runs a 386 image on an amd64 host.
#[test]
fn a_386_image_beside_an_amd64_one_refuses_the_archive() {
    let shown = test_image("amd64", "shown");
    let i386 = test_image("386", "i386");
    assert_two_images_for_one_host(&[(&shown, None), (&i386, None)], &i386, None);
}

// Docker runs an arm/v6 image on an arm/v7 host.
#[test]
fn an_arm_v6_image_beside_an_arm_v7_one_refuses_the_archive() {
    let arm = |variant: &str| {
        test_image_with(
            &serde_json::json!({ "os": "linux", "architecture": "arm", "variant": variant }),
            variant,
        )
    };
    let (v7, v6) = (arm("v7"), arm("v6"));
    assert_two_images_for_one_host(&[(&v7, None), (&v6, None)], &v6, None);
}

// A manifest.json path that is not a verified blob.
#[test]
fn a_manifest_json_path_that_is_no_blob_refuses_the_archive() {
    let tmp = tempfile::tempdir().unwrap();
    let shown = test_image("amd64", "shown");
    let mut bad = loads(&shown);
    bad["Layers"] = serde_json::json!(["../layer.tar"]);
    let archive = docker_save(tmp.path(), &[&shown], &serde_json::json!([bad]), &[]);
    let err = run(&archive, &tmp.path().join("out")).unwrap_err();
    assert!(format!("{err:#}").contains("not a blob"), "{err:#}");
}

// TASK-573: with --platform, `manifest_for` refuses an oversized manifest, and an oversized
// config it reads for a descriptor with no platform.
#[test]
fn manifest_for_refuses_a_manifest_or_config_over_the_json_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let amd64: Platform = "linux/amd64".parse().unwrap();
    let image = test_image("amd64", "me");
    let big_manifest = padded(image.manifest.clone(), MAX_JSON_BYTES + 1);
    let big_config = padded(image.config.clone(), MAX_JSON_BYTES + 1);
    let config_named = serde_json::to_vec(&serde_json::json!({
        "config": { "digest": digest_of(&big_config) },
        "layers": [{
            "mediaType": TAR,
            "digest": digest_of(&image.layer),
        }],
    }))
    .unwrap();
    // Each is a whole image apart from the one blob over the limit.
    let cases: [(&Vec<u8>, &Vec<u8>, &Vec<u8>); 2] = [
        (&big_manifest, &image.config, &big_manifest),
        (&config_named, &big_config, &big_config),
    ];
    for (manifest, config, too_big) in cases {
        let index = serde_json::json!({ "manifests": [{ "digest": digest_of(manifest) }] });
        let archive = oci_archive(tmp.path(), &index, &[manifest, config, &image.layer]);
        let err = run_for(&archive, &tmp.path().join("out"), Some(&amd64)).unwrap_err();
        let err = format!("{err:#}");
        assert!(err.contains(&digest_of(too_big)), "{err}");
        assert!(err.contains("over the limit of 4194304 bytes"), "{err}");
    }
}

// TASK-573: with a manifest.json, `images_in` refuses an oversized manifest that only the
// index lists.
#[test]
fn images_in_refuses_a_manifest_over_the_json_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let ours = test_image("amd64", "us");
    let other = test_image("arm64", "them");
    let big_other = TestImage {
        manifest: padded(other.manifest.clone(), MAX_JSON_BYTES + 1),
        config: other.config.clone(),
        layer: other.layer.clone(),
    };
    let archive = docker_save(
        tmp.path(),
        &[&ours, &big_other],
        &serde_json::json!([loads(&ours)]),
        &[],
    );
    let err = format!("{:#}", run(&archive, &tmp.path().join("a")).unwrap_err());
    assert!(err.contains(&digest_of(&big_other.manifest)), "{err}");
    assert!(err.contains("over the limit of 4194304 bytes"), "{err}");
}

// TASK-573: with a manifest.json, `docker_manifest_agrees` refuses an oversized config of the
// image it applies.
#[test]
fn docker_manifest_agrees_refuses_a_config_over_the_json_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let ours = test_image("amd64", "us");
    let config = padded(ours.config.clone(), MAX_JSON_BYTES + 1);
    let manifest = serde_json::to_vec(&serde_json::json!({
        "config": { "digest": digest_of(&config) },
        "layers": [{
            "mediaType": TAR,
            "digest": digest_of(&ours.layer),
        }],
    }))
    .unwrap();
    let big_config = TestImage {
        manifest,
        config,
        layer: ours.layer.clone(),
    };
    let archive = docker_save(
        tmp.path(),
        &[&big_config],
        &serde_json::json!([loads(&big_config)]),
        &[],
    );
    let err = format!("{:#}", run(&archive, &tmp.path().join("b")).unwrap_err());
    assert!(err.contains(&digest_of(&big_config.config)), "{err}");
    assert!(err.contains("over the limit of 4194304 bytes"), "{err}");
}

#[test]
fn an_index_of_several_manifests_warns_and_names_the_one_applied() {
    // TASK-240. Only the first manifest is applied, so say which.
    let tmp = tempfile::tempdir().unwrap();
    let layer = tar_of(&[("a", b"x")]);
    let config = config_of(serde_json::json!({}), &[&layer]);
    let manifest = serde_json::to_vec(&serde_json::json!({
        "config": { "digest": digest_of(&config) },
        "layers": [layer_descriptor(TAR, &layer)],
    }))
    .unwrap();
    let digest = hex_of(&manifest);
    let index = serde_json::json!({ "manifests": [
        { "digest": format!("sha256:{digest}"),
          "platform": { "os": "linux", "architecture": "arm64", "variant": "v8" } },
        { "digest": format!("sha256:{digest}"),
          "platform": { "os": "linux", "architecture": "amd64" } },
    ]});
    let archive = oci_archive(tmp.path(), &index, &[&manifest, &config, &layer]);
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
    let archive = oci_archive(tmp.path(), &one, &[&manifest, &config, &layer]);
    let report = run(&archive, &tmp.path().join("one")).unwrap();
    assert_eq!(report.warnings, Vec::<String>::new());
    assert_eq!(platform_of(&one["manifests"][0]), "");
}

// TASK-489: each part that leads to the manifest or its platform is named when it is missing or
// is not JSON.
#[test]
fn a_missing_or_malformed_manifest_part_is_named() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("out");
    let amd64: Platform = "linux/amd64".parse().unwrap();
    let index_of =
        |blob: &[u8]| serde_json::json!({ "manifests": [{ "digest": digest_of(blob) }] });
    let empty = serde_json::json!({ "manifests": [] });
    let no_config = br#"{"layers":[]}"#;
    for (index, blob, platform, says) in [
        (
            empty,
            &b"{}"[..],
            None,
            "index.json has no manifest descriptor",
        ),
        (index_of(b"no"), b"no", None, "parsing image manifest"),
        (
            index_of(no_config),
            no_config,
            Some(&amd64),
            "image manifest has no config descriptor",
        ),
    ] {
        let archive = oci_archive(tmp.path(), &index, &[blob]);
        let err = run_for(&archive, &out, platform).unwrap_err();
        assert_eq!(err.to_string(), says);
    }
}

// TASK-515: the two walks over the index differ on purpose. With a manifest.json, the search for
// the image that `docker load` reads skips a descriptor whose manifest is absent, has no digest
// or nests too deep, so a partial archive still unpacks. `--platform` refuses each. The
// absent one gives no platform that rules it out.
#[test]
fn a_partial_index_unpacks_without_a_platform_and_fails_with_one() {
    let tmp = tempfile::tempdir().unwrap();
    let shown = test_image("amd64", "shown");
    let manifest_json = serde_json::to_vec(&serde_json::json!([loads(&shown)])).unwrap();
    let listing = |descriptor: &serde_json::Value| {
        serde_json::to_vec(&serde_json::json!({ "manifests": [descriptor] })).unwrap()
    };
    let inner = listing(&serde_json::json!({ "digest": digest_of(&shown.manifest) }));
    let middle = listing(&serde_json::json!({ "digest": digest_of(&inner) }));
    let absent = digest_of(b"absent");
    let amd64: Platform = "linux/amd64".parse().unwrap();
    for (i, (second, refusal)) in [
        (
            serde_json::json!({ "digest": absent }),
            format!("archive is missing blob sha256:{:?}", hex_of(b"absent")),
        ),
        (
            serde_json::json!({}),
            "manifest descriptor has no digest".to_string(),
        ),
        (
            serde_json::json!({ "digest": digest_of(&middle) }),
            "archive nests an image index more than one level deep".to_string(),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let index = serde_json::to_vec(&serde_json::json!({
            "manifests": [{ "digest": digest_of(&shown.manifest) }, second],
        }))
        .unwrap();
        let blobs = [
            &shown.manifest,
            &shown.config,
            &shown.layer,
            &inner,
            &middle,
        ];
        let names = blobs.map(|b| blob_path(b));
        let mut entries: Vec<(&str, &[u8])> =
            vec![("index.json", &index), ("manifest.json", &manifest_json)];
        entries.extend(
            names
                .iter()
                .map(String::as_str)
                .zip(blobs.map(Vec::as_slice)),
        );
        let archive = tmp.path().join("partial.tar");
        std::fs::write(&archive, tar_of(&entries)).unwrap();

        let out = tmp.path().join(format!("out{i}"));
        run(&archive, &out).unwrap();
        assert_eq!(std::fs::read(out.join("who")).unwrap(), b"shown");
        let err = run_for(&archive, &tmp.path().join("strict"), Some(&amd64)).unwrap_err();
        assert_eq!(err.to_string(), refusal);
    }
}

// TASK-700: `docker save` of a pulled multi-arch image. The nested index lists every platform of
// the image, and the archive holds only the images that were on the host.
fn partial_save(dir: &Path, listed: &[serde_json::Value], held: &[&TestImage]) -> PathBuf {
    let nested = TestImage {
        manifest: serde_json::to_vec(&serde_json::json!({ "manifests": listed })).unwrap(),
        ..test_image("amd64", "held")
    };
    let loaded: Vec<_> = held.iter().take(1).map(|image| loads(image)).collect();
    docker_save(dir, &[&nested], &serde_json::json!(loaded), held)
}

fn listed(digest: &str, platform: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({ "digest": digest, "platform": platform })
}

#[test]
fn a_docker_save_archive_that_lacks_other_platforms_unpacks_the_one_it_holds() {
    let tmp = tempfile::tempdir().unwrap();
    let amd64 = test_image("amd64", "held");
    let on = |arch: &str| serde_json::json!({ "os": "linux", "architecture": arch });
    let held = listed(&digest_of(&amd64.manifest), &on("amd64"));
    let arm = listed(&digest_of(b"arm"), &on("arm64"));
    let windows = listed(
        &digest_of(b"windows"),
        &serde_json::json!({ "os": "windows", "architecture": "amd64" }),
    );
    let attestation = listed(
        &digest_of(b"attestation"),
        &serde_json::json!({ "os": "unknown", "architecture": "unknown" }),
    );
    for (i, order) in [
        [
            held.clone(),
            arm.clone(),
            windows.clone(),
            attestation.clone(),
        ],
        [arm, windows, attestation, held],
    ]
    .iter()
    .enumerate()
    {
        let archive = partial_save(tmp.path(), order, &[&amd64]);
        let out = tmp.path().join(format!("out{i}"));
        run_for(&archive, &out, Some(&"linux/amd64".parse().unwrap())).unwrap();
        assert_eq!(std::fs::read(out.join("who")).unwrap(), b"held");
    }
}

// Only an entry whose own platform is another one may be absent. Each other case fails, so an
// absent image never passes for "there is one match" or for "there is none".
#[test]
fn an_absent_image_that_may_be_the_asked_one_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let amd64 = test_image("amd64", "held");
    let gone = digest_of(b"gone");
    let on = |arch: &str| serde_json::json!({ "os": "linux", "architecture": arch });
    let held = listed(&digest_of(&amd64.manifest), &on("amd64"));
    let missing = format!("archive is missing blob sha256:{:?}", hex_of(b"gone"));
    let lists = |image: &str, platform: &str| {
        format!(
            "the archive's index lists a {image:?} image, which matches {platform}, but the archive \
             does not hold it: {missing}"
        )
    };
    for (what, entries, images, platform, says) in [
        (
            "the asked platform",
            vec![held.clone(), listed(&gone, &on("arm64"))],
            vec![&amd64],
            "linux/arm64",
            lists("linux/arm64/v8", "linux/arm64"),
        ),
        (
            "a second entry for the asked platform, by an alias",
            vec![held.clone(), listed(&gone, &on("x86_64"))],
            vec![&amd64],
            "linux/amd64",
            lists("linux/amd64/v1", "linux/amd64"),
        ),
        (
            "one digest under two platforms",
            vec![
                held.clone(),
                listed(&gone, &on("arm64")),
                listed(&gone, &on("amd64")),
            ],
            vec![&amd64],
            "linux/amd64",
            lists("linux/amd64/v1", "linux/amd64"),
        ),
        (
            "a platform with no OS, which Docker reads as linux",
            vec![
                held.clone(),
                listed(&gone, &serde_json::json!({ "architecture": "amd64" })),
            ],
            vec![&amd64],
            "linux/amd64",
            lists("linux/amd64/v1", "linux/amd64"),
        ),
        (
            "a digest of another kind, for another platform",
            vec![held.clone(), listed("md5:00", &on("arm64"))],
            vec![&amd64],
            "linux/amd64",
            "digest is not sha256: \"md5:00\"".to_string(),
        ),
        (
            "no platform",
            vec![held.clone(), serde_json::json!({ "digest": gone })],
            vec![&amd64],
            "linux/amd64",
            missing.clone(),
        ),
        (
            "a platform with no arch",
            vec![held, listed(&gone, &serde_json::json!({ "os": "linux" }))],
            vec![&amd64],
            "linux/amd64",
            missing.clone(),
        ),
        (
            "nothing held",
            vec![listed(&gone, &on("arm64"))],
            vec![],
            "linux/amd64",
            "the archive holds no image for linux/amd64: its index lists other platforms, whose \
             images the archive does not hold"
                .to_string(),
        ),
    ] {
        let archive = partial_save(tmp.path(), &entries, &images);
        let out = tmp.path().join("out");
        let err = run_for(&archive, &out, Some(&platform.parse().unwrap())).unwrap_err();
        assert_eq!(err.to_string(), says, "{what}");
    }
}

// An absent image of another variant that the flag allows is refused too. TASK-705: when a variant
// in the flag picks an image that the archive holds, the error says so.
#[test]
fn an_absent_variant_names_the_ones_that_the_archive_holds() {
    let tmp = tempfile::tempdir().unwrap();
    let arm = |variant: &str| serde_json::json!({ "os": "linux", "architecture": "arm", "variant": variant });
    let v7 = test_image_with(&arm("v7"), "v7");
    let entries = [
        listed(&digest_of(&v7.manifest), &arm("v7")),
        listed(&digest_of(b"gone"), &arm("v6")),
        listed(&digest_of(b"gone too"), &arm("v5")),
        // The same variant twice is named once.
        listed(&digest_of(&v7.manifest), &arm("v7")),
    ];
    let archive = partial_save(tmp.path(), &entries, &[&v7]);
    for (platform, hint) in [
        (
            "linux/arm",
            ". It holds \"linux/arm/v7\". Give the variant too",
        ),
        ("linux/arm/v6", ""),
    ] {
        let out = tmp.path().join("out");
        let err = run_for(&archive, &out, Some(&platform.parse().unwrap())).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "the archive's index lists a \"linux/arm/v6\" image, which matches {platform}, but \
                 the archive does not hold it: archive is missing blob sha256:{:?}{hint}",
                hex_of(b"gone")
            )
        );
    }

    // No variant in the flag picks an image that has none, and i386 has no default one.
    let plain = test_image("386", "held");
    let on = serde_json::json!({ "os": "linux", "architecture": "386" });
    let sse2 = serde_json::json!({ "os": "linux", "architecture": "386", "variant": "sse2" });
    let entries = [
        listed(&digest_of(b"gone"), &sse2),
        listed(&digest_of(&plain.manifest), &on),
    ];
    let archive = partial_save(tmp.path(), &entries, &[&plain]);
    let out = tmp.path().join("out");
    let err = run_for(&archive, &out, Some(&"linux/386".parse().unwrap())).unwrap_err();
    assert!(!err.to_string().contains("It holds"), "{err}");
}

// The other refusals stay with an absent image beside them.
#[test]
fn an_absent_image_hides_no_other_refusal() {
    let tmp = tempfile::tempdir().unwrap();
    let (one, two) = (test_image("amd64", "one"), test_image("amd64", "two"));
    let on = |arch: &str| serde_json::json!({ "os": "linux", "architecture": arch });
    let entry = |image: &TestImage| listed(&digest_of(&image.manifest), &on("amd64"));
    let gone = listed(&digest_of(b"gone"), &on("arm64"));
    let amd64: Platform = "linux/amd64".parse().unwrap();
    let out = tmp.path().join("out");

    let archive = partial_save(
        tmp.path(),
        &[gone.clone(), entry(&one), entry(&two)],
        &[&one, &two],
    );
    let err = run_for(&archive, &out, Some(&amd64))
        .unwrap_err()
        .to_string();
    assert!(err.starts_with("2 images in the archive match"), "{err}");

    // manifest.json names `two`, which the index does not list.
    let archive = partial_save(tmp.path(), &[gone.clone(), entry(&one)], &[&two, &one]);
    let err = run_for(&archive, &out, Some(&amd64))
        .unwrap_err()
        .to_string();
    assert!(err.contains("that index.json does not"), "{err}");

    let deep = serde_json::to_vec(&serde_json::json!({ "manifests": [entry(&one)] })).unwrap();
    let deep = TestImage {
        manifest: deep,
        ..test_image("amd64", "one")
    };
    let archive = partial_save(tmp.path(), &[gone, entry(&deep)], &[&one, &deep]);
    let err = run_for(&archive, &out, Some(&amd64))
        .unwrap_err()
        .to_string();
    assert!(err.contains("more than one level deep"), "{err}");
}

// TASK-807 (UNPACK-6): manifest.json can name one config in many items, and `unpack` read and
// parsed it for each. The other parse is of the config of the applied image.
#[test]
fn a_config_that_many_manifest_json_items_name_is_parsed_once() {
    let tmp = tempfile::tempdir().unwrap();
    let (shown, other) = (test_image("amd64", "shown"), test_image("s390x", "other"));
    let mut loaded = vec![loads(&shown)];
    loaded.extend(vec![loads(&other); 50]);
    let loaded = serde_json::json!(loaded);
    let archive = docker_save(tmp.path(), &[&shown, &other], &loaded, &[]);
    let before = CONFIG_PARSES.get();
    let report = run(&archive, &tmp.path().join("out")).unwrap();
    assert_eq!(CONFIG_PARSES.get() - before, 2);
    // Named once, however many items name it.
    assert_eq!(
        report.warnings[1..],
        [other_image_warning("beside", &[&other])]
    );
}

// TASK-849: with `--platform` and no platform in the index, each manifest's config decides, and
// `unpack` parsed a config again for each manifest that names it.
#[test]
fn a_config_that_many_manifests_name_is_parsed_once() {
    let tmp = tempfile::tempdir().unwrap();
    let shown = test_image("amd64", "shown");
    let shared = test_image("s390x", "shared");
    let mut manifest: serde_json::Value = serde_json::from_slice(&shared.manifest).unwrap();
    let mut blobs = vec![shown.manifest.clone(), shown.config, shown.layer];
    blobs.extend([shared.config, shared.layer]);
    let mut listed = vec![serde_json::json!({ "digest": digest_of(&shown.manifest) })];
    for n in 0..50 {
        manifest["annotations"] = serde_json::json!({ "n": n.to_string() });
        let manifest = serde_json::to_vec(&manifest).unwrap();
        listed.push(serde_json::json!({ "digest": digest_of(&manifest) }));
        blobs.push(manifest);
    }
    let index = serde_json::json!({ "manifests": listed });
    let refs: Vec<&[u8]> = blobs.iter().map(Vec::as_slice).collect();
    let archive = oci_archive(tmp.path(), &index, &refs);
    let before = CONFIG_PARSES.get();
    run_for(
        &archive,
        &tmp.path().join("out"),
        Some(&"linux/amd64".parse().unwrap()),
    )
    .unwrap();
    assert_eq!(CONFIG_PARSES.get() - before, 2);

    // Each of the 50 still counts as an image of its own.
    let err = run_for(
        &archive,
        &tmp.path().join("out"),
        Some(&"linux/s390x".parse().unwrap()),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("50 images"), "{err}");
}

// TASK-849: the platform choice, the manifest.json check and the diff IDs share one parse of the
// applied image's config. `Configs::platform` names the case in which a run that
// succeeds parses it twice.
#[test]
fn the_config_of_the_applied_image_is_parsed_once() {
    let amd64 = "linux/amd64".parse().unwrap();
    let image = test_image("amd64", "shown");
    for label in [None, Some("linux/amd64")] {
        for platform in [None, Some(&amd64)] {
            let tmp = tempfile::tempdir().unwrap();
            let loaded = serde_json::json!([loads(&image)]);
            let archive = docker_save_on(tmp.path(), &[(&image, label)], &loaded, &[]);
            let before = CONFIG_PARSES.get();
            run_for(&archive, &tmp.path().join("out"), platform).unwrap();
            assert_eq!(CONFIG_PARSES.get() - before, 1, "{label:?} {platform:?}");
        }
    }
}
