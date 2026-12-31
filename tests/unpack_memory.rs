//! `unpack` reads an archive file's blobs in place and spools only the layer it applies, plus a
//! piped archive's blobs (TASK-449, TASK-571): its peak memory stays far below the size of a large
//! blob or layer, and the spool sits beside the target, not in `$TMPDIR`.
//! Each case runs the built binary as a child and reads that child's own peak RSS from `wait4`.

// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping.
#![allow(clippy::disallowed_methods)]

use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

// The large blob or layer: 256 MiB. The bound on peak RSS is a quarter of it.
const BIG: u64 = 256 << 20;
const RSS_BOUND_KIB: i64 = 64 << 10;

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut hex = String::new();
    for b in bytes {
        write!(hex, "{b:02x}").unwrap();
    }
    hex
}

fn digest_of(mut r: impl Read) -> String {
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = r.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    hex(&hash.finalize())
}

// A scratch directory on the disk that holds `target/`, since `/tmp` is often RAM.
fn scratch() -> tempfile::TempDir {
    tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap()
}

// A layer tar of one file `name` holding `size` zero bytes.
fn layer_of<W: Write>(name: &str, size: u64, out: W) -> W {
    let mut ar = tar::Builder::new(out);
    let mut h = tar::Header::new_gnu();
    h.set_size(size);
    h.set_mode(0o644);
    ar.append_data(&mut h, name, std::io::repeat(0).take(size))
        .unwrap();
    ar.into_inner().unwrap()
}

fn json_blob(value: &serde_json::Value) -> (String, Vec<u8>) {
    let bytes = serde_json::to_vec(value).unwrap();
    (digest_of(&bytes[..]), bytes)
}

// The config of an image of one layer, by the digest of that layer once decompressed.
fn config_of(diff_id: &str) -> (String, Vec<u8>) {
    let ids = [format!("sha256:{diff_id}")];
    json_blob(&serde_json::json!({ "rootfs": { "type": "layers", "diff_ids": ids } }))
}

// An OCI archive at `path`: index.json, then each small blob, then one blob of `big_size` zero
// bytes under `big_digest` (zero bytes stream, so the fixture is never in memory).
fn write_archive(
    path: &Path,
    index: &serde_json::Value,
    small: &[(String, Vec<u8>)],
    big: Option<(&str, &Path)>,
) {
    let mut ar = tar::Builder::new(std::io::BufWriter::new(
        std::fs::File::create(path).unwrap(),
    ));
    let mut add = |name: &str, size: u64, body: &mut dyn Read| {
        let mut h = tar::Header::new_gnu();
        h.set_size(size);
        h.set_mode(0o644);
        ar.append_data(&mut h, name, body).unwrap();
    };
    let index = serde_json::to_vec(index).unwrap();
    add("index.json", index.len() as u64, &mut &index[..]);
    for (digest, bytes) in small {
        add(
            &format!("blobs/sha256/{digest}"),
            bytes.len() as u64,
            &mut &bytes[..],
        );
    }
    if let Some((digest, file)) = big {
        let size = std::fs::metadata(file).unwrap().len();
        add(
            &format!("blobs/sha256/{digest}"),
            size,
            &mut std::fs::File::open(file).unwrap(),
        );
    }
    ar.into_inner().unwrap().flush().unwrap();
}

// Run `scratchsmith unpack` with `args` and return its peak RSS in KiB, its exit code and its
// standard error. `wait4` reaps the child, which `Child::wait` cannot do and also return its rusage.
// A posix_spawn'd child's ru_maxrss includes this process's peak, so fixtures here stay streamed.
#[allow(clippy::zombie_processes)]
fn measured_unpack(args: &[&str], dir: &Path, env: &[(&str, &str)]) -> (i64, i32, String) {
    let stderr = dir.join("stderr");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
    cmd.arg("unpack")
        .args(args)
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(&stderr).unwrap());
    for (k, v) in env {
        cmd.env(k, v);
    }
    let child = cmd.spawn().unwrap();
    let pid = libc::pid_t::try_from(child.id()).unwrap();
    let mut status = 0;
    // SAFETY: plain out-parameters; the child is ours and not yet reaped.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    let got = unsafe { libc::wait4(pid, &raw mut status, 0, &raw mut usage) };
    assert_eq!(got, pid, "wait4: {}", std::io::Error::last_os_error());
    let stderr = std::fs::read_to_string(&stderr).unwrap();
    assert!(libc::WIFEXITED(status), "unpack was killed: {stderr}");
    (usage.ru_maxrss, libc::WEXITSTATUS(status), stderr)
}

// As `measured_unpack`, for a run that must succeed.
fn unpack_peak_rss(args: &[&str], dir: &Path, env: &[(&str, &str)]) -> i64 {
    let (rss, code, stderr) = measured_unpack(args, dir, env);
    assert_eq!(code, 0, "unpack failed: {stderr}");
    rss
}

// Unpack an archive of one gzip `layer`, which must be refused with `want` within the bound.
fn assert_refused_in_little_memory(layer: impl FnOnce(&mut dyn Write), want: &str) {
    let tmp = scratch();
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    layer(&mut enc);
    let gz = enc.finish().unwrap();
    let gz_digest = digest_of(&gz[..]);
    let config = config_of(&digest_of(flate2::read::MultiGzDecoder::new(&gz[..])));
    let manifest = json_blob(&serde_json::json!({
        "config": { "digest": format!("sha256:{}", config.0) },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
            "digest": format!("sha256:{gz_digest}"),
        }],
    }));
    let index =
        serde_json::json!({ "manifests": [{ "digest": format!("sha256:{}", manifest.0) }] });
    let archive = tmp.path().join("img.tar");
    write_archive(&archive, &index, &[manifest, config, (gz_digest, gz)], None);
    let dest = tmp.path().join("out");
    let args = [archive.to_str().unwrap(), dest.to_str().unwrap()];
    let (rss, code, stderr) = measured_unpack(&args, tmp.path(), &[]);
    assert_eq!(code, 1, "{stderr}");
    assert!(stderr.contains(want), "{stderr}");
    assert!(
        rss < RSS_BOUND_KIB,
        "peak RSS {rss} KiB, bound {RSS_BOUND_KIB} KiB"
    );
}

// TASK-807: tar read a long name whole, and only then was its length checked.
#[test]
fn a_large_long_name_in_a_layer_is_not_held_in_memory() {
    assert_refused_in_little_memory(
        |out| {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::GNULongName);
            h.set_size(BIG);
            h.set_cksum();
            out.write_all(h.as_bytes()).unwrap();
            std::io::copy(&mut std::io::repeat(b'a').take(BIG), out).unwrap();
        },
        "refusing a GNU long name of 268435456 bytes",
    );
}

// TASK-807: the scan copied the path of every directory above an entry.
#[test]
fn a_deep_path_in_a_layer_does_not_multiply_in_memory() {
    assert_refused_in_little_memory(
        |out| {
            let mut ar = tar::Builder::new(out);
            let mut h = tar::Header::new_gnu();
            h.set_size(0);
            let deep = format!("{}f", "a/".repeat(20_000));
            ar.append_data(&mut h, deep, &b""[..]).unwrap();
            ar.finish().unwrap();
        },
        "names more than 1024 parent directories",
    );
}

// TASK-807: under the limit of directories, the paths above 16 whiteouts of 64 KiB held 512 MiB
// when the check copied each. It reads whiteouts in order, so the last one, which names a file of
// the same layer, refuses the layer only after the others.
#[test]
fn long_whiteouts_under_the_limits_do_not_multiply_in_memory() {
    assert_refused_in_little_memory(
        |out| {
            let mut ar = tar::Builder::new(out);
            for n in 0..16 {
                let mut h = tar::Header::new_gnu();
                h.set_size(0);
                let part = format!("{n:02}{}/", "a".repeat(60));
                ar.append_data(&mut h, format!("{}.wh.f", part.repeat(1024)), &b""[..])
                    .unwrap();
            }
            let mut h = tar::Header::new_gnu();
            h.set_size(0);
            ar.append_data(&mut h, "00/.wh.x", &b""[..]).unwrap();
            let mut h = tar::Header::new_gnu();
            h.set_size(0);
            ar.append_data(&mut h, "00/x", &b""[..]).unwrap();
            ar.finish().unwrap();
        },
        "both deletes",
    );
}

#[test]
fn a_large_unselected_platform_blob_is_not_held_in_memory() {
    let tmp = scratch();
    let small_layer = layer_of("small", 1, Vec::new());
    let small_digest = digest_of(&small_layer[..]);
    let big_layer = tmp.path().join("big.layer");
    layer_of(
        "big",
        BIG,
        std::io::BufWriter::new(std::fs::File::create(&big_layer).unwrap()),
    )
    .flush()
    .unwrap();
    let big_digest = digest_of(std::fs::File::open(&big_layer).unwrap());
    let tar = "application/vnd.oci.image.layer.v1.tar";
    let (small_config, big_config) = (config_of(&small_digest), config_of(&big_digest));
    let manifest = |config: &str, digest: &str| {
        json_blob(&serde_json::json!({
            "config": { "digest": format!("sha256:{config}") },
            "layers": [{ "mediaType": tar, "digest": format!("sha256:{digest}") }],
        }))
    };
    let amd64 = manifest(&small_config.0, &small_digest);
    let arm64 = manifest(&big_config.0, &big_digest);
    let index = serde_json::json!({ "manifests": [
        { "digest": format!("sha256:{}", amd64.0),
          "platform": { "os": "linux", "architecture": "amd64" } },
        { "digest": format!("sha256:{}", arm64.0),
          "platform": { "os": "linux", "architecture": "arm64" } },
    ]});
    let archive = tmp.path().join("img.tar");
    write_archive(
        &archive,
        &index,
        &[
            amd64,
            arm64,
            small_config,
            big_config,
            (small_digest, small_layer),
        ],
        Some((&big_digest, &big_layer)),
    );
    let dest = tmp.path().join("out");
    let rss = unpack_peak_rss(
        &[
            "--platform",
            "linux/amd64",
            archive.to_str().unwrap(),
            dest.to_str().unwrap(),
        ],
        tmp.path(),
        &[],
    );
    assert!(dest.join("small").is_file());
    assert!(
        rss < RSS_BOUND_KIB,
        "peak RSS {rss} KiB with an unselected {BIG}-byte blob, bound {RSS_BOUND_KIB} KiB"
    );
}

#[test]
fn a_selected_gzip_layer_is_not_inflated_in_memory() {
    let tmp = scratch();
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    layer_of("big", BIG, &mut enc);
    let gz = enc.finish().unwrap();
    let gz_digest = digest_of(&gz[..]);
    let config = config_of(&digest_of(flate2::read::MultiGzDecoder::new(&gz[..])));
    let manifest = json_blob(&serde_json::json!({
        "config": { "digest": format!("sha256:{}", config.0) },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
            "digest": format!("sha256:{gz_digest}"),
        }],
    }));
    let index =
        serde_json::json!({ "manifests": [{ "digest": format!("sha256:{}", manifest.0) }] });
    let archive = tmp.path().join("img.tar");
    write_archive(&archive, &index, &[manifest, config, (gz_digest, gz)], None);
    let dest = tmp.path().join("out");
    let rss = unpack_peak_rss(
        &[archive.to_str().unwrap(), dest.to_str().unwrap()],
        tmp.path(),
        &[],
    );
    assert_eq!(std::fs::metadata(dest.join("big")).unwrap().len(), BIG);
    assert!(
        rss < RSS_BOUND_KIB,
        "peak RSS {rss} KiB with a layer that inflates to {BIG} bytes, bound {RSS_BOUND_KIB} KiB"
    );
}

#[test]
fn the_spool_is_beside_the_target_not_in_tmpdir() {
    let tmp = scratch();
    let layer = layer_of("f", 3, Vec::new());
    let layer_digest = digest_of(&layer[..]);
    let config = config_of(&layer_digest);
    let manifest = json_blob(&serde_json::json!({
        "config": { "digest": format!("sha256:{}", config.0) },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": format!("sha256:{layer_digest}"),
        }],
    }));
    let index =
        serde_json::json!({ "manifests": [{ "digest": format!("sha256:{}", manifest.0) }] });
    let archive = tmp.path().join("img.tar");
    write_archive(
        &archive,
        &index,
        &[manifest, config, (layer_digest, layer)],
        None,
    );
    // A TMPDIR that does not exist, so a spool there fails the unpack, as root too.
    let unwritable: PathBuf = tmp.path().join("no-tmp/missing");
    let dest = tmp.path().join("out");
    unpack_peak_rss(
        &[archive.to_str().unwrap(), dest.to_str().unwrap()],
        tmp.path(),
        &[("TMPDIR", unwritable.to_str().unwrap())],
    );
    assert_eq!(std::fs::read(dest.join("f")).unwrap(), [0, 0, 0]);
}

// TASK-807: the scan kept a record of each directory above an entry or a whiteout. 3,000 of them,
// each beneath 1,023 directories of its own, are 6 MiB of text and made 3 million records. The
// whiteout at the image root is read last, and refuses the layer.
#[test]
fn many_deep_paths_under_the_limits_do_not_multiply_in_memory() {
    for name in ["f", ".wh.f"] {
        assert_refused_in_little_memory(
            |out| {
                let mut ar = tar::Builder::new(out);
                let mut put = |name: &str| {
                    let mut h = tar::Header::new_gnu();
                    h.set_size(0);
                    ar.append_data(&mut h, name, &b""[..]).unwrap();
                };
                for n in 0..3000 {
                    put(&format!("{n}/{}{name}", "a/".repeat(1022)));
                }
                put(".wh..wh..opq");
                ar.finish().unwrap();
            },
            "an opaque whiteout at the image root",
        );
    }
}

// TASK-849: `--platform` does not keep the parsed configs. The 32 configs are over 12 MiB of text,
// and well over the bound once parsed, as `unpack` reads their diff IDs.
#[test]
fn many_different_configs_are_not_held_in_memory() {
    let tmp = scratch();
    let layer = layer_of("f", 1, Vec::new());
    let layer_digest = digest_of(&layer[..]);
    let mut blobs = Vec::new();
    let mut listed = Vec::new();
    for n in 0..=32 {
        let (arch, more) = if n == 0 {
            ("amd64", 0)
        } else {
            ("s390x", 40_000)
        };
        let mut diff_ids = vec![format!("sha256:{layer_digest}")];
        diff_ids.extend((0..more).map(|id| format!("{n}-{id}")));
        let config = json_blob(&serde_json::json!({
            "os": "linux",
            "architecture": arch,
            "rootfs": { "type": "layers", "diff_ids": diff_ids },
        }));
        let manifest = json_blob(&serde_json::json!({
            "config": { "digest": format!("sha256:{}", config.0) },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": format!("sha256:{layer_digest}"),
            }],
        }));
        listed.push(serde_json::json!({ "digest": format!("sha256:{}", manifest.0) }));
        blobs.extend([config, manifest]);
    }
    blobs.push((layer_digest, layer));
    let archive = tmp.path().join("img.tar");
    write_archive(
        &archive,
        &serde_json::json!({ "manifests": listed }),
        &blobs,
        None,
    );
    let dest = tmp.path().join("out");
    let rss = unpack_peak_rss(
        &[
            "--platform",
            "linux/amd64",
            archive.to_str().unwrap(),
            dest.to_str().unwrap(),
        ],
        tmp.path(),
        &[],
    );
    assert!(dest.join("f").is_file());
    assert!(
        rss < RSS_BOUND_KIB,
        "peak RSS {rss} KiB with 32 configs, bound {RSS_BOUND_KIB} KiB"
    );
}

// Write an archive of one plain linux/amd64 image and 24 images for `arch`, each with its own
// variant of 3 MiB in its config. The index gives no platform. The archive is written one config at a
// time, so it does not count in the child's peak.
fn write_long_variants(archive: &Path, arch: &str) {
    let mut ar = tar::Builder::new(std::io::BufWriter::new(
        std::fs::File::create(archive).unwrap(),
    ));
    let mut add = |name: &str, bytes: &[u8]| {
        let mut h = tar::Header::new_gnu();
        h.set_size(bytes.len() as u64);
        h.set_mode(0o644);
        ar.append_data(&mut h, name, bytes).unwrap();
    };
    let layer = layer_of("f", 1, Vec::new());
    let layer_digest = digest_of(&layer[..]);
    add(&format!("blobs/sha256/{layer_digest}"), &layer);
    let mut listed = Vec::new();
    let mut loaded = Vec::new();
    for n in 0..=24 {
        let (arch, variant) = if n == 0 {
            ("amd64", String::new())
        } else {
            (arch, format!("{n}{}", "v".repeat(3 << 20)))
        };
        let config = json_blob(&serde_json::json!({
            "os": "linux",
            "architecture": arch,
            "variant": variant,
            "author": n.to_string(),
            "rootfs": { "type": "layers", "diff_ids": [format!("sha256:{layer_digest}")] },
        }));
        let manifest = json_blob(&serde_json::json!({
            "config": { "digest": format!("sha256:{}", config.0) },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": format!("sha256:{layer_digest}"),
            }],
        }));
        for (digest, bytes) in [&config, &manifest] {
            add(&format!("blobs/sha256/{digest}"), bytes);
        }
        listed.push(serde_json::json!({ "digest": format!("sha256:{}", manifest.0) }));
        loaded.push(serde_json::json!({
            "Config": format!("blobs/sha256/{}", config.0),
            "Layers": [format!("blobs/sha256/{layer_digest}")],
        }));
    }
    let index = serde_json::json!({ "manifests": listed });
    add("index.json", &serde_json::to_vec(&index).unwrap());
    add("manifest.json", &serde_json::to_vec(&loaded).unwrap());
    ar.into_inner().unwrap().flush().unwrap();
}

// TASK-849: a config can hold a platform string of almost 4 MiB, and an archive any number of configs.
// The check of manifest.json holds none of them, and `--platform` only the start of the first few that
// do not match, for its error.
#[test]
fn the_long_platform_strings_of_many_configs_are_not_held() {
    let tmp = scratch();
    let archive = tmp.path().join("img.tar");
    write_long_variants(&archive, "s390x");
    let mut peaks = Vec::new();
    for (dest, platform) in [
        ("first", &[][..]),
        ("asked", &["--platform", "linux/amd64"]),
    ] {
        let dest = tmp.path().join(dest);
        let mut args = platform.to_vec();
        args.extend([archive.to_str().unwrap(), dest.to_str().unwrap()]);
        peaks.push(unpack_peak_rss(&args, tmp.path(), &[]));
        assert!(dest.join("f").is_file(), "{platform:?}");
    }
    assert!(
        peaks.iter().all(|rss| *rss < RSS_BOUND_KIB),
        "peak RSS {peaks:?} KiB without and with --platform, bound {RSS_BOUND_KIB} KiB"
    );
}

// TASK-849: each image that `--platform` matches keeps its platform for the error, 72 MiB here. A
// second copy of each would pass the bound.
#[test]
fn the_long_platform_string_of_a_match_is_held_once() {
    const BOUND_KIB: i64 = 128 << 10;
    let tmp = scratch();
    let archive = tmp.path().join("img.tar");
    write_long_variants(&archive, "amd64");
    let dest = tmp.path().join("out");
    let args = [
        "--platform",
        "linux/amd64",
        archive.to_str().unwrap(),
        dest.to_str().unwrap(),
    ];
    let (rss, code, stderr) = measured_unpack(&args, tmp.path(), &[]);
    assert_eq!(code, 1, "{stderr}");
    assert!(
        stderr.contains("25 images in the archive match"),
        "{stderr}"
    );
    assert!(rss < BOUND_KIB, "peak RSS {rss} KiB, bound {BOUND_KIB} KiB");
}

// An archive for `--platform linux/amd64`: one plain image, and beside it 24 blobs that `blob` makes, one
// at a time, as in `write_long_variants`. With `matches`, the index gives them that platform too.
fn write_large_manifests(archive: &Path, matches: bool, blob: impl Fn(usize, &str) -> String) {
    let mut ar = tar::Builder::new(std::io::BufWriter::new(
        std::fs::File::create(archive).unwrap(),
    ));
    let mut add = |name: &str, bytes: &[u8]| {
        let mut h = tar::Header::new_gnu();
        h.set_size(bytes.len() as u64);
        h.set_mode(0o644);
        ar.append_data(&mut h, name, bytes).unwrap();
        name.replace("blobs/sha256/", "sha256:")
    };
    let mut add_blob = |bytes: &[u8]| add(&format!("blobs/sha256/{}", digest_of(bytes)), bytes);
    let layer = add_blob(&layer_of("f", 1, Vec::new()));
    let config = add_blob(&config_of(&layer["sha256:".len()..]).1);
    let media = "application/vnd.oci.image.layer.v1.tar";
    let image = format!(
        r#""config":{{"digest":"{config}"}},"layers":[{{"mediaType":"{media}","digest":"{layer}"}}]"#
    );
    let platform = serde_json::json!({ "os": "linux", "architecture": "amd64" });
    let mut listed = Vec::new();
    for n in 0..=24 {
        let bytes = if n == 0 {
            format!("{{{image}}}")
        } else {
            blob(n, &image)
        };
        let mut descriptor = serde_json::json!({ "digest": add_blob(bytes.as_bytes()) });
        if n == 0 || matches {
            descriptor["platform"] = platform.clone();
        }
        listed.push(descriptor);
    }
    let index = serde_json::json!({ "manifests": listed });
    add("index.json", &serde_json::to_vec(&index).unwrap());
    ar.into_inner().unwrap().flush().unwrap();
}

// `--platform` parses the image indexes that index.json names one at a time, and of the manifests that
// match, it keeps one. Each takes far more memory parsed than in the archive.
#[test]
fn many_nested_indexes_or_matches_are_not_held_in_memory() {
    let tmp = scratch();
    // Each is absent and for another platform, so it is skipped.
    let absent = format!(
        r#"{{"digest":"sha256:{}","platform":{{"os":"linux","architecture":"s390x"}}}}"#,
        "0".repeat(64)
    );
    let nested = |n: usize, _: &str| {
        let children = format!("{absent},").repeat(4_000);
        format!(r#"{{"n":{n},"manifests":[{children}{absent}]}}"#)
    };
    let matching = |n: usize, image: &str| {
        // More layers, which `unpack` keeps.
        let image = image.strip_suffix(']').unwrap();
        let empty = ",{}".repeat(100_000);
        format!(r#"{{"n":{n},{image}{empty}]}}"#)
    };
    write_large_manifests(&tmp.path().join("nested"), false, nested);
    write_large_manifests(&tmp.path().join("matching"), true, matching);
    for (name, want) in [("nested", 0), ("matching", 1)] {
        let archive = tmp.path().join(name);
        let dest = tmp.path().join("out");
        let args = [
            "--platform",
            "linux/amd64",
            archive.to_str().unwrap(),
            dest.to_str().unwrap(),
        ];
        let (rss, code, stderr) = measured_unpack(&args, tmp.path(), &[]);
        assert_eq!(code, want, "{name}: {stderr}");
        assert!(want == 0 || stderr.contains("25 images in the archive match"));
        assert!(rss < RSS_BOUND_KIB, "{name}: peak RSS {rss} KiB");
    }
}

// TASK-1139: a config or manifest of almost 4 MiB of tiny objects took over 500 MiB.
#[test]
fn json_that_unpack_does_not_read_is_not_held_in_memory() {
    let tmp = scratch();
    let layer = layer_of("f", 1, Vec::new());
    let layer_digest = digest_of(&layer[..]);
    let blob = |json: String, large: bool| {
        let bytes = if large {
            let unread = r#"{"":0},"#.repeat(590_000);
            let start = json.strip_suffix('}').unwrap();
            format!(r#"{start},"unread":[{unread}0]}}"#).into_bytes()
        } else {
            json.into_bytes()
        };
        (digest_of(&bytes[..]), bytes)
    };
    for large in ["config", "manifest"] {
        let config = format!(r#"{{"rootfs":{{"diff_ids":["sha256:{layer_digest}"]}}}}"#);
        let config = blob(config, large == "config");
        let media = "application/vnd.oci.image.layer.v1.tar";
        let layers = format!(r#"[{{"mediaType":"{media}","digest":"sha256:{layer_digest}"}}]"#);
        let manifest = format!(
            r#"{{"config":{{"digest":"sha256:{}"}},"layers":{layers}}}"#,
            config.0
        );
        let manifest = blob(manifest, large == "manifest");
        let index = serde_json::json!({
            "manifests": [{ "digest": format!("sha256:{}", manifest.0) }]
        });
        let archive = tmp.path().join("img.tar");
        let blobs = [config, manifest, (layer_digest.clone(), layer.clone())];
        write_archive(&archive, &index, &blobs, None);
        let dest = tmp.path().join(large);
        let args = [archive.to_str().unwrap(), dest.to_str().unwrap()];
        let rss = unpack_peak_rss(&args, tmp.path(), &[]);
        assert!(dest.join("f").is_file());
        assert!(rss < RSS_BOUND_KIB, "{large}: peak RSS {rss} KiB");
    }
}
