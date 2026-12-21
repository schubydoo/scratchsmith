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

// Run `scratchsmith unpack` with `args` and return its peak RSS in KiB, asserting it succeeded.
// `wait4` reaps the child, which `Child::wait` cannot do and also return its rusage.
// A posix_spawn'd child's ru_maxrss includes this process's peak, so fixtures here stay streamed.
#[allow(clippy::zombie_processes)]
fn unpack_peak_rss(args: &[&str], dir: &Path, env: &[(&str, &str)]) -> i64 {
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
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "unpack failed: {}",
        std::fs::read_to_string(&stderr).unwrap()
    );
    usage.ru_maxrss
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
    let manifest = |digest: &str| {
        json_blob(&serde_json::json!({
            "layers": [{ "mediaType": tar, "digest": format!("sha256:{digest}") }],
        }))
    };
    let amd64 = manifest(&small_digest);
    let arm64 = manifest(&big_digest);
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
        &[amd64, arm64, (small_digest, small_layer)],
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
    let manifest = json_blob(&serde_json::json!({
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
            "digest": format!("sha256:{gz_digest}"),
        }],
    }));
    let index =
        serde_json::json!({ "manifests": [{ "digest": format!("sha256:{}", manifest.0) }] });
    let archive = tmp.path().join("img.tar");
    write_archive(&archive, &index, &[manifest, (gz_digest, gz)], None);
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
    let manifest = json_blob(&serde_json::json!({
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": format!("sha256:{layer_digest}"),
        }],
    }));
    let index =
        serde_json::json!({ "manifests": [{ "digest": format!("sha256:{}", manifest.0) }] });
    let archive = tmp.path().join("img.tar");
    write_archive(&archive, &index, &[manifest, (layer_digest, layer)], None);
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
