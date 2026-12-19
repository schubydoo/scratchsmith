#![no_main]
// The clippy.toml bans guard production code: a fuzz input's throwaway dir needs no owner-only
// mode. The allow also covers escape_debug, which no fuzz target calls.
#![allow(clippy::disallowed_methods)]
//! Fuzz the OCI-archive unpacker (`unpack::run`, and `unpack::run_for` with a platform) with
//! STRUCTURED input. The raw-bytes `unpack` target rarely forms a valid archive, so it only exercises the outer tar/gzip/JSON
//! parse. This harness assembles a real OCI-layout archive from arbitrary layers — regular
//! files, directories, symlinks (whose targets may escape), whiteouts (`.wh.` and opaque),
//! GNU sparse entries (in a layer, and rarely a sparse `index.json` in the archive), rarely an
//! entry or a hard link with a `..` part, rarely a second `index.json`, rarely a `docker save`
//! manifest.json that agrees or names another image, gzip layers split into
//! two members, bytes after a layer's end marker, chosen media types, an optional digest tamper,
//! and an optional image-index manifest — so the fuzzer reaches the layer application, whiteout
//! deletion, path-containment, digest verification, and media dispatch that the raw target
//! cannot. It asserts no panic, and that no error it returns can break a line of output. A run
//! that succeeds must have extracted every entry it was given, and must have been given no
//! sparse or `..` entry, no bytes after a layer's end and no second `index.json`. Some inputs
//! go through a pipe, so `read_archive` also takes its pipe path: the blob spool, and a layer
//! read back from it.

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};
use std::io::Write as _;
use std::os::fd::AsRawFd as _;
use std::path::{Path, PathBuf};

#[derive(Arbitrary, Debug)]
struct Spec {
    layers: Vec<LayerSpec>,
    // Rare on purpose: a tampered blob makes `read_archive` bail before any layer runs, so
    // keep it to ~1 in 32 inputs and let the rest reach the layer/whiteout code.
    tamper: u8,
    include_dir_entry: bool,
    // Make the top manifest an image index (no `layers`) — exercises the index-detect branch.
    manifest_is_index: bool,
    // Rare on purpose (like `tamper`): drop the first layer's `digest` field so unpack's
    // "layer descriptor has no digest" error path runs, without starving the happy path.
    drop_first_digest: u8,
    // Rare on purpose (like `tamper`): a GNU sparse `index.json` ahead of the real one, which
    // `read_archive` must refuse before reading, because tar fills its hole with zeros of any
    // claimed size. A sparse blob name is refused the same way.
    sparse_index: u8,
    // Rare on purpose (like `tamper`): a second, regular index.json, stored as `index.json` or
    // `./index.json`, which `read_archive` must refuse rather than keep the last one.
    second_index: u8,
    // Rare on purpose (like `tamper`): a `docker save` manifest.json that lists the applied
    // image, which still unpacks, or another image the index does not list, which unpack must
    // refuse, because `docker load` reads manifest.json.
    docker_manifest: u8,
    // A platform for the applied manifest and a second descriptor after it, so unpack warns
    // about the one it skips. The warning quotes this text, so it must stay on one line.
    platform: Option<String>,
    // Also unpack with `--platform` (`unpack::run_for`): the index's own platform when it
    // parses as one, else `linux/amd64`, so both the match and the refusal run.
    select: bool,
    // Feed the archive through a pipe, not a file, so the blobs go to the spool.
    piped: bool,
}

#[derive(Arbitrary, Debug)]
struct LayerSpec {
    entries: Vec<EntrySpec>,
    media: Media,
    // Where a gzip layer splits into a second member, which unpack must read too.
    split: u16,
    // Rare on purpose (like `tamper`): a byte after the tar's end marker, which unpack must
    // refuse, because a reader that skips zero blocks would find it.
    trail: u8,
    // Rare on purpose (like `tamper`): an entry with a `..` part, or a hard link whose name climbs
    // above the root, after the others, which unpack must refuse. The unit tests check that
    // the refusal comes before the layer's whiteouts delete anything.
    dotdot: u8,
}

// What one layer's tar holds, for the check after a run that succeeds.
struct Built {
    tar: Vec<u8>,
    // Entries the extraction writes: every one but a `.wh.` marker.
    extracted: usize,
    // A sparse entry, which unpack must refuse before it writes anything.
    sparse: bool,
    // An entry with a `..` part, or a hard link above the root, which unpack must refuse.
    dotdot: bool,
}

#[derive(Arbitrary, Debug)]
struct EntrySpec {
    path: String,
    kind: Kind,
}

#[derive(Arbitrary, Debug)]
enum Kind {
    File(Vec<u8>),
    Dir,
    Symlink(String),
    Whiteout,
    Opaque,
    // GNU sparse: `data` stored at `offset`, then a hole of `tail` bytes, which the layer's
    // extraction expands.
    Sparse {
        data: Vec<u8>,
        offset: u16,
        tail: u16,
    },
}

#[derive(Arbitrary, Debug)]
enum Media {
    Gzip,
    Tar,
    Unsupported, // a valid tar blob but a media type unpack must reject
}

// One safe relative path component set: alphanumerics plus `.-_`, at most six short
// components, never empty / `.` / `..`, so `tar` accepts it (it refuses `..`) and paths
// collide across layers (small alphabet) to make whiteouts hit real files.
fn rel(raw: &str) -> String {
    let parts: Vec<String> = raw
        .split('/')
        .filter_map(|c| {
            let c: String = c
                .chars()
                .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '.' || *ch == '-' || *ch == '_')
                .take(8)
                .collect();
            if c.is_empty() || c == "." || c == ".." {
                None
            } else {
                Some(c)
            }
        })
        .take(6)
        .collect();
    if parts.is_empty() {
        "x".into()
    } else {
        parts.join("/")
    }
}

// Split a relative path into (dir, last) so a whiteout marker can be built beside its target.
fn dir_and_base(path: &str) -> (String, String) {
    match path.rsplit_once('/') {
        Some((d, b)) => (format!("{d}/"), b.to_string()),
        None => (String::new(), path.to_string()),
    }
}

// An opaque marker's directory. One at the root refuses the layer, so keep it off the root and
// let the rest of the layer run.
fn opaque_dir(path: &str) -> String {
    match dir_and_base(path).0 {
        d if d.is_empty() => "o/".into(),
        d => d,
    }
}

fn hex(d: impl AsRef<[u8]>) -> String {
    use std::fmt::Write as _;
    d.as_ref().iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn header(size: u64, kind: tar::EntryType) -> tar::Header {
    let mut h = tar::Header::new_gnu();
    h.set_size(size);
    // A directory needs the execute bit or a non-root run cannot descend into it, and the
    // layer aborts before the interesting entries.
    h.set_mode(if kind == tar::EntryType::Directory {
        0o755
    } else {
        0o644
    });
    h.set_entry_type(kind);
    h
}

fn put_file(ar: &mut tar::Builder<Vec<u8>>, name: &str, data: &[u8]) {
    let mut h = header(data.len() as u64, tar::EntryType::Regular);
    h.set_cksum();
    let _ = ar.append_data(&mut h, name, data);
}

// As `put_file`, but the name goes into the header as written: the tar builder drops a
// leading `./`, which some layout writers store.
fn put_raw_name(ar: &mut tar::Builder<Vec<u8>>, name: &str, data: &[u8]) {
    let mut h = header(data.len() as u64, tar::EntryType::Regular);
    h.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
    h.set_cksum();
    let _ = ar.append(&h, data);
}

// A hard link whose name goes into the header as written: the tar builder refuses a `..` one.
fn put_raw_link(ar: &mut tar::Builder<Vec<u8>>, name: &str, target: &str) {
    let mut h = header(0, tar::EntryType::Link);
    let _ = h.set_path(name);
    h.as_old_mut().linkname[..target.len()].copy_from_slice(target.as_bytes());
    h.set_cksum();
    let _ = ar.append(&h, &b""[..]);
}

// Build one layer's uncompressed tar from its entries. Best-effort: a rejected entry is
// skipped, never fatal.
fn layer_tar(spec: &LayerSpec) -> Built {
    let mut ar = tar::Builder::new(Vec::new());
    let (mut extracted, mut sparse) = (0, false);
    for e in spec.entries.iter().take(12) {
        let base = rel(&e.path);
        // The name the entry is stored under, as unpack reads it.
        let stored = match &e.kind {
            Kind::Whiteout => {
                let (dir, b) = dir_and_base(&base);
                format!("{dir}.wh.{b}")
            }
            Kind::Opaque => format!("{}.wh..wh..opq", opaque_dir(&base)),
            _ => base.clone(),
        };
        let appended = match &e.kind {
            Kind::File(body) => {
                let body = &body[..body.len().min(256)];
                let mut h = header(body.len() as u64, tar::EntryType::Regular);
                h.set_cksum();
                ar.append_data(&mut h, &base, body)
            }
            Kind::Dir => {
                let mut h = header(0, tar::EntryType::Directory);
                h.set_cksum();
                ar.append_data(&mut h, format!("{base}/"), &b""[..])
            }
            Kind::Symlink(target) => {
                // The link target may escape (`../..`, `/etc`) — that is the case the
                // whiteout containment check must survive.
                let t: String = target
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(48)
                    .collect();
                let mut h = header(0, tar::EntryType::Symlink);
                let r = h.set_link_name(if t.is_empty() { "/tmp" } else { &t });
                h.set_cksum();
                r.and_then(|_| ar.append_data(&mut h, &base, &b""[..]))
            }
            Kind::Whiteout => {
                let (dir, b) = dir_and_base(&base);
                let mut h = header(0, tar::EntryType::Regular);
                h.set_cksum();
                ar.append_data(&mut h, format!("{dir}.wh.{b}"), &b""[..])
            }
            Kind::Opaque => {
                let dir = opaque_dir(&base);
                let mut h = header(0, tar::EntryType::Regular);
                h.set_cksum();
                ar.append_data(&mut h, format!("{dir}.wh..wh..opq"), &b""[..])
            }
            Kind::Sparse { data, offset, tail } => {
                let data = &data[..data.len().min(256)];
                let real = u64::from(*offset) + data.len() as u64 + u64::from(*tail);
                append_sparse(&mut ar, &base, data, (*offset).into(), real)
            }
        };
        if appended.is_ok() {
            sparse |= matches!(e.kind, Kind::Sparse { .. });
            let marker = stored
                .rsplit('/')
                .next()
                .is_some_and(|n| n.starts_with(".wh."));
            extracted += usize::from(!marker);
        }
    }
    let dotdot = matches!(spec.dotdot % 16, 5 | 6);
    if spec.dotdot % 16 == 5 {
        put_raw_name(&mut ar, "a/../../b", b"");
    } else if dotdot {
        put_raw_link(&mut ar, "b", "a/../../b");
    }
    let mut tar = ar.into_inner().unwrap_or_default();
    if spec.trail % 16 == 3 {
        tar.push(spec.trail);
    }
    Built {
        tar,
        extracted,
        sparse,
        dotdot,
    }
}

// A GNU sparse entry: `data` at `offset`, and a hole up to `real` bytes. The map ends with a
// zero-length block at `real`, as GNU tar writes it. `append_data` cannot build one, so set the
// header fields by hand.
fn append_sparse(
    ar: &mut tar::Builder<Vec<u8>>,
    name: &str,
    data: &[u8],
    offset: u64,
    real: u64,
) -> std::io::Result<()> {
    let mut h = header(data.len() as u64, tar::EntryType::GNUSparse);
    h.set_path(name)?;
    if let Some(gnu) = h.as_gnu_mut() {
        gnu.set_real_size(real);
        let mut blocks = gnu.sparse.iter_mut();
        if !data.is_empty() {
            if let Some(b) = blocks.next() {
                b.set_offset(offset);
                b.set_length(data.len() as u64);
            }
        }
        if let Some(b) = blocks.next() {
            b.set_offset(real);
            b.set_length(0);
        }
    }
    h.set_cksum();
    ar.append(&h, data)
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let _ = e.write_all(data);
    e.finish().unwrap_or_default()
}

// What a run that succeeds must report: every entry extracted, and nothing it must refuse.
struct Expect {
    extracted: usize,
    refused: bool,
}

// Assemble the OCI-layout tarball (oci-layout + index.json + blobs) into `out`.
fn build_archive(spec: &Spec) -> (Vec<u8>, Expect) {
    let mut expect = Expect {
        extracted: 0,
        refused: false,
    };
    // Each layer: (blob bytes, media type string).
    let mut blobs: Vec<(String, Vec<u8>)> = Vec::new(); // (digest_name, bytes) to write
    let mut layer_descs: Vec<serde_json::Value> = Vec::new();

    for (i, layer) in spec.layers.iter().take(4).enumerate() {
        let built = layer_tar(layer);
        expect.extracted += built.extracted;
        expect.refused |= built.sparse || built.dotdot || layer.trail % 16 == 3;
        let tar = built.tar;
        let (bytes, media) = match layer.media {
            Media::Gzip => {
                // Two members, as `cat a.gz b.gz` writes: Docker reads both, and so must unpack.
                let (a, b) = tar.split_at(usize::from(layer.split) % (tar.len() + 1));
                let mut bytes = gzip(a);
                bytes.extend(gzip(b));
                (bytes, "application/vnd.oci.image.layer.v1.tar+gzip")
            }
            Media::Tar => (tar, "application/vnd.oci.image.layer.v1.tar"),
            Media::Unsupported => (tar, "application/vnd.oci.image.layer.v1.tar+zstd"),
        };
        let digest = hex(Sha256::digest(&bytes));
        let mut desc = serde_json::Map::new();
        desc.insert("mediaType".into(), media.into());
        desc.insert("size".into(), bytes.len().into());
        // Omit the digest on the first layer ~1 in 16 inputs so the "no digest" bail runs. Use
        // a non-zero residue: Arbitrary zero-fills a short input's tail, so `== 0` would fire in
        // lockstep with `tamper == 0`, whose earlier digest-mismatch bail preempts this path.
        if !(i == 0 && spec.drop_first_digest % 16 == 7) {
            desc.insert("digest".into(), format!("sha256:{digest}").into());
        }
        layer_descs.push(serde_json::Value::Object(desc));
        blobs.push((digest, bytes));
    }

    // A dummy config blob.
    let config_bytes = b"{}".to_vec();
    let config_digest = hex(Sha256::digest(&config_bytes));
    blobs.push((config_digest.clone(), config_bytes.clone()));

    let manifest = if spec.manifest_is_index {
        serde_json::json!({ "manifests": [] })
    } else {
        serde_json::json!({
            "config": { "digest": format!("sha256:{config_digest}"), "size": config_bytes.len() },
            "layers": layer_descs,
        })
    };
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap_or_default();
    let manifest_digest = hex(Sha256::digest(&manifest_bytes));
    blobs.push((manifest_digest.clone(), manifest_bytes));

    let index = match &spec.platform {
        None => serde_json::json!({
            "manifests": [{ "digest": format!("sha256:{manifest_digest}") }],
        }),
        Some(p) => serde_json::json!({ "manifests": [
            {
                "digest": format!("sha256:{manifest_digest}"),
                "platform": { "os": p, "architecture": p, "variant": p },
            },
            { "digest": format!("sha256:{manifest_digest}") },
        ]}),
    };

    // Optionally corrupt one blob's stored name so its content no longer matches — this must
    // trip the digest-verification failure, not a panic.
    if spec.tamper % 32 == 0 {
        if let Some(first) = blobs.first_mut() {
            first.0 = "deadbeef".into();
        }
    }

    let mut ar = tar::Builder::new(Vec::new());
    put_file(&mut ar, "oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#);
    // Before the real `index.json`, so the loop reaches this one first and its sparse refusal
    // runs, not the second-index refusal. A non-zero residue, for the reason
    // `drop_first_digest` gives. The claimed size is 64 GiB.
    if spec.sparse_index % 32 == 5 {
        let _ = append_sparse(&mut ar, "index.json", &[], 0, 64 << 30);
    }
    let index_bytes = serde_json::to_vec(&index).unwrap_or_default();
    put_file(&mut ar, "index.json", &index_bytes);
    match spec.second_index % 32 {
        9 => put_file(&mut ar, "index.json", &index_bytes),
        10 => put_raw_name(&mut ar, "./index.json", &index_bytes),
        _ => {}
    }
    expect.refused |= matches!(spec.second_index % 32, 9 | 10);
    if matches!(spec.docker_manifest % 32, 11 | 12) {
        let path = |digest: &str| format!("blobs/sha256/{digest}");
        let mut layers: Vec<String> = layer_descs
            .iter()
            .filter_map(|d| d["digest"].as_str())
            .map(|d| path(d.trim_start_matches("sha256:")))
            .collect();
        if spec.docker_manifest % 32 == 12 {
            layers.push(path(&config_digest));
            expect.refused = true;
        }
        let items = serde_json::json!([{ "Config": path(&config_digest), "Layers": layers }]);
        put_file(
            &mut ar,
            "manifest.json",
            &serde_json::to_vec(&items).unwrap_or_default(),
        );
    }
    if spec.include_dir_entry {
        let mut h = header(0, tar::EntryType::Directory);
        h.set_cksum();
        let _ = ar.append_data(&mut h, "blobs/sha256/", &b""[..]);
    }
    for (name, data) in &blobs {
        put_file(&mut ar, &format!("blobs/sha256/{name}"), data);
    }
    (ar.into_inner().unwrap_or_default(), expect)
}

// Run `f` on a path that reads `bytes` from a pipe. Unlike a named FIFO, opening an anonymous
// pipe through `/proc/self/fd` never waits for a writer, so a run that fails before it opens
// the archive cannot hang. The read end held here means a write never meets a pipe with no
// reader (SIGPIPE, which libFuzzer's process does not ignore). It drains what `f` left unread,
// so the writer ends. A panic in `f` aborts in libfuzzer-sys's hook before any unwinding, so the
// scope never waits on a writer blocked on a full pipe. How the bytes split across reads depends
// on the writer thread's timing, so a crash that needs a short read may not replay exactly. A
// refused thread or pipe skips the input, like any other setup error here, not a crash.
fn through_pipe<R>(bytes: &[u8], f: impl FnOnce(&Path) -> R) -> std::io::Result<R> {
    let (mut reader, mut writer) = std::io::pipe()?;
    let path = PathBuf::from(format!("/proc/self/fd/{}", reader.as_raw_fd()));
    std::thread::scope(|s| {
        std::thread::Builder::new().spawn_scoped(s, move || {
            let _ = writer.write_all(bytes);
        })?;
        let out = f(&path);
        let _ = std::io::copy(&mut reader, &mut std::io::sink());
        Ok(out)
    })
}

// Unpack the archive from a file, or from a pipe when `piped`.
fn unpack(
    archive: &Path,
    bytes: &[u8],
    piped: bool,
    dest: &Path,
    platform: Option<&scratchsmith::platform::Platform>,
) -> std::io::Result<anyhow::Result<scratchsmith::report::UnpackReport>> {
    if piped {
        through_pipe(bytes, |p| scratchsmith::unpack::run_for(p, dest, platform))
    } else {
        Ok(scratchsmith::unpack::run_for(archive, dest, platform))
    }
}

fuzz_target!(|spec: Spec| {
    let (bytes, expect) = build_archive(&spec);
    let Ok(tmp) = tempfile::tempdir() else {
        return;
    };
    let archive = tmp.path().join("img.tar");
    if !spec.piped && std::fs::write(&archive, &bytes).is_err() {
        return;
    }
    // An error quotes text out of the archive (digests, media types, entry paths, tar's own
    // header text) and `main` prints it to the terminal. None may carry a character that
    // breaks or reorders a line, or the archive could forge a line of scratchsmith's output.
    // `breaks_a_line` is the set the escape uses: Cc, the separators, and the bidi controls.
    // Entry paths here pass `rel`, so what this mainly reaches is a symlink target that
    // tar quotes in its own errors.
    use scratchsmith::display::breaks_a_line;
    let Ok(result) = unpack(&archive, &bytes, spec.piped, &tmp.path().join("out"), None) else {
        return;
    };
    match result {
        Err(err) => {
            let shown = format!("{err:#}");
            assert!(
                !shown.chars().any(breaks_a_line),
                "an unpack error carries a character that breaks a line: {shown:?}"
            );
        }
        // Success applied every layer, so it read every entry of every one.
        Ok(report) => {
            assert!(
                !expect.refused,
                "unpack accepted a sparse or `..` entry, bytes after a layer's end or a second \
                 index.json"
            );
            assert_eq!(
                report.files, expect.extracted,
                "unpack skipped an entry of a layer"
            );
            assert_eq!(
                report.warnings.is_empty(),
                spec.platform.is_none(),
                "unpack warns exactly when the index lists a second manifest"
            );
            for w in &report.warnings {
                assert!(
                    !w.chars().any(breaks_a_line),
                    "an unpack warning carries a character that breaks a line: {w:?}"
                );
            }
        }
    }

    if !spec.select {
        return;
    }
    let named = spec.platform.as_deref().and_then(|p| {
        format!("{p}/{p}/{p}")
            .parse::<scratchsmith::platform::Platform>()
            .ok()
    });
    let wanted = named
        .clone()
        .unwrap_or_else(|| "linux/amd64".parse().expect("a valid platform"));
    let Ok(result) = unpack(
        &archive,
        &bytes,
        spec.piped,
        &tmp.path().join("picked"),
        Some(&wanted),
    ) else {
        return;
    };
    match result {
        Err(err) => {
            let shown = format!("{err:#}");
            assert!(
                !shown.chars().any(breaks_a_line),
                "an unpack --platform error carries a character that breaks a line: {shown:?}"
            );
        }
        // A pick applies one image and names it, so it never warns.
        Ok(report) => {
            assert!(
                !expect.refused,
                "unpack --platform accepted a refused archive"
            );
            assert!(
                named.is_some(),
                "unpack --platform picked an image of another platform"
            );
            assert_eq!(
                report.files, expect.extracted,
                "unpack --platform skipped an entry"
            );
            assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        }
    }
});
