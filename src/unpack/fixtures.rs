//! The layer tars, archives and images that the unit tests of `unpack` and its submodules build.

use super::archive::Layout;
use super::limits::{MaxSize, MAX_TOTAL_BYTES};
use crate::image::hex;
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

// The `--max-size` of a run without the flag.
pub(super) const DEFAULT_MAX: MaxSize = MaxSize {
    bytes: MAX_TOTAL_BYTES,
    flag: true,
};

// `read_archive` with the default `--max-size`.
pub(super) fn read_archive(archive: &Path, spool: std::fs::File) -> anyhow::Result<Layout> {
    super::archive::read_archive(archive, spool, DEFAULT_MAX)
}

// A layer of typed entries, (path, kind, mode, data): a link's data is its target, any other
// entry's its content. Use it for every layer that `tar::Builder` can build. `None` as the kind
// is a plain file with the old flag `\0`, as `tar_of` writes it, not `0`.
pub(super) fn tar_entries<K, D>(entries: &[(&str, K, u32, D)]) -> Vec<u8>
where
    K: Into<Option<tar::EntryType>> + Copy,
    D: AsRef<[u8]>,
{
    let mut ar = tar::Builder::new(Vec::new());
    for (name, kind, mode, data) in entries {
        let (kind, data): (Option<tar::EntryType>, _) = ((*kind).into(), data.as_ref());
        let mut header = tar::Header::new_gnu();
        header.set_mode(*mode);
        if let Some(kind) = kind {
            header.set_entry_type(kind);
        }
        if kind.is_some_and(|k| k.is_symlink() || k.is_hard_link()) && !data.is_empty() {
            header.set_size(0);
            ar.append_link(&mut header, name, OsStr::from_bytes(data))
                .unwrap();
        } else {
            header.set_size(data.len() as u64);
            ar.append_data(&mut header, name, data).unwrap();
        }
    }
    ar.into_inner().unwrap()
}

// `tar_entries` for plain files, from (path, content).
pub(super) fn tar_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
    tar_entries(
        &entries
            .iter()
            .map(|(n, b)| (*n, None, 0o644, b))
            .collect::<Vec<_>>(),
    )
}

// `tar_entries` for empty entries, from (path, kind, mode).
pub(super) fn tar_with_modes(entries: &[(&str, tar::EntryType, u32)]) -> Vec<u8> {
    tar_entries(
        &entries
            .iter()
            .map(|(n, k, m)| (*n, *k, *m, ""))
            .collect::<Vec<_>>(),
    )
}

// `tar_entries` where the mode does not matter, from (path, kind, data).
pub(super) fn tar_shapes(entries: &[(&str, tar::EntryType, &str)]) -> Vec<u8> {
    tar_entries(
        &entries
            .iter()
            .map(|(n, k, d)| (*n, *k, 0o755, *d))
            .collect::<Vec<_>>(),
    )
}

// A layer of raw entries, headers as given with their checksums set. Use it for the names and
// fields that `tar::Builder` refuses or changes. `raw_name`, `pax` and `file` make entries.
pub(super) fn tar_raw(entries: Vec<(tar::Header, Vec<u8>)>) -> Vec<u8> {
    let mut ar = tar::Builder::new(Vec::new());
    for (mut h, body) in entries {
        h.set_cksum();
        ar.append(&h, &body[..]).unwrap();
    }
    ar.into_inner().unwrap()
}

// `tar_raw` with a plain `after` file at the end, for the checks in `read_two_ways`.
pub(super) fn raw_layer(mut entries: Vec<(tar::Header, Vec<u8>)>) -> Vec<u8> {
    entries.push(raw_name(b"after", b"a"));
    tar_raw(entries)
}

// `tar_raw` for plain files, from (path, content), so a test can give the absolute and `..`
// names that `tar::Builder` refuses.
pub(super) fn tar_of_raw_names(entries: &[(&str, &[u8])]) -> Vec<u8> {
    tar_raw(
        entries
            .iter()
            .map(|(n, b)| raw_name(n.as_bytes(), b))
            .collect(),
    )
}

// A plain file whose name goes into the GNU header as written, under 100 bytes.
pub(super) fn raw_name(name: &[u8], body: &[u8]) -> (tar::Header, Vec<u8>) {
    let mut h = tar::Header::new_gnu();
    h.as_old_mut().name[..name.len()].copy_from_slice(name);
    h.set_size(body.len() as u64);
    h.set_mode(0o644);
    (h, body.to_vec())
}

pub(super) fn pax(records: &[(&str, &str)]) -> (tar::Header, Vec<u8>) {
    let records: Vec<_> = records.iter().map(|(k, v)| (*k, v.as_bytes())).collect();
    pax_bytes(&records)
}

pub(super) fn pax_bytes(records: &[(&str, &[u8])]) -> (tar::Header, Vec<u8>) {
    let mut body = Vec::new();
    for (k, v) in records {
        let rest = [format!(" {k}=").as_bytes(), v, b"\n"].concat();
        // The length counts its own digits.
        let mut len = rest.len();
        while len != rest.len() + len.to_string().len() {
            len = rest.len() + len.to_string().len();
        }
        body.extend_from_slice(len.to_string().as_bytes());
        body.extend_from_slice(&rest);
    }
    let mut h = tar::Header::new_ustar();
    h.set_path("pax").unwrap();
    h.set_entry_type(tar::EntryType::XHeader);
    h.set_size(body.len() as u64);
    h.set_mode(0o644);
    (h, body)
}

pub(super) fn file(name: &str, body: &[u8]) -> (tar::Header, Vec<u8>) {
    let mut h = tar::Header::new_ustar();
    h.set_path(name).unwrap();
    h.set_size(body.len() as u64);
    h.set_mode(0o644);
    (h, body.to_vec())
}

// A FIFO in `dir` that a thread writes `data` to, as a piped archive.
pub(super) fn piped(dir: &Path, data: Vec<u8>) -> PathBuf {
    let fifo = dir.join("piped.tar");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        0,
    )
    .unwrap();
    let writer = fifo.clone();
    std::thread::spawn(move || {
        use std::io::Write;
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .open(&writer)
            .and_then(|mut w| w.write_all(&data));
    });
    fifo
}

// Write `new` over the first copy of `old`, of the same length, in the file at `path`: the
// same inode, as a rewrite in place leaves it.
pub(super) fn rewrite_in_place(path: &Path, old: &[u8], new: &[u8]) {
    assert_eq!(old.len(), new.len());
    let bytes = std::fs::read(path).unwrap();
    let at = bytes
        .windows(old.len())
        .position(|w| w == old)
        .expect("the archive holds the blob");
    let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    file.write_all_at(new, at as u64).unwrap();
}

// Append to `layer` a GNU sparse entry with no stored data: one hole of `real_size` bytes, which
// tar expands into zeros on read. Use it where a few bytes must claim a large size. No end
// marker follows (`ended`).
pub(super) fn append_sparse(layer: &mut Vec<u8>, name: &str, real_size: u64) {
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(tar::EntryType::GNUSparse);
    h.set_path(name).unwrap();
    h.set_size(0);
    h.set_mode(0o644);
    let gnu = h.as_gnu_mut().unwrap();
    gnu.set_real_size(real_size);
    gnu.sparse[0].set_offset(real_size);
    gnu.sparse[0].set_length(0);
    h.set_cksum();
    layer.extend_from_slice(h.as_bytes());
}

// Archive text in an error still shows, escaped, but never as a raw line break or escape.
pub(super) const EVIL: &str = "evil\nerror: forged\x1b[2J";
pub(super) fn assert_escaped(err: &anyhow::Error) {
    let shown = format!("{err:#}");
    assert!(!shown.chars().any(char::is_control), "{shown:?}");
    assert!(shown.contains("\\u{1b}[2J"), "{shown:?}");
}

// An OCI-layout tarball holding `index` and each blob under its own digest.
pub(super) fn oci_archive(dir: &Path, index: &serde_json::Value, blobs: &[&[u8]]) -> PathBuf {
    let index = serde_json::to_vec(index).unwrap();
    let names: Vec<String> = blobs.iter().map(|b| blob_path(b)).collect();
    let mut entries: Vec<(&str, &[u8])> = vec![("index.json", &index)];
    entries.extend(names.iter().map(String::as_str).zip(blobs.iter().copied()));
    let path = dir.join("img.tar");
    std::fs::write(&path, tar_of(&entries)).unwrap();
    path
}

// An archive whose index names `manifest`, stored as a blob beside `blobs`. A manifest with
// `layers` and no `config` gets a config that names their diff IDs.
pub(super) fn archive_of(dir: &Path, manifest: &serde_json::Value, blobs: &[&[u8]]) -> PathBuf {
    let mut manifest = manifest.clone();
    let mut config = None;
    if let (Some(layers), None) = (manifest["layers"].as_array(), manifest.get("config")) {
        let blob = |layer: &serde_json::Value| {
            let named = |blob: &&&[u8]| layer["digest"] == digest_of(blob);
            *blobs.iter().find(named).expect("a blob for each layer")
        };
        let layers: Vec<&[u8]> = layers.iter().map(blob).collect();
        let bytes = config_of(serde_json::json!({}), &layers);
        manifest["config"] = serde_json::json!({ "digest": digest_of(&bytes) });
        config = Some(bytes);
    }
    let manifest = serde_json::to_vec(&manifest).unwrap();
    let digest = digest_of(&manifest);
    let index = serde_json::json!({ "manifests": [{ "digest": digest }] });
    let mut all = vec![manifest.as_slice()];
    all.extend(config.as_deref());
    all.extend_from_slice(blobs);
    oci_archive(dir, &index, &all)
}

// The sha256 of a blob in hex, as `Blobs` names it.
pub(super) fn hex_of(b: impl AsRef<[u8]>) -> String {
    hex(Sha256::digest(b))
}

// The digest of a blob as a descriptor gives it.
pub(super) fn digest_of(b: impl AsRef<[u8]>) -> String {
    format!("sha256:{}", hex_of(b))
}

// The image config `config` with the diff IDs of `layers`, which are gzip or not compressed. A gzip
// layer that is damaged counts as far as it inflates.
pub(super) fn config_of(mut config: serde_json::Value, layers: &[&[u8]]) -> Vec<u8> {
    use std::io::Read;
    let diff_id = |layer: &&[u8]| {
        let mut tar = Vec::new();
        if layer.starts_with(&[0x1f, 0x8b]) {
            let _ = flate2::read::MultiGzDecoder::new(*layer).read_to_end(&mut tar);
            return digest_of(tar);
        }
        digest_of(layer)
    };
    let diff_ids: Vec<String> = layers.iter().map(diff_id).collect();
    config["rootfs"] = serde_json::json!({ "type": "layers", "diff_ids": diff_ids });
    serde_json::to_vec(&config).unwrap()
}

// A layer's descriptor in an image manifest.
pub(super) fn layer_descriptor(media: &str, layer: &[u8]) -> serde_json::Value {
    serde_json::json!({ "mediaType": media, "digest": digest_of(layer) })
}

// An archive of uncompressed layers, each with its media type.
pub(super) fn archive_of_layers(dir: &Path, layers: &[(&str, &[u8])]) -> PathBuf {
    let descriptors: Vec<_> = layers
        .iter()
        .map(|(media, layer)| layer_descriptor(media, layer))
        .collect();
    let blobs: Vec<&[u8]> = layers.iter().map(|(_, layer)| *layer).collect();
    archive_of(dir, &serde_json::json!({ "layers": descriptors }), &blobs)
}

pub(super) const TAR: &str = "application/vnd.oci.image.layer.v1.tar";

pub(super) fn gzip_of(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

// An archive with one layer of `media` holding `blob`.
pub(super) fn one_layer_archive(dir: &Path, media: &str, blob: &[u8]) -> PathBuf {
    archive_of_layers(dir, &[(media, blob)])
}

pub(super) const GZIP_LAYER: &str = "application/vnd.oci.image.layer.v1.tar+gzip";

// One image for `docker_save`: its config for `arch`, one layer holding `who`, and its
// manifest, with the blobs each needs.
pub(super) struct TestImage {
    pub(super) manifest: Vec<u8>,
    pub(super) config: Vec<u8>,
    pub(super) layer: Vec<u8>,
}

pub(super) fn test_image(arch: &str, who: &str) -> TestImage {
    test_image_with(
        &serde_json::json!({ "os": "linux", "architecture": arch }),
        who,
    )
}

pub(super) fn test_image_with(config: &serde_json::Value, who: &str) -> TestImage {
    let layer = tar_of(&[("who", who.as_bytes())]);
    let config = config_of(config.clone(), &[&layer]);
    let manifest = serde_json::to_vec(&serde_json::json!({
        "config": { "digest": digest_of(&config) },
        "layers": [layer_descriptor(TAR, &layer)],
    }))
    .unwrap();
    TestImage {
        manifest,
        config,
        layer,
    }
}

pub(super) fn blob_path(blob: &[u8]) -> String {
    format!("blobs/sha256/{}", hex_of(blob))
}

pub(super) fn loads(image: &TestImage) -> serde_json::Value {
    serde_json::json!({
        "Config": blob_path(&image.config),
        "RepoTags": ["app:latest"],
        "Layers": [blob_path(&image.layer)],
    })
}

// The bytes of one entry: a GNU header of `kind` that claims `size` bytes, then `body`, padded.
// Use it for `TarGuard`, whose tests need a size that the body does not have. No end marker
// follows (`ended`).
pub(super) fn raw_entry(kind: tar::EntryType, name: &str, size: u64, body: &[u8]) -> Vec<u8> {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(kind);
    header.set_path(name).unwrap();
    header.set_size(size);
    header.set_mode(0o644);
    header.set_cksum();
    let mut out = header.as_bytes().to_vec();
    out.extend_from_slice(body);
    out.resize(out.len().next_multiple_of(512), 0);
    out
}

pub(super) fn ended(mut bytes: Vec<u8>) -> Vec<u8> {
    bytes.extend_from_slice(&[0; 1024]);
    bytes
}

// TASK-573: `bytes` with whitespace after it, so it is still valid JSON and `len` long.
pub(super) fn padded(mut bytes: Vec<u8>, len: u64) -> Vec<u8> {
    bytes.resize(usize::try_from(len).unwrap(), b' ');
    bytes
}
