//! The layer tars, archives and images that the unit tests of the submodules build.

use crate::image::hex;
use sha2::{Digest, Sha256};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

// Build a small uncompressed tar in memory from (path, bytes) entries.
pub(super) fn tar_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut ar = tar::Builder::new(Vec::new());
    for (name, body) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_size(body.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        ar.append_data(&mut header, name, &body[..]).unwrap();
    }
    ar.into_inner().unwrap()
}

// Build a small uncompressed tar of empty (path, entry type, mode) entries.
pub(super) fn tar_with_modes(entries: &[(&str, tar::EntryType, u32)]) -> Vec<u8> {
    let mut ar = tar::Builder::new(Vec::new());
    for (name, kind, mode) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(*kind);
        header.set_size(0);
        header.set_mode(*mode);
        header.set_cksum();
        ar.append_data(&mut header, name, &b""[..]).unwrap();
    }
    ar.into_inner().unwrap()
}

// As `tar_of`, but each name goes into the header as written, so a test can give the
// absolute and `..` names that the tar builder refuses. Names stay under 100 bytes.
pub(super) fn tar_of_raw_names(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut ar = tar::Builder::new(Vec::new());
    for (name, body) in entries {
        let mut header = tar::Header::new_gnu();
        header.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
        header.set_size(body.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        ar.append(&header, &body[..]).unwrap();
    }
    ar.into_inner().unwrap()
}

// A layer with one raw entry before a plain `after` file, for the checks in `read_two_ways`.
pub(super) fn layer_with(header: tar::Header, body: &[u8]) -> Vec<u8> {
    let mut ar = tar::Builder::new(Vec::new());
    let mut header = header;
    header.set_cksum();
    ar.append(&header, body).unwrap();
    let mut after = tar::Header::new_gnu();
    after.set_path("after").unwrap();
    after.set_size(1);
    after.set_mode(0o644);
    after.set_cksum();
    ar.append(&after, &b"a"[..]).unwrap();
    ar.into_inner().unwrap()
}

// A layer of raw entries (headers as given, checksums set) before a plain `after` file.
pub(super) fn raw_layer(entries: Vec<(tar::Header, Vec<u8>)>) -> Vec<u8> {
    let mut ar = tar::Builder::new(Vec::new());
    for (mut h, body) in entries {
        h.set_cksum();
        ar.append(&h, &body[..]).unwrap();
    }
    let mut after = tar::Header::new_gnu();
    after.set_path("after").unwrap();
    after.set_size(1);
    after.set_mode(0o644);
    after.set_cksum();
    ar.append(&after, &b"a"[..]).unwrap();
    ar.into_inner().unwrap()
}

pub(super) fn pax(records: &[(&str, &str)]) -> (tar::Header, Vec<u8>) {
    let mut body = Vec::new();
    for (k, v) in records {
        let rest = format!(" {k}={v}\n");
        // The length counts its own digits.
        let mut len = rest.len();
        while len != rest.len() + len.to_string().len() {
            len = rest.len() + len.to_string().len();
        }
        body.extend_from_slice(format!("{len}{rest}").as_bytes());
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

// A layer of directories (a name ending in `/`), symlinks, hard links and files, in order.
pub(super) fn tar_shapes(entries: &[(&str, tar::EntryType, &str)]) -> Vec<u8> {
    let mut ar = tar::Builder::new(Vec::new());
    for (name, kind, text) in entries {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(*kind);
        h.set_size(0);
        h.set_mode(0o755);
        match kind {
            tar::EntryType::Symlink | tar::EntryType::Link => {
                ar.append_link(&mut h, name, text).unwrap();
            }
            tar::EntryType::Regular => {
                h.set_size(text.len() as u64);
                ar.append_data(&mut h, name, text.as_bytes()).unwrap();
            }
            _ => ar.append_data(&mut h, name, &b""[..]).unwrap(),
        }
    }
    ar.into_inner().unwrap()
}

// Build a small uncompressed tar of (path, entry type, link target) entries.
pub(super) fn tar_of_links(entries: &[(&str, tar::EntryType, &str)]) -> Vec<u8> {
    let mut ar = tar::Builder::new(Vec::new());
    for (name, kind, target) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(*kind);
        header.set_size(0);
        header.set_mode(0o777);
        ar.append_link(&mut header, name, target).unwrap();
    }
    ar.into_inner().unwrap()
}

// A layer of links and files in order: a link's third field is its target, a regular
// file's is its content.
pub(super) fn tar_mixed(entries: &[(&str, tar::EntryType, &str)]) -> Vec<u8> {
    let mut ar = tar::Builder::new(Vec::new());
    for (name, kind, text) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(*kind);
        if *kind == tar::EntryType::Regular {
            header.set_size(text.len() as u64);
            header.set_mode(0o644);
            ar.append_data(&mut header, name, text.as_bytes()).unwrap();
        } else {
            header.set_size(0);
            header.set_mode(0o777);
            ar.append_link(&mut header, name, text).unwrap();
        }
    }
    ar.into_inner().unwrap()
}

// A layer of the regular file `a` and the hard link `b` to it.
pub(super) fn file_and_hard_link() -> Vec<u8> {
    let mut ar = tar::Builder::new(Vec::new());
    let mut file = tar::Header::new_gnu();
    file.set_size(1);
    file.set_mode(0o644);
    ar.append_data(&mut file, "a", &b"x"[..]).unwrap();
    let mut link = tar::Header::new_gnu();
    link.set_entry_type(tar::EntryType::Link);
    link.set_size(0);
    link.set_mode(0o644);
    ar.append_link(&mut link, "b", "a").unwrap();
    ar.into_inner().unwrap()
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

// A GNU sparse entry with no stored data: one hole of `real_size` bytes, which tar
// expands into zeros on read. `append_data` cannot build one, so set the fields by hand.
pub(super) fn append_sparse(ar: &mut tar::Builder<Vec<u8>>, name: &str, real_size: u64) {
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
    ar.append(&h, &b""[..]).unwrap();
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
    let names: Vec<String> = blobs
        .iter()
        .map(|b| format!("blobs/sha256/{}", hex(Sha256::digest(b))))
        .collect();
    let mut entries: Vec<(&str, &[u8])> = vec![("index.json", &index)];
    entries.extend(names.iter().map(String::as_str).zip(blobs.iter().copied()));
    let path = dir.join("img.tar");
    std::fs::write(&path, tar_of(&entries)).unwrap();
    path
}

// An archive whose index names `manifest`, stored as a blob beside `blobs`.
pub(super) fn archive_of(dir: &Path, manifest: &serde_json::Value, blobs: &[&[u8]]) -> PathBuf {
    let manifest = serde_json::to_vec(manifest).unwrap();
    let digest = format!("sha256:{}", hex(Sha256::digest(&manifest)));
    let index = serde_json::json!({ "manifests": [{ "digest": digest }] });
    let mut all = vec![manifest.as_slice()];
    all.extend_from_slice(blobs);
    oci_archive(dir, &index, &all)
}

pub(super) fn digest_of(b: &[u8]) -> String {
    format!("sha256:{}", hex(Sha256::digest(b)))
}

// An archive of uncompressed layers, each with its media type.
pub(super) fn archive_of_layers(dir: &Path, layers: &[(&str, &[u8])]) -> PathBuf {
    let descriptors: Vec<_> = layers
        .iter()
        .map(|(media, layer)| {
            serde_json::json!({
                "mediaType": media,
                "digest": format!("sha256:{}", hex(Sha256::digest(layer))),
            })
        })
        .collect();
    let blobs: Vec<&[u8]> = layers.iter().map(|(_, layer)| *layer).collect();
    archive_of(dir, &serde_json::json!({ "layers": descriptors }), &blobs)
}

pub(super) const TAR: &str = "application/vnd.oci.image.layer.v1.tar";

// A tar of (path, entry type, mode, link target) entries, with no data.
pub(super) fn tar_with_links(entries: &[(&str, tar::EntryType, u32, &str)]) -> Vec<u8> {
    let mut ar = tar::Builder::new(Vec::new());
    for (name, kind, mode, target) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(*kind);
        header.set_size(0);
        header.set_mode(*mode);
        if !target.is_empty() {
            header.set_link_name(target).unwrap();
        }
        header.set_cksum();
        ar.append_data(&mut header, name, &b""[..]).unwrap();
    }
    ar.into_inner().unwrap()
}

pub(super) fn gzip_of(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

// An archive with one layer of `media` holding `blob`.
pub(super) fn one_layer_archive(dir: &Path, media: &str, blob: &[u8]) -> PathBuf {
    let manifest = serde_json::json!({
        "layers": [{
            "mediaType": media,
            "digest": format!("sha256:{}", hex(Sha256::digest(blob))),
        }],
    });
    archive_of(dir, &manifest, &[blob])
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
        serde_json::json!({ "os": "linux", "architecture": arch }),
        who,
    )
}

pub(super) fn test_image_with(config: serde_json::Value, who: &str) -> TestImage {
    let config = serde_json::to_vec(&config).unwrap();
    let layer = tar_of(&[("who", who.as_bytes())]);
    let manifest = serde_json::to_vec(&serde_json::json!({
        "config": { "digest": format!("sha256:{}", hex(Sha256::digest(&config))) },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": format!("sha256:{}", hex(Sha256::digest(&layer))),
        }],
    }))
    .unwrap();
    TestImage {
        manifest,
        config,
        layer,
    }
}

pub(super) fn blob_path(blob: &[u8]) -> String {
    format!("blobs/sha256/{}", hex(Sha256::digest(blob)))
}

pub(super) fn loads(image: &TestImage) -> serde_json::Value {
    serde_json::json!({
        "Config": blob_path(&image.config),
        "RepoTags": ["app:latest"],
        "Layers": [blob_path(&image.layer)],
    })
}

// One raw tar entry: a GNU header of `kind` that claims `size` bytes, then `body`, padded.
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
