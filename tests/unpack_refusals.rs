//! Hostile archives through the `unpack` command, for the checks of TASK-442. The unit tests in
//! `src/unpack/` call most of these checks directly. Each test runs with an archive file and a
//! piped one. The two layer tests also run with an OCI layout and a `docker save` archive, and with
//! an uncompressed and a gzip layer.

// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping.
#![allow(clippy::disallowed_methods)]

use serde_json::{json, Value};
use std::ffi::OsStr;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use tar::EntryType::{Regular, Symlink, XGlobalHeader};

mod common;
use common::sha256_hex;

const TAR: &str = "application/vnd.oci.image.layer.v1.tar";
const GZIP: &str = "application/vnd.oci.image.layer.v1.tar+gzip";

// A tar entry: its name, its kind, and its content or link target.
type Entry = (Vec<u8>, tar::EntryType, Vec<u8>);

fn entry(name: impl AsRef<[u8]>, kind: tar::EntryType, data: impl AsRef<[u8]>) -> Entry {
    (name.as_ref().to_vec(), kind, data.as_ref().to_vec())
}

fn file(name: impl AsRef<[u8]>, data: impl AsRef<[u8]>) -> Entry {
    entry(name, Regular, data)
}

// The names go into the headers as bytes, because `tar::Builder` refuses or changes some of them.
fn tar_of(entries: &[Entry]) -> Vec<u8> {
    let mut ar = tar::Builder::new(Vec::new());
    for (name, kind, data) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(*kind);
        header.set_mode(0o755);
        let old = header.as_old_mut();
        old.name[..name.len()].copy_from_slice(name);
        let mut body = data.as_slice();
        if kind.is_symlink() {
            old.linkname[..data.len()].copy_from_slice(data);
            body = &[];
        }
        header.set_size(body.len() as u64);
        header.set_cksum();
        ar.append(&header, body).unwrap();
    }
    ar.into_inner().unwrap()
}

fn gzip_of(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn digest_of(blob: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(blob))
}

// The digest of a layer that is gzip or not compressed, once decompressed.
fn diff_id(layer: &[u8]) -> String {
    let mut tar = Vec::new();
    if layer.starts_with(&[0x1f, 0x8b]) {
        let mut gz = flate2::read::MultiGzDecoder::new(layer);
        gz.read_to_end(&mut tar).unwrap();
        return digest_of(&tar);
    }
    digest_of(layer)
}

fn blob_path(blob: &[u8]) -> String {
    format!("blobs/sha256/{}", sha256_hex(blob))
}

// One image: its manifest, its config, and its layers as stored.
struct Image {
    manifest: Vec<u8>,
    config: Vec<u8>,
    layers: Vec<Vec<u8>>,
}

impl Image {
    // The config gets the diff IDs of `layers`.
    fn new(config: &Value, media: &str, layers: Vec<Vec<u8>>) -> Self {
        let mut config = config.clone();
        let ids: Vec<_> = layers.iter().map(|layer| diff_id(layer)).collect();
        config["rootfs"] = json!({ "type": "layers", "diff_ids": ids });
        Image::with_config(&config, media, layers)
    }

    fn with_config(config: &Value, media: &str, layers: Vec<Vec<u8>>) -> Self {
        Image::with_config_bytes(serde_json::to_vec(config).unwrap(), media, layers)
    }

    fn with_config_bytes(config: Vec<u8>, media: &str, layers: Vec<Vec<u8>>) -> Self {
        let descriptors: Vec<_> = layers
            .iter()
            .map(|layer| json!({ "mediaType": media, "digest": digest_of(layer) }))
            .collect();
        let manifest = json!({
            "config": { "digest": digest_of(&config) },
            "layers": descriptors,
        });
        Image {
            manifest: serde_json::to_vec(&manifest).unwrap(),
            config,
            layers,
        }
    }

    // An amd64 image of one layer, which holds the file `who`.
    fn amd64(who: &str) -> Self {
        Image::new(&amd64(), TAR, vec![tar_of(&[file("who", who)])])
    }

    // The same image with one more key at the top of its manifest.
    fn manifest_key(mut self, key: &str) -> Self {
        let mut manifest: Value = serde_json::from_slice(&self.manifest).unwrap();
        manifest[key] = json!([]);
        self.manifest = serde_json::to_vec(&manifest).unwrap();
        self
    }

    // The image as a `docker save` manifest.json lists it.
    fn docker_item(&self) -> Value {
        let layers: Vec<_> = self.layers.iter().map(|layer| blob_path(layer)).collect();
        json!({ "Config": blob_path(&self.config), "Layers": layers })
    }
}

fn amd64() -> Value {
    json!({ "os": "linux", "architecture": "amd64" })
}

fn index_of(images: &[&Image]) -> Value {
    let manifests: Vec<_> = images
        .iter()
        .map(|image| json!({ "digest": digest_of(&image.manifest) }))
        .collect();
    json!({ "manifests": manifests })
}

// The entries of an archive: `index`, the blobs of `images`, and with `docker` the manifest.json
// that makes it a `docker save` archive.
fn layout(index: &Value, docker: Option<&Value>, images: &[&Image]) -> Vec<Entry> {
    let mut entries = vec![file("index.json", index.to_string())];
    entries.extend(docker.map(|d| file("manifest.json", d.to_string())));
    for image in images {
        for blob in [&image.manifest, &image.config]
            .into_iter()
            .chain(&image.layers)
        {
            entries.push(file(blob_path(blob), blob));
        }
    }
    entries
}

#[derive(Clone, Copy, Debug)]
enum Source {
    File,
    Pipe,
}
use Source::{File, Pipe};

fn unpack(archive: &[Entry], source: Source, dest: &Path, args: &[&str]) -> Output {
    unpack_bytes(&tar_of(archive), source, dest, args)
}

fn unpack_bytes(archive: &[u8], source: Source, dest: &Path, args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
    cmd.arg("unpack").args(args);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    match source {
        File => {
            let path = dest.with_extension("tar");
            std::fs::write(&path, archive).unwrap();
            cmd.arg(&path).arg(dest).output().unwrap()
        }
        Pipe => {
            cmd.arg("/dev/stdin").arg(dest).stdin(Stdio::piped());
            let mut child = cmd.spawn().unwrap();
            // A refusal can come before the end of the archive, and closes the pipe.
            let _ = child.stdin.take().unwrap().write_all(archive);
            child.wait_with_output().unwrap()
        }
    }
}

// `unpack` exits 1 with every one of `want` in its error.
#[track_caller]
fn assert_refused(out: &Output, want: &[&str], case: &str) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{case}: {stderr}");
    for want in want {
        assert!(stderr.contains(want), "{case}: no {want:?} in {stderr}");
    }
}

// Each route on which `unpack` applies a layer, with the archive that holds `layers` there.
fn layer_routes(layers: &[Vec<u8>]) -> Vec<(String, Source, Vec<Entry>)> {
    let mut routes = Vec::new();
    for source in [File, Pipe] {
        for media in [TAR, GZIP] {
            let stored = layers.iter().map(|layer| match media {
                GZIP => gzip_of(layer),
                _ => layer.clone(),
            });
            let image = Image::new(&amd64(), media, stored.collect());
            let index = index_of(&[&image]);
            let docker = json!([image.docker_item()]);
            for (form, docker) in [("OCI", None), ("docker save", Some(&docker))] {
                let archive = layout(&index, docker, &[&image]);
                routes.push((format!("{form}, {source:?}, {media}"), source, archive));
            }
        }
    }
    routes
}

// TASK-321, 330, 347, 315: a layer whose whiteouts or entries a runtime places another way.
#[test]
fn a_layer_that_runtimes_place_another_way_is_refused_on_every_route() {
    let lower = tar_of(&[
        file("keep", "keep"),
        file("d/x", "x"),
        file("run/old.pid", "0"),
        entry("var/run", Symlink, "/run"),
    ]);
    for (upper, want) in [
        (
            vec![file(".wh..wh..opq", "")],
            "opaque whiteout at the image root",
        ),
        (
            vec![file("d/.wh.x", ""), file("d/x", "y")],
            "a layer that both deletes",
        ),
        (
            vec![entry("a", Symlink, "run"), file("a/.wh.old.pid", "")],
            "which the same layer adds as a file or symlink",
        ),
        (
            vec![file("var/run/.wh.old.pid", "")],
            "refusing whiteout \"var/run/.wh.old.pid\": it lies beneath \"var/run\", a symlink",
        ),
        (
            vec![file("var/run/app.pid", "1")],
            "refusing entry \"var/run/app.pid\": it lies beneath \"var/run\", a symlink",
        ),
    ] {
        for (route, source, archive) in layer_routes(&[lower.clone(), tar_of(&upper)]) {
            let tmp = tempfile::tempdir().unwrap();
            let dest = tmp.path().join("out");
            let case = format!("{want} ({route})");
            assert_refused(&unpack(&archive, source, &dest, &[]), &[want], &case);
            // The refused layer changed nothing.
            for (path, content) in [("keep", "keep"), ("d/x", "x"), ("run/old.pid", "0")] {
                let kept = std::fs::read_to_string(dest.join(path));
                assert_eq!(kept.ok().as_deref(), Some(content), "{case}: {path}");
            }
            assert!(!dest.join("run/app.pid").exists(), "{case}");
        }
    }
}

// TASK-911: GNU tar writes its global header first, in `/tmp`, which can be a link in the same tar. A
// runtime acts on the header before it writes the link.
#[test]
fn a_leading_global_header_over_a_link_of_its_layer_unpacks_on_every_route() {
    let upper = tar_of(&[
        entry("tmp/GlobalHead.1", XGlobalHeader, "13 comment=a\n"),
        entry("tmp", Symlink, "var"),
        file("var/f", "f"),
    ]);
    for (route, source, archive) in layer_routes(&[tar_of(&[file("keep", "")]), upper]) {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        let out = unpack(&archive, source, &dest, &[]);
        assert_eq!(out.status.code(), Some(0), "{route}: {out:?}");
        assert!(out.stderr.is_empty(), "{route}: {out:?}");
        assert_eq!(std::fs::read(dest.join("tmp/f")).unwrap(), b"f", "{route}");
    }
}

// TASK-311, 343: a whiteout whose name is not UTF-8 deletes its file and is not extracted.
#[test]
fn a_whiteout_that_is_not_utf8_deletes_its_file_on_every_route() {
    let lower = tar_of(&[file("keep", ""), file(b"f\xff", "")]);
    let upper = tar_of(&[file(b".wh.f\xff", "")]);
    for (route, source, archive) in layer_routes(&[lower, upper]) {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        let out = unpack(&archive, source, &dest, &[]);
        assert!(out.status.success(), "{route}: {out:?}");
        let names: Vec<_> = std::fs::read_dir(&dest)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [OsStr::from_bytes(b"keep")], "{route}");
    }
}

// TASK-344: a name that an image tool reads as another entry than `unpack` does.
#[test]
fn an_archive_name_that_image_tools_read_another_way_is_refused_from_a_file_and_a_pipe() {
    let image = Image::amd64("shown");
    let docker = json!([image.docker_item()]);
    let archive = layout(&index_of(&[&image]), Some(&docker), &[&image]);
    let blob = format!("blobs/sha256/{}", "a".repeat(64));
    for (extra, want) in [
        (file("x/../index.json", "{}"), "a second index.json"),
        (file("/manifest.json", "[]"), "a second manifest.json"),
        (file("../x", ""), "climbs above the archive's root"),
        (
            entry(&blob, Symlink, "/etc/passwd"),
            "image tools read that name as a file",
        ),
        (
            entry("blobs/sha256", Symlink, "/etc"),
            "image tools read that name as a directory",
        ),
    ] {
        for source in [File, Pipe] {
            let tmp = tempfile::tempdir().unwrap();
            let mut archive = archive.clone();
            archive.push(extra.clone());
            let out = unpack(&archive, source, &tmp.path().join("out"), &[]);
            assert_refused(&out, &[want], &format!("{want} ({source:?})"));
        }
    }
}

// TASK-325: a key that Go's encoding/json reads another way, in each JSON document that `unpack`
// reads.
#[test]
fn a_json_key_that_go_reads_another_way_is_refused_in_every_document() {
    let good = Image::amd64("good");
    let bad_manifest = Image::amd64("bad").manifest_key("Layers");
    let mut config = amd64();
    config["OS"] = json!("linux");
    let bad_config = Image::new(&config, TAR, good.layers.clone());
    let mut bad_index = index_of(&[&good]);
    bad_index["Manifests"] = json!([]);
    let mut bad_item = good.docker_item();
    bad_item["layers"] = json!([]);
    let nested = Image {
        manifest: serde_json::to_vec(&bad_index).unwrap(),
        config: Vec::new(),
        layers: Vec::new(),
    };
    let saved = |image: &Image| Some(json!([image.docker_item()]));
    let platform: &[&str] = &["--platform", "linux/amd64"];

    let layers = "`layers`";
    for (document, index, docker, images, args, want) in [
        (
            "index.json",
            bad_index,
            None,
            vec![&good],
            &[][..],
            ["parsing index.json", "`manifests`"],
        ),
        (
            "the first manifest",
            index_of(&[&bad_manifest]),
            None,
            vec![&bad_manifest],
            &[],
            ["parsing image manifest", layers],
        ),
        (
            "the manifest for --platform",
            index_of(&[&bad_manifest]),
            None,
            vec![&bad_manifest],
            platform,
            ["parsing image manifest", layers],
        ),
        (
            "a nested index",
            index_of(&[&nested]),
            None,
            vec![&nested, &good],
            platform,
            ["parsing image manifest", "`manifests`"],
        ),
        (
            "the config that --platform reads",
            index_of(&[&bad_config]),
            None,
            vec![&bad_config],
            platform,
            ["parsing image config", "`os`"],
        ),
        (
            "manifest.json",
            index_of(&[&good]),
            Some(json!([bad_item])),
            vec![&good],
            &[],
            ["parsing manifest.json", "`Layers`"],
        ),
        (
            "the config that manifest.json is compared by",
            index_of(&[&bad_config]),
            saved(&bad_config),
            vec![&bad_config],
            &[],
            ["parsing image config", "`os`"],
        ),
        (
            "the manifest of an image not applied",
            index_of(&[&good, &bad_manifest]),
            saved(&good),
            vec![&good, &bad_manifest],
            &[],
            ["parsing image manifest", layers],
        ),
    ] {
        let archive = layout(&index, docker.as_ref(), &images);
        for source in [File, Pipe] {
            let tmp = tempfile::tempdir().unwrap();
            let out = unpack(&archive, source, &tmp.path().join("out"), args);
            assert_refused(&out, &want, &format!("{document} ({source:?})"));
        }
    }
}

// TASK-326 and 316.
#[test]
fn an_archive_that_image_tools_read_as_another_image_is_refused() {
    let shown = Image::amd64("shown");
    let hidden = Image::amd64("hidden");
    // tar reads an entry whose name starts with the bzip2 magic, and a runtime decompresses.
    let bzip2 = Image::new(&amd64(), TAR, vec![tar_of(&[file("BZh", "")])]);
    let zstd = Image::new(&amd64(), GZIP, vec![vec![0x28, 0xb5, 0x2f, 0xfd, 0]]);
    for (indexed, loaded, want) in [
        (&bzip2, None, "its bytes start as bzip2 data"),
        (&zstd, None, "its bytes start as zstd data"),
        (&shown, Some(&hidden), "lists an image (config sha256:"),
    ] {
        let docker = loaded.map(|image| json!([image.docker_item()]));
        let images: Vec<_> = [indexed].into_iter().chain(loaded).collect();
        let archive = layout(&index_of(&[indexed]), docker.as_ref(), &images);
        for source in [File, Pipe] {
            let tmp = tempfile::tempdir().unwrap();
            let out = unpack(&archive, source, &tmp.path().join("out"), &[]);
            assert_refused(&out, &[want], &format!("{want} ({source:?})"));
        }
    }
}

// TASK-860: `docker load` decompresses the whole archive by its first bytes, which in a tar are the
// name of its first entry.
#[test]
fn an_archive_whose_first_bytes_are_compressed_data_is_refused() {
    let shown = Image::amd64("shown");
    let docker = json!([shown.docker_item()]);
    let docker_save = layout(&index_of(&[&shown]), Some(&docker), &[&shown]);
    let behind = |name: &[u8]| {
        let mut entries = vec![file(name, "")];
        entries.extend_from_slice(&docker_save);
        tar_of(&entries)
    };
    // A zstd skippable frame that holds the whole tar, with other data after it. Its length is the
    // rest of the first entry's name.
    let len = u32::try_from(behind(b"").len() - 8).unwrap();
    let mut skippable = behind(&[&[0x50, 0x2a, 0x4d, 0x18], &len.to_le_bytes()[..]].concat());
    skippable.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd, 0]);

    for (archive, format) in [
        (skippable, "zstd"),
        (behind(&[0x5f, 0x2a, 0x4d, 0x18]), "zstd"),
        (behind(&[0x28, 0xb5, 0x2f, 0xfd]), "zstd"),
        (behind(&[0x1f, 0x8b, 0x08]), "gzip"),
        (behind(b"BZh"), "bzip2"),
        (behind(&[0xfd, b'7', b'z', b'X', b'Z', 0]), "xz"),
        // An honest archive that somebody compressed.
        (gzip_of(&tar_of(&docker_save)), "gzip"),
    ] {
        for source in [File, Pipe] {
            let tmp = tempfile::tempdir().unwrap();
            let dest = tmp.path().join("out");
            let out = unpack_bytes(&archive, source, &dest, &[]);
            let want = format!("refusing the OCI archive: its bytes start as {format} data");
            assert_refused(&out, &[&want], &format!("{format} ({source:?})"));
            assert!(!dest.exists(), "{format} ({source:?})");
        }
    }
    // A plain archive unpacks, also one whose first name only comes near those bytes.
    for archive in [
        tar_of(&docker_save),
        behind(b"BZ"),
        behind(&[0x60, 0x2a, 0x4d, 0x18]),
    ] {
        for source in [File, Pipe] {
            let tmp = tempfile::tempdir().unwrap();
            let dest = tmp.path().join("out");
            let out = unpack_bytes(&archive, source, &dest, &[]);
            assert!(out.status.success(), "{source:?}: {out:?}");
            assert_eq!(std::fs::read(dest.join("who")).unwrap(), b"shown");
        }
    }
}

// TASK-861: Docker takes a layer that it already stores by its diff ID on the same lower layers, not
// the archive's.
#[test]
fn a_layer_that_the_image_config_does_not_name_is_refused() {
    let (a, b) = (tar_of(&[file("a", "a")]), tar_of(&[file("b", "b")]));
    let (id_a, id_b) = (diff_id(&a), diff_id(&b));
    let other = digest_of(b"another layer");
    let upper = id_a.to_uppercase().replace("SHA256", "sha256");
    let rootfs = |ids: Value| json!({ "rootfs": { "type": "layers", "diff_ids": ids } });
    let count = "Each layer needs one";
    let list = "is not a list of strings";
    // The config, the refusal, and whether `unpack` applied the first layer before it.
    let cases = [
        ("right", rootfs(json!([id_a, id_b])), None, true),
        (
            "wrong first",
            rootfs(json!([other, id_b])),
            Some("names \"sha256:"),
            false,
        ),
        (
            "wrong second",
            rootfs(json!([id_a, other])),
            Some("names \"sha256:"),
            true,
        ),
        (
            "swapped",
            rootfs(json!([id_b, id_a])),
            Some("names \"sha256:"),
            false,
        ),
        (
            "upper case",
            rootfs(json!([upper, id_b])),
            Some("names \"sha256:"),
            false,
        ),
        ("too few", rootfs(json!([id_a])), Some(count), false),
        (
            "too many",
            rootfs(json!([id_a, id_b, id_b])),
            Some(count),
            false,
        ),
        ("not a list", rootfs(json!(id_a)), Some(list), false),
        ("not strings", rootfs(json!([id_a, 1])), Some(list), false),
        (
            "RootFS",
            json!({ "RootFS": { "diff_ids": [id_a, id_b] } }),
            Some("read as `rootfs`"),
            false,
        ),
        (
            "Diff_IDs",
            json!({ "rootfs": { "diff_ids": [id_a, id_b], "Diff_IDs": [other, other] } }),
            Some("read as `diff_ids`"),
            false,
        ),
    ];
    for (case, config, want, first) in &cases {
        for (media, layers) in [
            (TAR, vec![a.clone(), b.clone()]),
            (GZIP, vec![gzip_of(&a), gzip_of(&b)]),
        ] {
            let image = Image::with_config(config, media, layers);
            let docker = json!([image.docker_item()]);
            let archive = layout(&index_of(&[&image]), Some(&docker), &[&image]);
            for source in [File, Pipe] {
                let tmp = tempfile::tempdir().unwrap();
                let dest = tmp.path().join("out");
                let out = unpack(&archive, source, &dest, &[]);
                let case = format!("{case} ({source:?}, {media})");
                match want {
                    Some(want) => assert_refused(&out, &[want], &case),
                    None => assert!(out.status.success(), "{case}: {out:?}"),
                }
                assert_eq!(dest.join("a").exists(), *first, "{case}");
                assert_eq!(dest.join("b").exists(), want.is_none(), "{case}");
            }
        }
    }
}

// TASK-911: an artifact that is no image, such as a Helm chart, has a config that names no layers. No
// runtime has another layer to run for it.
#[test]
fn an_image_whose_config_names_no_layers_unpacks_with_a_warning() {
    let layer = tar_of(&[file("a", "a")]);
    for (config, broken) in [
        (r#"{"rootfs":{"type":"layers","diff_ids":[]}}"#, false),
        (r#"{"rootfs":{"type":"layers","diff_ids":null}}"#, false),
        (r#"{"rootfs":{"type":"layers"}}"#, false),
        (r#"{"name":"chart","version":"1.0.0"}"#, false),
        (" [1]", false),
        ("name: chart", false),
        ("", false),
        ("{name: chart}", true),
        (" \r\n\t{\"name\":", true),
    ] {
        for (media, layer) in [(TAR, layer.clone()), (GZIP, gzip_of(&layer))] {
            let image = Image::with_config_bytes(config.into(), media, vec![layer]);
            let archive = layout(&index_of(&[&image]), None, &[&image]);
            for source in [File, Pipe] {
                let tmp = tempfile::tempdir().unwrap();
                let dest = tmp.path().join("out");
                let out = unpack(&archive, source, &dest, &[]);
                let case = format!("{config:?} ({source:?}, {media})");
                if broken {
                    assert_refused(&out, &["parsing image config"], &case);
                    assert!(!dest.exists(), "{case}");
                    continue;
                }
                let stderr = String::from_utf8_lossy(&out.stderr);
                assert!(out.status.success(), "{case}: {stderr}");
                assert_eq!(stderr.lines().count(), 1, "{case}: {stderr}");
                assert!(
                    stderr.starts_with("warning: the image config names no layers"),
                    "{case}: {stderr}"
                );
                assert_eq!(std::fs::read(dest.join("a")).unwrap(), b"a", "{case}");
            }
        }
    }
}

// TASK-861: without `--platform` too, an image needs a config, and the archive must hold it.
#[test]
fn an_image_without_its_config_is_refused() {
    let mut unnamed = Image::amd64("who");
    let mut manifest: Value = serde_json::from_slice(&unnamed.manifest).unwrap();
    manifest.as_object_mut().unwrap().remove("config");
    unnamed.manifest = serde_json::to_vec(&manifest).unwrap();
    let unnamed_archive = layout(&index_of(&[&unnamed]), None, &[&unnamed]);

    let absent = Image::amd64("who");
    let config = blob_path(&absent.config);
    let mut absent_archive = layout(&index_of(&[&absent]), None, &[&absent]);
    absent_archive.retain(|(name, ..)| *name != config.as_bytes());

    let missing = format!("missing blob sha256:\"{}\"", sha256_hex(&absent.config));
    for (archive, want) in [
        (unnamed_archive, "image manifest has no config descriptor"),
        (absent_archive, missing.as_str()),
    ] {
        for source in [File, Pipe] {
            let tmp = tempfile::tempdir().unwrap();
            let dest = tmp.path().join("out");
            let out = unpack(&archive, source, &dest, &[]);
            assert_refused(&out, &[want], &format!("{want} ({source:?})"));
            assert!(!dest.exists(), "{want} ({source:?})");
        }
    }
}

// TASK-861: Docker leaves `diff_ids` out of the config of an image with no layers.
#[test]
fn an_image_with_no_layers_needs_no_diff_ids() {
    for rootfs in [
        json!({ "type": "layers" }),
        json!({ "type": "layers", "diff_ids": null }),
        json!({ "type": "layers", "diff_ids": [] }),
    ] {
        let image = Image::with_config(&json!({ "rootfs": rootfs }), TAR, Vec::new());
        let tmp = tempfile::tempdir().unwrap();
        let archive = layout(&index_of(&[&image]), None, &[&image]);
        let out = unpack(&archive, File, &tmp.path().join("out"), &[]);
        assert!(out.status.success(), "{rootfs}: {out:?}");
        assert!(out.stderr.is_empty(), "{rootfs}: {out:?}");
    }
}
