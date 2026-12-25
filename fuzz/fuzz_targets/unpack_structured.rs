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
//! rarely an image config with a wrong list of diff IDs,
//! an optional image-index manifest, and more images in the index: some the archive does not hold,
//! some in a nested index, some with the platform in the config — so the fuzzer reaches the layer
//! application, whiteout deletion, path-containment, digest verification, media dispatch and
//! platform pick that the raw target cannot. It asserts no panic, and that no error it returns can
//! break a line of output. A run that succeeds must have extracted every entry it was given, and
//! must have been given no sparse or `..` entry, no bytes after a layer's end, no wrong diff ID and
//! no second `index.json`. A pick with a platform must apply the one image that matches it, and
//! fail when none or several do. When that one is the first image, any error passes, and after a
//! success only the number of files is compared. Some inputs go through a pipe, so `read_archive`
//! also takes its pipe path: the blob spool, and a layer read back from it.

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use scratchsmith::display::breaks_a_line;
use scratchsmith::platform::Platform;
use sha2::{Digest, Sha256};
use std::io::Write as _;
use std::os::fd::AsRawFd as _;
use std::path::{Path, PathBuf};

// Each bool is one byte of the input, so an enum in its place would change what the stored corpus
// decodes to.
#[allow(clippy::struct_excessive_bools)]
#[derive(Arbitrary, Debug)]
struct Spec {
    layers: Vec<LayerSpec>,
    // Rare on purpose: a tampered blob makes `read_archive` bail before any layer runs, so
    // keep it to ~1 in 32 inputs and let the rest reach the layer/whiteout code. As rarely, the
    // first image's config names another diff ID for its last layer, or one too few, which unpack
    // must refuse.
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
    // Rare on purpose (like `tamper`): a second index.json, which `read_archive` must refuse rather
    // than keep the last one or skip it. It is stored as `index.json` or `./index.json`, under a
    // name that only Go reads as `index.json`, with sparse records that give no other name to Go, or
    // beneath a link to the root.
    second_index: u8,
    // Rare on purpose (like `tamper`): a `docker save` manifest.json that lists the applied
    // image, which still unpacks, or another image the index does not list, which unpack must
    // refuse, because `docker load` reads manifest.json. Or no manifest.json but `repositories`,
    // which unpack must refuse too.
    docker_manifest: u8,
    // A platform for the applied manifest and a second descriptor after it, so unpack warns
    // about the one it skips. The warning quotes this text, so it must stay on one line.
    platform: Option<String>,
    // Also unpack with `--platform` (`unpack::run_for`): the platform of the last image in
    // `images` when it parses as one, else the first descriptor's, else `linux/amd64`, so both
    // the match and the refusal run.
    select: bool,
    // Feed the archive through a pipe, not a file, so the blobs go to the spool.
    piped: bool,
    // More images in the index, after the first. Last, and a `Vec`, so an input from before this
    // field still decodes to the same layers and flags, and is not too short.
    images: Vec<ImageSpec>,
}

// One more image that the index lists. A held one has a layer of its own, a file `img` that
// holds the image's place in the list. Each choice is one byte, and zeros are a held linux/amd64
// image, so a short input already lists images that match one platform.
#[derive(Arbitrary, Debug)]
struct ImageSpec {
    os: u8,
    arch: u8,
    variant: u8,
    place: u8,
    // List it in a nested image index, as skopeo writes a multi-arch image.
    nested: bool,
    // Give the platform in the image config, as an archive from 2.3.0 or earlier does.
    by_config: bool,
    // What a part of the platform holds when it is not a known name, and an absent image's digest.
    text: String,
}

#[derive(Clone, Copy, PartialEq)]
enum Place {
    Held,
    // Listed, but not in the archive, as `docker save` writes it.
    Absent,
    // An image index with no image. One in the nested index is a level too deep.
    EmptyIndex,
}

// Names that Docker reads as another one are here too (`x86_64` is amd64, `8` is v8).
const OSES: [&str; 4] = ["linux", "windows", "macos", "darwin"];
const ARCHES: [&str; 7] = ["amd64", "arm64", "arm", "x86_64", "aarch64", "armhf", "386"];
const VARIANTS: [&str; 5] = ["v8", "v7", "8", "v9", "v1"];

impl ImageSpec {
    fn place(&self) -> Place {
        match self.place % 8 {
            5 | 6 => Place::Absent,
            7 => Place::EmptyIndex,
            _ => Place::Held,
        }
    }

    // One part: a known name, the text, or no key.
    fn part(&self, choice: u8, known: &[&str]) -> Option<String> {
        let choice = usize::from(choice) % (known.len() + 2);
        match known.get(choice) {
            Some(name) => Some((*name).to_string()),
            None => (choice == known.len()).then(|| self.text.clone()),
        }
    }

    fn platform(&self) -> [(&'static str, Option<String>); 3] {
        [
            ("os", self.part(self.os, &OSES)),
            ("architecture", self.part(self.arch, &ARCHES)),
            // Shifted, so that zero is an image with no variant.
            (
                "variant",
                self.part(self.variant.wrapping_add(6), &VARIANTS),
            ),
        ]
    }

    fn names_arch(&self) -> bool {
        self.platform()[1].1.is_some()
    }

    // The platform as a JSON object, with no key for a part that is missing.
    fn platform_json(&self) -> serde_json::Map<String, serde_json::Value> {
        self.platform()
            .into_iter()
            .filter_map(|(key, value)| Some((key.to_string(), value?.into())))
            .collect()
    }

    // The platform as `--platform` takes it, when it is one.
    fn flag(&self) -> Option<Platform> {
        let [os, arch, variant] = self.platform().map(|(_, value)| value);
        let mut text = format!("{}/{}", os.as_deref().unwrap_or("linux"), arch?);
        if let Some(variant) = variant {
            text = format!("{text}/{variant}");
        }
        text.parse().ok()
    }

    // Whether `--platform wanted` matches it. An image that names no architecture matches nothing.
    fn matches(&self, wanted: &Platform) -> bool {
        let [os, arch, variant] = self.platform().map(|(_, value)| value);
        arch.is_some_and(|arch| {
            wanted.matches(os.as_deref().unwrap_or_default(), &arch, variant.as_deref())
        })
    }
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
    // Or a file whose PAX header holds a value with a newline: one that tar and Go give the same
    // name, or one of two that they name differently, which unpack must refuse.
    dotdot: u8,
}

// What one layer's tar holds, for the check after a run that succeeds.
struct Built {
    tar: Vec<u8>,
    // Entries the extraction writes: every one but a `.wh.` marker.
    extracted: usize,
    // A sparse entry, which unpack must refuse before it writes anything.
    sparse: bool,
    // An entry with a `..` part, a hard link above the root, or a file to which tar and Go give
    // different names because of a newline in a PAX value. unpack must refuse each.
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
fn put_raw_name(ar: &mut tar::Builder<Vec<u8>>, name: impl AsRef<[u8]>, data: &[u8]) {
    let name = name.as_ref();
    let mut h = header(data.len() as u64, tar::EntryType::Regular);
    h.as_old_mut().name[..name.len()].copy_from_slice(name);
    h.set_cksum();
    let _ = ar.append(&h, data);
}

// An `index.json` to Go's tar reader, stored as `unused` after an extension header of `kind`.
fn put_hidden_index(
    ar: &mut tar::Builder<Vec<u8>>,
    kind: tar::EntryType,
    extension: &[u8],
    data: &[u8],
) {
    let mut h = header(extension.len() as u64, kind);
    h.set_cksum();
    let _ = ar.append(&h, extension);
    put_raw_name(ar, "unused", data);
}

// The second `index.json` that `Spec::second_index` picks, if any.
fn put_second_index(ar: &mut tar::Builder<Vec<u8>>, which: u8, data: &[u8]) {
    match which {
        9 => put_file(ar, "index.json", data),
        10 => put_raw_name(ar, "./index.json", data),
        11 => put_hidden_index(ar, tar::EntryType::GNULongName, b"index.json\0x", data),
        // The empty line ends the records to the tar crate.
        12 => put_hidden_index(
            ar,
            tar::EntryType::XHeader,
            b"13 comment=\n\n19 path=index.json\n",
            data,
        ),
        // Format 1.0, whose data starts with a block that holds the map.
        13 => {
            let mut mapped = format!("1\n0\n{}\n", data.len()).into_bytes();
            mapped.resize(512, 0);
            mapped.extend_from_slice(data);
            put_hidden_index(
                ar,
                tar::EntryType::XHeader,
                b"22 GNU.sparse.major=1\n22 GNU.sparse.minor=0\n30 GNU.sparse.name=index.json\n",
                &mapped,
            );
        }
        // Go joins the one empty offset into an empty map, so this is a plain file under the
        // header's name.
        14 => {
            let records = b"26 GNU.sparse.name=unused\n22 GNU.sparse.offset=\n";
            let mut h = header(records.len() as u64, tar::EntryType::XHeader);
            h.set_cksum();
            let _ = ar.append(&h, &records[..]);
            put_raw_name(ar, "index.json", data);
        }
        // At the root for a tool that extracts the archive and follows the link.
        15 => {
            let mut h = header(0, tar::EntryType::Symlink);
            let _ = ar.append_link(&mut h, "d", ".");
            put_raw_name(ar, "d/index.json", data);
        }
        // As above. The file between has another name than the link, unless both are read as text.
        16 => {
            let mut h = header(0, tar::EntryType::Symlink);
            h.as_old_mut().name[..2].copy_from_slice(b"d\xff");
            h.as_old_mut().linkname[0] = b'.';
            h.set_cksum();
            let _ = ar.append(&h, &b""[..]);
            put_raw_name(ar, b"d\xfe", b"");
            put_raw_name(ar, b"d\xff/index.json", data);
        }
        _ => {}
    }
}

// A hard link whose name goes into the header as written: the tar builder refuses a `..` one.
fn put_raw_link(ar: &mut tar::Builder<Vec<u8>>, name: &str, target: &str) {
    let mut h = header(0, tar::EntryType::Link);
    let _ = h.set_path(name);
    h.as_old_mut().linkname[..target.len()].copy_from_slice(target.as_bytes());
    h.set_cksum();
    let _ = ar.append(&h, &b""[..]);
}

// An empty file after a PAX header of `records`.
fn put_after_pax(ar: &mut tar::Builder<Vec<u8>>, records: &[u8]) {
    let mut h = header(records.len() as u64, tar::EntryType::XHeader);
    h.set_cksum();
    let _ = ar.append(&h, records);
    put_raw_name(ar, "cut", b"");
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
                r.and_then(|()| ar.append_data(&mut h, &base, &b""[..]))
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
    let dotdot = matches!(spec.dotdot % 16, 5 | 6 | 8 | 9);
    match spec.dotdot % 16 {
        5 => put_raw_name(&mut ar, "a/../../b", b""),
        6 => put_raw_link(&mut ar, "b", "a/../../b"),
        7 => {
            put_after_pax(&mut ar, b"27 SCHILY.xattr.user.a=a\nb\n12 path=pax\n");
            extracted += 1;
        }
        8 => put_after_pax(&mut ar, b"13 comment=\n\n12 path=pax\n"),
        9 => put_after_pax(&mut ar, b"25 comment=a\n12 path=pax\n"),
        _ => {}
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
    // The first image's layers hold something that unpack must refuse.
    refused: bool,
    // The layout itself does, so no image may unpack.
    layout_refused: bool,
    // The first image has layers, but its config names none.
    unnamed: bool,
}

// How many of `Spec::images` go into the archive. More than the 16 that one error names.
const MAX_IMAGES: usize = 20;

// Every image the index lists, with a place in the list.
fn images(spec: &Spec) -> impl Iterator<Item = (usize, &ImageSpec)> {
    spec.images.iter().take(MAX_IMAGES).enumerate()
}

// The image config `config` with the diff IDs of the image's layers.
fn config_of(
    mut config: serde_json::Map<String, serde_json::Value>,
    diff_ids: &[String],
) -> Vec<u8> {
    let rootfs = serde_json::json!({ "type": "layers", "diff_ids": diff_ids });
    config.insert("rootfs".into(), rootfs);
    serde_json::Value::Object(config).to_string().into()
}

// What `Spec::images` adds to the index, with the blobs that the archive holds for them.
fn more_images(spec: &Spec, blobs: &mut Vec<(String, Vec<u8>)>) -> Vec<serde_json::Value> {
    let mut store = |bytes: Vec<u8>| {
        let digest = hex(Sha256::digest(&bytes));
        blobs.push((digest.clone(), bytes));
        format!("sha256:{digest}")
    };
    let (mut top, mut nested) = (Vec::new(), Vec::new());
    for (i, image) in images(spec) {
        let digest = match image.place() {
            Place::Absent => format!("sha256:{}", image.text),
            Place::EmptyIndex => store(
                serde_json::json!({ "manifests": [], "annotations": { "n": i } })
                    .to_string()
                    .into(),
            ),
            Place::Held => {
                let mut ar = tar::Builder::new(Vec::new());
                put_file(&mut ar, "img", i.to_string().as_bytes());
                let layer = store(ar.into_inner().unwrap_or_default());
                let mut config = serde_json::Map::new();
                if image.by_config {
                    config = image.platform_json();
                }
                config.insert("n".into(), i.into());
                // The layer is not compressed, so its digest is its diff ID.
                let config = store(config_of(config, std::slice::from_ref(&layer)));
                let media = "application/vnd.oci.image.layer.v1.tar";
                store(
                    serde_json::json!({
                        "config": { "digest": config },
                        "layers": [{ "mediaType": media, "digest": layer }],
                    })
                    .to_string()
                    .into(),
                )
            }
        };
        let mut descriptor = serde_json::json!({ "digest": digest });
        if !image.by_config {
            descriptor["platform"] = image.platform_json().into();
        }
        if image.nested {
            nested.push(descriptor);
        } else {
            top.push(descriptor);
        }
    }
    if !nested.is_empty() {
        let index = serde_json::json!({ "manifests": nested }).to_string();
        top.push(serde_json::json!({ "digest": store(index.into()) }));
    }
    top
}

// What `--platform` must do with an archive whose layout is sound.
#[derive(Debug)]
enum Pick {
    // The first image, whose layers may still be refused.
    First,
    // The image at this place in `Spec::images`, which always unpacks.
    Image(usize),
    NoMatch,
    Several,
    // The archive lacks an image that matches, or that names no platform to skip it by, or it
    // nests an index too deep.
    Refused,
}

fn expected_pick(spec: &Spec, wanted: &Platform) -> Pick {
    let refused = images(spec).any(|(_, image)| match image.place() {
        Place::Held => false,
        Place::Absent => image.by_config || !image.names_arch() || image.matches(wanted),
        Place::EmptyIndex => image.nested,
    });
    if refused {
        return Pick::Refused;
    }
    let first = spec
        .platform
        .as_deref()
        .filter(|p| !spec.manifest_is_index && wanted.matches(p, p, Some(p)));
    let held = images(spec)
        .filter(|(_, image)| image.place() == Place::Held && image.matches(wanted))
        .map(|(i, _)| Pick::Image(i));
    let mut found: Vec<Pick> = first.map(|_| Pick::First).into_iter().chain(held).collect();
    match found.len() {
        0 => Pick::NoMatch,
        1 => found.remove(0),
        _ => Pick::Several,
    }
}

// Part of the one warning of a `--platform` run that applied `pick`, if it must give one. It never
// warns of the images that it passes over in the index.
fn pick_warning(spec: &Spec, expect: &Expect, pick: &Pick) -> Option<&'static str> {
    match pick {
        Pick::First => expect
            .unnamed
            .then_some("names no layers in rootfs.diff_ids"),
        // manifest.json then lists the first image, whose config names no platform.
        Pick::Image(i) if spec.docker_manifest % 32 == 11 => {
            assert!(
                spec.images[*i].by_config,
                "unpack applied an image whose config names no platform either, so docker load could \
                 run the one in manifest.json"
            );
            Some("in place of it, manifest.json names config")
        }
        _ => None,
    }
}

// Whether `read_archive` and the manifest.json check have nothing to refuse, so that the pick
// alone decides the outcome.
fn sound_layout(spec: &Spec) -> bool {
    !spec.tamper.is_multiple_of(32)
        && spec.sparse_index % 32 != 5
        && !matches!(spec.second_index % 32, 9..=16)
        && !matches!(spec.docker_manifest % 32, 11..=13)
}

// A `docker save` manifest.json that lists the first image, or `another` one: the same with the
// config as one more layer.
fn put_docker_manifest(
    ar: &mut tar::Builder<Vec<u8>>,
    layer_descs: &[serde_json::Value],
    config_digest: &str,
    another: bool,
) {
    let path = |digest: &str| format!("blobs/sha256/{digest}");
    let mut layers: Vec<String> = layer_descs
        .iter()
        .filter_map(|d| d["digest"].as_str())
        .map(|d| path(d.trim_start_matches("sha256:")))
        .collect();
    if another {
        layers.push(path(config_digest));
    }
    let items = serde_json::json!([{ "Config": path(config_digest), "Layers": layers }]);
    put_file(
        ar,
        "manifest.json",
        &serde_json::to_vec(&items).unwrap_or_default(),
    );
}

// Give the config a wrong list of diff IDs for some inputs, and say whether it did. Non-zero
// residues, for the reason `drop_first_digest` gives.
fn tamper_diff_ids(tamper: u8, diff_ids: &mut Vec<String>) -> bool {
    match tamper % 32 {
        9 => diff_ids
            .last_mut()
            .map(|id| *id = format!("sha256:{}", "0".repeat(64)))
            .is_some(),
        10 => diff_ids.pop().is_some(),
        _ => false,
    }
}

// Assemble the OCI-layout tarball (oci-layout + index.json + blobs) into `out`.
fn build_archive(spec: &Spec) -> (Vec<u8>, Expect) {
    let mut expect = Expect {
        extracted: 0,
        refused: false,
        layout_refused: false,
        unnamed: false,
    };
    // Each layer: (blob bytes, media type string).
    let mut blobs: Vec<(String, Vec<u8>)> = Vec::new(); // (digest_name, bytes) to write
    let mut layer_descs: Vec<serde_json::Value> = Vec::new();
    let mut diff_ids: Vec<String> = Vec::new();

    for (i, layer) in spec.layers.iter().take(4).enumerate() {
        let built = layer_tar(layer);
        expect.extracted += built.extracted;
        expect.refused |= built.sparse || built.dotdot || layer.trail % 16 == 3;
        let tar = built.tar;
        diff_ids.push(format!("sha256:{}", hex(Sha256::digest(&tar))));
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

    let wrong = tamper_diff_ids(spec.tamper, &mut diff_ids);
    // An empty list only gets a warning.
    expect.unnamed = !layer_descs.is_empty() && diff_ids.is_empty();
    expect.refused |= wrong && !expect.unnamed;
    let config_bytes = config_of(serde_json::Map::new(), &diff_ids);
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

    let mut listed = match &spec.platform {
        None => vec![serde_json::json!({ "digest": format!("sha256:{manifest_digest}") })],
        Some(p) => vec![
            serde_json::json!({
                "digest": format!("sha256:{manifest_digest}"),
                "platform": { "os": p, "architecture": p, "variant": p },
            }),
            serde_json::json!({ "digest": format!("sha256:{manifest_digest}") }),
        ],
    };
    listed.extend(more_images(spec, &mut blobs));
    let index = serde_json::json!({ "manifests": listed });

    // Optionally corrupt one blob's stored name so its content no longer matches — this must
    // trip the digest-verification failure, not a panic.
    if spec.tamper.is_multiple_of(32) {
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
    put_second_index(&mut ar, spec.second_index % 32, &index_bytes);
    expect.layout_refused |= matches!(spec.second_index % 32, 9..=16);
    if matches!(spec.docker_manifest % 32, 11 | 12) {
        let another = spec.docker_manifest % 32 == 12;
        put_docker_manifest(&mut ar, &layer_descs, &config_digest, another);
        expect.layout_refused |= another;
    }
    if spec.docker_manifest % 32 == 13 {
        put_raw_name(&mut ar, "repositories", b"{}");
        expect.layout_refused = true;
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
    platform: Option<&Platform>,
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
                !expect.refused && !expect.layout_refused,
                "unpack accepted a sparse or `..` entry, bytes after a layer's end, a wrong diff ID, \
                 a second index.json, or `repositories` without a manifest.json"
            );
            assert_eq!(
                report.files, expect.extracted,
                "unpack skipped an entry of a layer"
            );
            assert_eq!(
                report.warnings.is_empty(),
                spec.platform.is_none() && spec.images.is_empty() && !expect.unnamed,
                "unpack warns exactly when the index lists a second manifest, or the config names \
                 no layers"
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
    // The last image's platform, so a pick often finds one, or several under one platform's names.
    let named = images(&spec).last().and_then(|(_, image)| image.flag());
    let named = named.or_else(|| {
        let p = spec.platform.as_deref()?;
        format!("{p}/{p}/{p}").parse().ok()
    });
    let wanted = named.unwrap_or_else(|| "linux/amd64".parse().expect("a valid platform"));
    let picked = tmp.path().join("picked");
    let Ok(result) = unpack(&archive, &bytes, spec.piped, &picked, Some(&wanted)) else {
        return;
    };
    let expected = expected_pick(&spec, &wanted);
    match result {
        Err(err) => {
            let shown = format!("{err:#}");
            assert!(
                !shown.chars().any(breaks_a_line),
                "an unpack --platform error carries a character that breaks a line: {shown:?}"
            );
            if sound_layout(&spec) {
                let right = match expected {
                    Pick::First | Pick::Refused => true,
                    Pick::Image(_) => false,
                    Pick::NoMatch => shown.contains("the archive holds no image for"),
                    Pick::Several => shown.contains("images in the archive match"),
                };
                assert!(right, "{wanted}: {expected:?} expected, not {shown:?}");
            }
        }
        Ok(report) => {
            assert!(
                !expect.layout_refused,
                "unpack --platform accepted a refused archive"
            );
            match expected {
                Pick::First => {
                    assert!(
                        !expect.refused,
                        "unpack --platform accepted a refused layer"
                    );
                    assert_eq!(
                        report.files, expect.extracted,
                        "unpack --platform skipped an entry"
                    );
                }
                Pick::Image(i) => assert_eq!(
                    std::fs::read(picked.join("img")).ok(),
                    Some(i.to_string().into_bytes()),
                    "unpack --platform applied another image"
                ),
                _ => panic!("{wanted}: {expected:?} expected, not an unpacked image"),
            }
            let want = pick_warning(&spec, &expect, &expected);
            assert!(
                report.warnings.len() == usize::from(want.is_some())
                    && report
                        .warnings
                        .iter()
                        .zip(want)
                        .all(|(w, want)| w.contains(want)),
                "{expected:?}: {want:?} expected, not {:?}",
                report.warnings
            );
        }
    }
});
