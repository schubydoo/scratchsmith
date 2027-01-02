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
//!
//! `Extra` adds what the tar builder and the entries above do not make: hard links, devices, FIFOs,
//! PAX global headers, modes, AUFS names, overlay attributes, image names, and odd image configs. Some
//! links aim at a folder beside the output, by a relative or an absolute path, and nothing there may
//! change. If the first image holds only files, folders, symlinks and whiteouts, a small model that reads
//! each path as it is written says which files it must have, and which file capabilities the report lists.
//!
//! Each input also gives one `PaxEntry`: a file or link after a PAX header of arbitrary records, also
//! with newlines and wrong lengths. It unpacks from an image of its own, and what unpack makes of it
//! is compared with a second reading of the header, as Go's tar reader splits it.

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use scratchsmith::display::breaks_a_line;
use scratchsmith::platform::Platform;
use scratchsmith::report::UnpackReport;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::Write as _;
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Component, Path, PathBuf};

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
    // More images in the index, after the first. A `Vec`, as `extras` is.
    images: Vec<ImageSpec>,
    // Last, and a `Vec`, so an input from before this field still decodes to the same layers, flags
    // and images, and is not too short. An input with extras has a sound layout (`sound_for_extras`).
    extras: Vec<Extra>,
}

// An input is read twice from its start: as an image, and as one PAX entry, which `run_pax` unpacks
// alone. A field after the others of `Spec` would rarely get two records, which most of the checks need.
#[derive(Debug)]
struct Input {
    spec: Spec,
    pax: PaxEntry,
}

impl<'a> Arbitrary<'a> for Input {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let bytes = u.peek_bytes(u.len()).unwrap_or_default();
        Ok(Input {
            pax: PaxEntry::arbitrary_take_rest(arbitrary::Unstructured::new(bytes))?,
            spec: Spec::arbitrary(u)?,
        })
    }

    fn arbitrary_take_rest(u: arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let bytes = u.peek_bytes(u.len()).unwrap_or_default();
        Ok(Input {
            pax: PaxEntry::arbitrary_take_rest(arbitrary::Unstructured::new(bytes))?,
            spec: Spec::arbitrary_take_rest(u)?,
        })
    }

    fn size_hint(depth: usize) -> (usize, Option<usize>) {
        Spec::size_hint(depth)
    }
}

// One more entry of a layer, a name for an image, or an odd config for the first image. A few bits
// each pick from a short list, so names meet and links find their targets. An entry is only four
// bytes, because libFuzzer starts with short inputs.
#[derive(Arbitrary, Clone, Copy, Debug)]
struct Extra {
    // The low 4 bits pick the kind and the next 2 the layer. The high bit puts the entry before the
    // layer's own, where a PAX global header counts as a leading one. The bit between them, with the
    // high bit of `how`, gives the entry an overlay attribute, or a blank mode as `blank` reads it.
    what: u8,
    // The path of the entry, as `path_of` reads it, or the image that a name is for.
    at: u8,
    // The path that a link names, a device's number, the marker, or the names of an image.
    to: u8,
    // The low 4 bits pick a form of the kind, which is the tar type of a file, and the next 3 the mode.
    // From form 8 on, an entry lies in the last folder or link before it.
    how: u8,
}

// The last file and the last folder or link that the extras made, for a later one to name.
struct Near {
    file: String,
    folder: String,
}

#[derive(Clone, Copy, PartialEq)]
enum What {
    File,
    Dir,
    Symlink,
    HardLink,
    CharDevice,
    BlockDevice,
    Fifo,
    Global,
    Marker,
    Name,
    Config,
}

const WHATS: [What; 16] = [
    What::File,
    What::Dir,
    What::Symlink,
    What::HardLink,
    What::CharDevice,
    What::BlockDevice,
    What::Fifo,
    What::Global,
    What::Marker,
    What::Name,
    What::Config,
    What::File,
    What::Symlink,
    What::HardLink,
    What::Marker,
    What::Global,
];
// The three parts of a path, where an empty one drops out.
const FIRST: [&str; 8] = [
    "a",
    "b",
    "d",
    ".wh..wh.plnk",
    ".wh..wh.orph",
    "/a",
    "/.wh..wh.plnk",
    "./b",
];
const SECOND: [&str; 8] = ["", "a", "b", "d", "f", ".wh.a", ".wh..wh.plnk", ""];
const THIRD: [&str; 4] = ["", "a", "b", ".wh.a"];
const MODES: [u32; 8] = [0o755, 0o644, 0o500, 0o000, 0o4755, 0o2755, 0o6711, 0o1777];
// For the image root. Some keep out a user of its group, or every other user.
const ROOT_MODES: [u32; 8] = [0o755, 0o700, 0o750, 0o701, 0o711, 0o000, 0o1777, 0o2710];
// The kernel's mknod cuts 4096 and 1048576 to 0.
const MAJORS: [u32; 4] = [1, 0, 8, 4096];
const MINORS: [u32; 4] = [3, 0, 1, 1 << 20];
// One extended attribute, or one given twice, and whether unpack must refuse it on a file.
type Attribute = (&'static [(&'static str, &'static str)], bool);
const ATTRIBUTES: [Attribute; 28] = [
    (&[("trusted.overlay.opaque", "y")], true),
    (&[("user.overlay.opaque", "yy")], true),
    (&[("trusted.overlay.redirect", "/b")], true),
    (&[("user.overlay.redirect", "")], true),
    (&[("trusted.overlay.whiteout", "")], true),
    (&[("user.overlay.whiteout", "y")], true),
    (&[("trusted.overlay.whiteouts", "y")], true),
    (&[("trusted.overlay.metacopy", "")], true),
    (&[("user.overlay.metacopy", "y")], true),
    (
        &[("user.overlay.opaque", "x"), ("user.overlay.opaque", "y")],
        true,
    ),
    (&[("user.fuseoverlayfs.opaque", "y")], true),
    (&[("user.overlay.origin", "a")], false),
    (&[("trusted.overlay.origin", "\n\n")], false),
    (&[("trusted.overlay.opaque", "x")], false),
    (&[("user.overlay.opaque", "")], false),
    (
        &[
            ("trusted.overlay.opaque", "y"),
            ("trusted.overlay.opaque", "x"),
        ],
        false,
    ),
    (&[("user.overlay.impure", "y")], false),
    (&[("user.overlay.nlink", "U+1")], false),
    (&[("trusted.overlay.overlay.opaque", "y")], false),
    (&[("trusted.overlay.overlay.metacopy", "")], false),
    (&[("user.a", "trusted.overlay.opaque=y")], false),
    (&[("user.fuseoverlayfs.opaque", "x")], false),
    (&[("user.fuseoverlayfs.origin", "b")], false),
    (&[("user.fuseoverlayfs.origin", "../b")], false),
    // From here on at the end, so that the fixed cases below keep their numbers.
    (&[("user.overlay.whiteouts", "")], true),
    // File capabilities of version 2, of version 3 after a value that does not decode, and cut short.
    (&[(CAPABILITY, NET_RAW)], false),
    (&[(CAPABILITY, "\x01"), (CAPABILITY, ROOT_ID)], false),
    (&[(CAPABILITY, "\x01\0\0\x02")], false),
];
const CAPABILITY: &str = "security.capability";
const NET_RAW: &str = "\x01\0\0\x02\0\x20\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
const ROOT_ID: &str = "\0\0\0\x03\x01\0\0\0\x02\0\0\0\x03\0\0\0\x04\0\0\0\x05\0\0\0";
// The folder beside the output, and what a link names in it: the folder itself, or one of these.
const HOST: &str = "host";
const IN_HOST: [&str; 4] = ["", "/a", "/d", "/d/a"];
// The folders between the temporary folder and the output, so that a link with a few `..` too many
// still ends where the check looks.
const DEEP: &str = "1/2";

fn one<T: Copy>(of: &[T], pick: u8) -> T {
    of[usize::from(pick) % of.len()]
}

// As a runtime cleans the name first: `.wh.a/.` is a marker too.
fn is_marker(name: impl AsRef<OsStr>) -> bool {
    let last = Path::new(&name).file_name();
    last.is_some_and(|last| last.as_bytes().starts_with(b".wh."))
}

// The path that a byte picks: 3 bits for each of the first two parts, and 2 for the last.
fn path_of(pick: u8) -> String {
    let mut path = one(&FIRST, pick).to_string();
    for part in [one(&SECOND, pick >> 3), one(&THIRD, pick >> 6)] {
        if !part.is_empty() {
            path = format!("{path}/{part}");
        }
    }
    path
}

// Whether a hard link to `target` leaves the image root or names it.
fn leaves_root(target: &str) -> bool {
    let mut depth = 0;
    for part in target.split('/').filter(|part| !matches!(*part, "" | ".")) {
        match part {
            ".." if depth == 0 => return true,
            ".." => depth -= 1,
            _ => depth += 1,
        }
    }
    depth == 0
}

// What an extra entry means for a run that succeeds.
#[allow(clippy::struct_excessive_bools)] // Each is a fact of its own.
#[derive(Default)]
struct Meant {
    // It counts as a file of the report.
    extracted: bool,
    // unpack must refuse the layer.
    refused: bool,
    // It does so for an overlay attribute.
    attribute: bool,
    // As in `Built`.
    refused_type: bool,
    root_file: bool,
    root_mode: Option<u32>,
    placed: Option<(String, Node)>,
}

impl Extra {
    fn what(self) -> What {
        one(&WHATS, self.what)
    }

    // Its layer, if it is an entry of one.
    fn in_layer(self) -> Option<usize> {
        let entry = !matches!(self.what(), What::Name | What::Config);
        entry.then_some(usize::from(self.what >> 4) % MAX_LAYERS)
    }

    fn leads(self) -> bool {
        self.what >= 0x80
    }

    // Two bits that only `blank` reads too, where they give no attribute, so that most inputs from
    // before the attributes decode to the same layers.
    fn attribute(self) -> Option<Attribute> {
        let has = self.what & 0x40 != 0 && self.how & 0x80 != 0;
        has.then(|| one(&ATTRIBUTES, self.at.wrapping_add(self.to)))
    }

    // A mode field with no digit, in place of the mode 0. It needs the high bit of `how` clear, so an
    // entry never has this and an attribute.
    fn blank(self) -> bool {
        self.what & 0x40 != 0 && self.how & 0xf0 == 0x30
    }

    // The form of its kind, up to 15.
    fn form(self) -> u8 {
        self.how % 16
    }

    // Of 8 files, one has the type 7 and one the type `V`, which Docker and podman refuse.
    fn file_type(self) -> tar::EntryType {
        match self.form() % 8 {
            6 => tar::EntryType::Continuous,
            7 => tar::EntryType::new(b'V'),
            _ => tar::EntryType::Regular,
        }
    }

    fn mode(self) -> u32 {
        let root = self.what() == What::Dir && matches!(self.form(), 14 | 15);
        one(if root { &ROOT_MODES } else { &MODES }, self.how >> 4)
    }

    fn name(self, near: &Near) -> String {
        if self.what() != What::Marker {
            return match self.form() {
                // The image root, as the AWS Lambda base images store it.
                15 if self.what() == What::Dir => String::new(),
                14 if self.what() == What::Dir => one(&["./", ".", "/"], self.at).into(),
                // The root again, as an entry that is no folder.
                13 if !matches!(self.what(), What::Dir | What::Global) => {
                    one(&[".", "./.", "/."], self.at).into()
                }
                0..=7 => path_of(self.at),
                _ => format!("{}/{}", near.folder, one(&["a", "b", "d", "f"], self.at)),
            };
        }
        let marker = match self.to >> 2 & 0xf {
            // These three name no file, which unpack must refuse.
            0 => ".wh.",
            1 => ".wh..",
            2 => ".wh...",
            3..=6 => ".wh..wh..opq",
            // It deletes a file with the name of the marker above.
            15 => ".wh..wh..wh..opq",
            n => one(&[".wh.a", ".wh.b", ".wh.d", ".wh.f"], n),
        };
        match (self.to % 4, self.form()) {
            (3, _) => marker.into(),
            (_, 0..=7) => format!("{}/{marker}", path_of(self.at)),
            _ => format!("{}/{marker}", near.folder),
        }
    }

    // Where the link `name` leads: into the image, or to `host`, the absolute path of `HOST`.
    fn target(self, name: &str, host: &str, near: &Near) -> String {
        let path = path_of(self.to);
        let in_host = one(&IN_HOST, self.to);
        match self.form() % 8 {
            0 => near.file.clone(),
            1 => path,
            2 => format!("/{path}"),
            3 => format!("../{path}"),
            4 => format!("{host}{in_host}"),
            5 if self.what() == What::HardLink => format!("../{HOST}{in_host}"),
            // From the folder of the link to the one that holds the output.
            5 => {
                let up = name.split('/').filter(|part| !matches!(*part, "" | "."));
                format!("{}{HOST}{in_host}", "../".repeat(up.count()))
            }
            6 => ".".into(),
            _ => "../..".into(),
        }
    }

    // Adds the entry to a layer.
    fn put(self, ar: &mut tar::Builder<Vec<u8>>, host: &str, near: &mut Near) -> Meant {
        let (name, what) = (self.name(near), self.what());
        if what == What::Global {
            return self.put_global(ar, &name);
        }
        let mut refused = false;
        let mut h = header(
            0,
            match what {
                What::Dir => tar::EntryType::Directory,
                What::Symlink => tar::EntryType::Symlink,
                What::HardLink => tar::EntryType::Link,
                What::CharDevice => tar::EntryType::Char,
                What::BlockDevice => tar::EntryType::Block,
                What::Fifo => tar::EntryType::Fifo,
                What::File => self.file_type(),
                _ => tar::EntryType::Regular,
            },
        );
        h.set_mode(self.mode());
        if self.blank() {
            h.as_old_mut().mode = [0; 8];
        }
        h.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
        let body = [self.how];
        let body = if what == What::File { &body[..] } else { b"" };
        h.set_size(body.len() as u64);
        let attribute = self.attribute();
        if let Some((records, _)) = attribute {
            put_attribute(ar, records);
        }
        match what {
            What::Symlink | What::HardLink => {
                let target = self.target(&name, host, near);
                refused = what == What::HardLink && leaves_root(&target);
                let field = &mut h.as_old_mut().linkname;
                if let Some(field) = field.get_mut(..target.len()) {
                    field.copy_from_slice(target.as_bytes());
                } else {
                    let mut long = header(target.len() as u64, tar::EntryType::GNULongLink);
                    long.set_cksum();
                    let _ = ar.append(&long, target.as_bytes());
                }
            }
            What::CharDevice | What::BlockDevice => {
                let (major, minor) = (one(&MAJORS, self.to), one(&MINORS, self.to >> 2));
                let _ = h.set_device_major(major);
                let _ = h.set_device_minor(minor);
                let zero = major.trailing_zeros() >= 12 && minor.trailing_zeros() >= 20;
                refused = what == What::CharDevice && zero;
            }
            What::Marker => {
                let marker = name.rsplit('/').next();
                refused =
                    matches!(marker, Some(".wh." | ".wh.." | ".wh...")) || name == ".wh..wh..opq";
            }
            _ => {}
        }
        h.set_cksum();
        let _ = ar.append(&h, body);
        match what {
            What::File => near.file.clone_from(&name),
            // Not a long one, so that each name fits the field of the header.
            What::Dir | What::Symlink if (1..45).contains(&name.len()) => {
                near.folder.clone_from(&name);
            }
            _ => {}
        }
        // unpack reads each entry whose name is a marker's as one, whatever its type.
        let extracted = !is_marker(&name);
        let placed = match what {
            What::File => {
                let records = attribute.iter().flat_map(|(records, _)| *records);
                let capability = records.rev().find(|(key, _)| *key == CAPABILITY);
                Some(Node::File(
                    body.to_vec(),
                    capability.map(|(_, value)| *value),
                ))
            }
            What::Symlink => Some(Node::Link),
            // The node of a marker is not read.
            What::Dir | What::Marker => Some(Node::Dir),
            _ => None,
        };
        let attribute = extracted && attribute.is_some_and(|(_, refused)| refused);
        // A marker's too.
        let blank = what == What::Dir && self.blank();
        Meant {
            extracted,
            refused: attribute || blank || refused && (extracted || what == What::Marker),
            attribute,
            refused_type: extracted
                && what == What::File
                && self.file_type() != tar::EntryType::Regular,
            root_file: what != What::Dir && matches!(&*name, "." | "./." | "/."),
            root_mode: (what == What::Dir && matches!(&*name, "" | "./" | "." | "/"))
                .then(|| self.mode()),
            placed: placed.map(|node| (name, node)),
        }
    }

    // A PAX global header, named by its tar header or by a `path` record.
    fn put_global(self, ar: &mut tar::Builder<Vec<u8>>, name: &str) -> Meant {
        // The length of a record counts its own digits.
        let record = format!(" path={name}\n");
        let len = record.len() + if record.len() + 1 < 10 { 1 } else { 2 };
        let (stored, body, refused) = match self.form() {
            5 => (format!("../{name}"), String::new(), true),
            // The length is wrong.
            6 => (name.to_string(), format!("5{record}"), true),
            3 | 4 | 10.. => ("pax_global_header".into(), format!("{len}{record}"), false),
            _ => (name.to_string(), "13 comment=a\n".into(), false),
        };
        let mut h = header(body.len() as u64, tar::EntryType::XGlobalHeader);
        h.as_old_mut().name[..stored.len()].copy_from_slice(stored.as_bytes());
        h.set_cksum();
        let _ = ar.append(&h, body.as_bytes());
        Meant {
            extracted: false,
            refused: refused || is_marker(name),
            attribute: false,
            refused_type: false,
            root_file: false,
            root_mode: None,
            placed: None,
        }
    }

    // Gives one image of the index list a name. Docker takes the first of the two that is not empty.
    // `names` holds what it takes for each image.
    fn annotate(self, listed: &mut [serde_json::Value], names: &mut [String]) {
        const IMAGE: &str = "io.containerd.image.name";
        const REF: &str = "org.opencontainers.image.ref.name";
        let at = usize::from(self.at) % listed.len();
        let name = one(&["app", "b", "", "line\nbreak"], self.to >> 3);
        let (annotations, name) = match self.to % 8 {
            0 => (serde_json::json!({ IMAGE: name }), name),
            1 => (serde_json::json!({ REF: name }), name),
            2 => (serde_json::json!({ IMAGE: "", REF: name }), name),
            3 => (serde_json::json!({ IMAGE: 5, REF: name }), name),
            4..=6 => (serde_json::json!({ IMAGE: "app", REF: name }), "app"),
            _ => (serde_json::json!(name), ""),
        };
        listed[at]["annotations"] = annotations;
        names[at] = name.into();
    }

    // An image config of a wrong type or with a repeated key, for an image with these diff IDs.
    fn config(self, ids: &[String]) -> OddConfig {
        use Ids::{Named, None, Refused};
        let ids = serde_json::json!(ids);
        let (text, reads, parses) = match self.form() {
            0 => (r#"{"rootfs":"layers"}"#.into(), None, true),
            1 => (r#"{"rootfs":{"diff_ids":null}}"#.into(), None, true),
            2 => (format!(r#"{{"rootfs":[{ids}]}}"#), None, true),
            3 => ("[]".into(), None, true),
            4 => ("text".into(), None, false),
            5 => (r#"{"rootfs":{"diff_ids":"x"}}"#.into(), Refused, true),
            6 => (r#"{"rootfs":{"diff_ids":[1]}}"#.into(), Refused, true),
            7 => (r#"{"rootfs":{"diff_ids":{}}}"#.into(), Refused, true),
            8 => ("{".into(), Refused, false),
            9 => {
                let rootfs = format!(r#""rootfs":{{"diff_ids":{ids}}}"#);
                (format!("{{{rootfs},{rootfs}}}"), Refused, false)
            }
            10 => {
                let twice = format!(r#"{{"rootfs":{{"diff_ids":{ids},"diff_ids":[]}}}}"#);
                (twice, Refused, false)
            }
            11 => {
                let other = format!(r#"{{"rootfs":{{"diff_ids":{ids}}},"Rootfs":{{}}}}"#);
                (other, Refused, false)
            }
            12 => {
                let other = format!(r#"{{"rootfs":{{"diff_ids":{ids},"Diff_IDs":[]}}}}"#);
                (other, Refused, false)
            }
            13 => {
                let twice = format!(r#"{{"os":"a","os":"a","rootfs":{{"diff_ids":{ids}}}}}"#);
                (twice, Refused, false)
            }
            _ => {
                let parts = r#""os":5,"architecture":["amd64"],"variant":{}"#;
                (
                    format!(r#"{{{parts},"rootfs":{{"diff_ids":{ids}}}}}"#),
                    Named,
                    true,
                )
            }
        };
        OddConfig {
            text,
            ids: reads,
            parses,
        }
    }
}

struct OddConfig {
    text: String,
    ids: Ids,
    // unpack can read its platform, although it names none.
    parses: bool,
}

// What unpack makes of the diff IDs of a config.
#[derive(Clone, Copy, PartialEq)]
enum Ids {
    // They are those it was given.
    Named,
    // There are none, which only gets a warning.
    None,
    Refused,
}

// One more image that the index lists. A held one has a layer of its own, a file `img` that
// holds the image's place in the list. Each choice is one byte, and zeros are a held linux/amd64
// image, so a short input already lists images that match one platform.
#[derive(Arbitrary, Debug)]
struct ImageSpec {
    os: u8,
    arch: u8,
    variant: u8,
    // The low 3 bits. With both `SHARES` bits, a held image has the config and the layer of the held
    // one before it. No other field reads those bits.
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

const SHARES: u8 = 0x60;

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
    // Or a file, or its whiteout, in a folder whose path is too long for one call of the kernel.
    // Or a file or a folder after an empty GNU long name, which unpack must refuse: to tar it has no name, and
    // Go keeps the header's.
    dotdot: u8,
}

// What one layer's tar holds, for the check after a run that succeeds.
#[allow(clippy::struct_excessive_bools)] // Each is a fact of its own.
struct Built {
    tar: Vec<u8>,
    // Entries the extraction writes: every one but a `.wh.` marker and a PAX global header.
    extracted: usize,
    // A sparse entry, which unpack must refuse before it writes anything.
    sparse: bool,
    // An entry with a `..` part, a hard link above the root, or a file to which tar and Go give
    // different names because of a newline in a PAX value or an empty GNU long name. unpack must refuse
    // each.
    dotdot: bool,
    // An extra entry that unpack must refuse.
    odd: bool,
    // One of them has an overlay attribute that unpack must refuse.
    attribute: bool,
    // One of them has a type that Docker and podman refuse.
    refused_type: bool,
    // One of them stands for the image root and is no folder.
    root_file: bool,
    // The mode of the last folder for the image root.
    root_mode: Option<u32>,
    // What its whiteout or its file in `deep_dir` makes of that file.
    deep: Option<bool>,
    // Each entry and whiteout by its stored name, in the order of the tar. `None` if it holds an extra entry
    // of another type, or the file after a PAX header. A sparse entry counts as a folder, because unpack
    // refuses the layer.
    placed: Option<Vec<(String, Node)>>,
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

// A PAX header that gives the next entry these extended attributes.
fn put_attribute(ar: &mut tar::Builder<Vec<u8>>, records: &[(&str, &str)]) {
    let mut body = String::new();
    for (name, value) in records {
        let record = format!(" SCHILY.xattr.{name}={value}\n");
        // Each length has two digits, which it counts too.
        body = format!("{body}{}{record}", record.len() + 2);
    }
    let mut h = header(body.len() as u64, tar::EntryType::XHeader);
    h.set_cksum();
    let _ = ar.append(&h, body.as_bytes());
}

// An empty file after a PAX header of `records`.
fn put_after_pax(ar: &mut tar::Builder<Vec<u8>>, records: &[u8]) {
    let mut h = header(records.len() as u64, tar::EntryType::XHeader);
    h.set_cksum();
    let _ = ar.append(&h, records);
    put_raw_name(ar, "cut", b"");
}

// The folder of `Built::deep`. Its path alone is longer than the 4096 bytes that the kernel takes, and no
// other entry has a name this long.
fn deep_dir() -> String {
    vec!["p".repeat(200); 21].join("/")
}

// An empty entry of `kind`, whose name goes into a GNU long name header.
fn put_long_name(ar: &mut tar::Builder<Vec<u8>>, name: &str, kind: tar::EntryType) {
    let mut h = header(name.len() as u64, tar::EntryType::GNULongName);
    h.set_cksum();
    let _ = ar.append(&h, name.as_bytes());
    let mut h = header(0, kind);
    h.as_old_mut().name[..4].copy_from_slice(b"deep");
    h.set_cksum();
    let _ = ar.append(&h, &b""[..]);
}

// Build one layer's uncompressed tar from its entries, with `extras` before and after them.
// Best-effort: a rejected entry is skipped, never fatal.
#[allow(clippy::too_many_lines)] // one straight run: each kind of entry, then the odd ones
fn layer_tar(spec: &LayerSpec, extras: &[Extra], host: &str, near: &mut Near) -> Built {
    let mut ar = tar::Builder::new(Vec::new());
    let (mut extracted, mut sparse, mut odd, mut attribute) = (0, false, false, false);
    let (mut refused_type, mut root_file, mut rooted) = (false, false, false);
    let mut root_mode = None;
    let (mut placed, mut deep) = (Some(Vec::new()), None);
    let mut put_extras = |ar: &mut tar::Builder<Vec<u8>>,
                          lead: bool,
                          extracted: &mut usize,
                          placed: &mut Option<Vec<_>>| {
        for extra in extras.iter().filter(|extra| extra.leads() == lead) {
            let meant = extra.put(ar, host, near);
            *extracted += usize::from(meant.extracted);
            odd |= meant.refused;
            attribute |= meant.attribute;
            refused_type |= meant.refused_type;
            root_file |= meant.root_file;
            root_mode = meant.root_mode.or(root_mode);
            if matches!(&meant.placed, Some((name, _)) if name.is_empty()) {
                // unpack must refuse a second one.
                odd |= rooted;
                rooted = true;
            }
            match (placed.as_mut(), meant.placed) {
                (Some(placed), Some(entry)) => placed.push(entry),
                _ => *placed = None,
            }
        }
    };
    put_extras(&mut ar, true, &mut extracted, &mut placed);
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
            extracted += usize::from(!is_marker(&stored));
            if let Some(placed) = &mut placed {
                let node = match &e.kind {
                    Kind::File(body) => Node::File(body[..body.len().min(256)].to_vec(), None),
                    Kind::Symlink(_) => Node::Link,
                    _ => Node::Dir,
                };
                placed.push((stored, node));
            }
        }
    }
    put_extras(&mut ar, false, &mut extracted, &mut placed);
    let dotdot = matches!(spec.dotdot % 16, 5 | 6 | 8 | 9 | 12 | 13);
    match spec.dotdot % 16 {
        5 => put_raw_name(&mut ar, "a/../../b", b""),
        6 => put_raw_link(&mut ar, "b", "a/../../b"),
        7 => {
            put_after_pax(&mut ar, b"27 SCHILY.xattr.user.a=a\nb\n12 path=pax\n");
            extracted += 1;
            placed = None;
        }
        // Not in `placed`, because no single path opens it.
        10 | 11 => {
            deep = Some(spec.dotdot % 16 == 10);
            let file = if deep == Some(true) { "f" } else { ".wh.f" };
            let name = format!("{}/{file}", deep_dir());
            put_long_name(&mut ar, &name, tar::EntryType::Regular);
            extracted += usize::from(deep == Some(true));
        }
        8 => put_after_pax(&mut ar, b"13 comment=\n\n12 path=pax\n"),
        9 => put_after_pax(&mut ar, b"25 comment=a\n12 path=pax\n"),
        12 => put_long_name(&mut ar, "", tar::EntryType::Regular),
        // With no long name, a folder with an empty name is the root.
        13 => put_long_name(&mut ar, "", tar::EntryType::Directory),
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
        odd,
        attribute,
        refused_type,
        root_file,
        root_mode,
        deep,
        placed,
    }
}

// What the image has at a path. The value of a link does not count.
#[derive(Clone, Debug, PartialEq)]
enum Node {
    // With the value of its capability attribute, which unpack reports and does not set.
    File(Vec<u8>, Option<&'static str>),
    Dir,
    Link,
}

// Each path of the image but its root.
type Tree = BTreeMap<PathBuf, Node>;

// Takes out all that lies beneath `path`, and `path` itself unless `keep`.
fn take_out(tree: &mut Tree, path: &Path, keep: bool) {
    tree.retain(|at, _| !at.starts_with(path) || keep && at == path);
}

// Makes `dir` and the folders above it. A file on the way is replaced if `over`. `false` if a link, or a file
// that stays, is on the way.
fn make_dirs(tree: &mut Tree, dir: &Path, over: bool) -> bool {
    let mut at = PathBuf::new();
    for part in dir {
        at.push(part);
        match tree.get(&at) {
            Some(Node::Dir) => {}
            Some(Node::Link) => return false,
            Some(Node::File(..)) if !over => return false,
            _ => _ = tree.insert(at.clone(), Node::Dir),
        }
    }
    true
}

// The image after one more layer, if unpack takes that layer. This reads each path as it is written: a
// whiteout never deletes what a link leads to, also if the layer replaces that link. `None` if an entry lies
// beneath a file or link that is there when it comes.
fn with_layer(mut tree: Tree, placed: Vec<(String, Node)>) -> Option<Tree> {
    let plain = |name: &str| -> PathBuf {
        let parts = Path::new(name).components();
        parts
            .filter(|part| matches!(part, Component::Normal(_)))
            .collect()
    };
    let placed = placed.into_iter().map(|(name, node)| (plain(&name), node));
    let (markers, entries): (Vec<_>, Vec<_>) = placed.partition(|(path, _)| is_marker(path));
    let markers: Vec<_> = markers
        .iter()
        .filter_map(|(path, _)| {
            let name = path.file_name()?.as_bytes().strip_prefix(b".wh.")?;
            let file = (name != b".wh..opq").then(|| path.with_file_name(OsStr::from_bytes(name)));
            Some((path.parent()?, file))
        })
        .collect();
    for (dir, _) in markers.iter().filter(|(_, file)| file.is_none()) {
        take_out(&mut tree, dir, true);
    }
    for (dir, _) in &markers {
        // Beneath a link, the layer has an entry for the folder.
        make_dirs(&mut tree, dir, true);
    }
    for file in markers.iter().filter_map(|(_, file)| file.as_ref()) {
        take_out(&mut tree, file, false);
    }
    // The root is there.
    let entries = entries
        .into_iter()
        .filter(|(path, _)| path != Path::new(""));
    for (path, node) in entries {
        if !make_dirs(&mut tree, path.parent()?, false) {
            return None;
        }
        if node != Node::Dir || tree.get(&path) != Some(&Node::Dir) {
            take_out(&mut tree, &path, false);
            tree.insert(path, node);
        }
    }
    Some(tree)
}

// What lies in `dir`, a folder of the output `out`.
fn read_tree(out: &Path, dir: &Path, tree: &mut Tree) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let (path, kind) = (entry.path(), entry.file_type()?);
        let node = if kind.is_dir() {
            read_tree(out, &path, tree)?;
            Node::Dir
        } else if kind.is_symlink() {
            Node::Link
        } else {
            // A layer can close a file to its owner.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
            Node::File(std::fs::read(&path)?, None)
        };
        let rel = path.strip_prefix(out).unwrap_or(&path);
        tree.insert(rel.to_path_buf(), node);
    }
    Ok(())
}

// Whether unpack says that it could not make the folder of a whiteout.
fn left_out(warning: &str) -> bool {
    warning.starts_with("unpack left out directories ")
}

fn assert_tree(expect: &Expect, warnings: &[String], out: &Path) {
    // No single path opens the folders of `deep_dir`.
    let Some(want) = expect.tree.as_ref().filter(|_| expect.deep.is_none()) else {
        return;
    };
    if warnings.iter().any(|w| left_out(w)) {
        return;
    }
    let mut want = want.clone();
    for node in want.values_mut() {
        if let Node::File(_, capability) = node {
            *capability = None;
        }
    }
    let mut tree = Tree::new();
    // The folders can be closed too.
    open_up(out).expect("the output opens");
    read_tree(out, out, &mut tree).expect("the output is readable");
    assert_eq!(tree, want, "the image has other files");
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
#[allow(clippy::struct_excessive_bools)] // Each is a fact of its own.
#[derive(Default)]
struct Expect {
    extracted: usize,
    // The first image's layers hold something that unpack must refuse.
    refused: bool,
    // An overlay attribute among them.
    attribute: bool,
    // They hold an entry of a type that Docker and podman refuse, which only gets a warning.
    refused_type: bool,
    // They hold one for the image root that is no folder, which only gets a warning too.
    root_file: bool,
    // The mode of the last folder for the image root, which can get a warning.
    root_mode: Option<u32>,
    // The layout itself does, so no image may unpack.
    layout_refused: bool,
    // The first image has layers, but its config names none.
    unnamed: bool,
    // The first image's config cannot be parsed, so a pick that reads its platform fails.
    unparsed: bool,
    // A folder can be closed to its owner.
    closed: bool,
    // Whether it has the file in `deep_dir`, if a layer is about that file.
    deep: Option<bool>,
    // The files of the first image, if each layer holds only files, folders, symlinks and whiteouts.
    tree: Option<Tree>,
}

// How many layers the first image has at most, and how many extras an input has.
const MAX_LAYERS: usize = 4;
const MAX_EXTRAS: usize = 24;

// How many of `Spec::images` go into the archive. More than the 16 that one error names.
const MAX_IMAGES: usize = 20;

// Every image the index lists, with a place in the list.
fn images(spec: &Spec) -> impl Iterator<Item = (usize, &ImageSpec)> {
    spec.images.iter().take(MAX_IMAGES).enumerate()
}

// The place in the list of the image whose config and layer the held image at `i` has: its own, or
// that of the held one before it.
fn config_owner(spec: &Spec, i: usize) -> usize {
    let held = |i: &usize| spec.images[*i].place() == Place::Held;
    let own = |i: &usize| spec.images[*i].place & SHARES != SHARES;
    let mut before = (0..=i).rev().filter(held);
    before.find(own).unwrap_or_else(|| {
        // Not one has a config of its own, so the first one does after all.
        (0..=i).find(held).unwrap_or(i)
    })
}

// Whether `--platform wanted` matches the held image at `i`, by its descriptor or by its config.
fn held_matches(spec: &Spec, i: usize, wanted: &Platform) -> bool {
    if !spec.images[i].by_config {
        return spec.images[i].matches(wanted);
    }
    let owner = &spec.images[config_owner(spec, i)];
    owner.by_config && owner.matches(wanted)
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
    // The config and the layer of each image that has its own, by place.
    let mut stored = BTreeMap::new();
    for (i, image) in images(spec) {
        let digest = match image.place() {
            Place::Absent => format!("sha256:{}", image.text),
            Place::EmptyIndex => store(
                serde_json::json!({ "manifests": [], "annotations": { "n": i } })
                    .to_string()
                    .into(),
            ),
            Place::Held => {
                let owner = config_owner(spec, i);
                let (config, layer) = stored.entry(owner).or_insert_with(|| {
                    let mut ar = tar::Builder::new(Vec::new());
                    put_file(&mut ar, "img", owner.to_string().as_bytes());
                    let layer = store(ar.into_inner().unwrap_or_default());
                    let mut config = serde_json::Map::new();
                    if image.by_config {
                        config = image.platform_json();
                    }
                    config.insert("n".into(), i.into());
                    // The layer is not compressed, so its digest is its diff ID.
                    let config = store(config_of(config, std::slice::from_ref(&layer)));
                    (config, layer)
                });
                let media = "application/vnd.oci.image.layer.v1.tar";
                store(
                    serde_json::json!({
                        "config": { "digest": config },
                        "layers": [{ "mediaType": media, "digest": layer }],
                        // Images that share a config are still two manifests.
                        "annotations": { "n": i },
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
        .filter(|(i, image)| image.place() == Place::Held && held_matches(spec, *i, wanted))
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
                spec.images[config_owner(spec, *i)].by_config,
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

// Gives the images of the index list their names, and says whether two of them share one, which unpack
// must refuse.
fn name_images(extras: &[Extra], listed: &mut [serde_json::Value]) -> bool {
    let mut names = vec![String::new(); listed.len()];
    for extra in extras.iter().filter(|extra| extra.what() == What::Name) {
        extra.annotate(listed, &mut names);
    }
    (0..listed.len()).any(|a| {
        let same = |b: usize| names[a] == names[b] && listed[a]["digest"] != listed[b]["digest"];
        !names[a].is_empty() && (0..a).any(same)
    })
}

// Adds the blobs of the first image's layers, and returns their descriptors and diff IDs.
fn put_layers(
    spec: &Spec,
    extras: &[Extra],
    host: &str,
    blobs: &mut Vec<(String, Vec<u8>)>,
    expect: &mut Expect,
) -> (Vec<serde_json::Value>, Vec<String>) {
    let mut layer_descs: Vec<serde_json::Value> = Vec::new();
    let mut diff_ids: Vec<String> = Vec::new();
    // An extra entry can name a layer that the input does not have, which is then empty but for it.
    let named = extras.iter().filter_map(|extra| extra.in_layer()).max();
    let layers = spec.layers.len().min(MAX_LAYERS);
    let empty = LayerSpec {
        entries: Vec::new(),
        media: Media::Tar,
        split: 0,
        trail: 0,
        dotdot: 0,
    };
    let mut near = Near {
        file: "a".into(),
        folder: "d".into(),
    };
    for i in 0..layers.max(named.map_or(0, |last| last + 1)) {
        let layer = spec.layers.get(i).unwrap_or(&empty);
        let own = extras.iter().filter(|extra| extra.in_layer() == Some(i));
        let built = layer_tar(layer, &own.copied().collect::<Vec<_>>(), host, &mut near);
        expect.extracted += built.extracted;
        expect.attribute |= built.attribute;
        expect.refused_type |= built.refused_type;
        expect.root_file |= built.root_file;
        expect.root_mode = built.root_mode.or(expect.root_mode);
        expect.refused |= built.sparse || built.dotdot || built.odd || layer.trail % 16 == 3;
        expect.deep = built.deep.or(expect.deep);
        let tree = expect.tree.take().zip(built.placed);
        expect.tree = tree.and_then(|(tree, placed)| with_layer(tree, placed));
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
    (layer_descs, diff_ids)
}

// Assemble the OCI-layout tarball (oci-layout + index.json + blobs) into `out`. Links to the host
// lead to `host`.
fn build_archive(spec: &Spec, host: &str) -> (Vec<u8>, Expect) {
    let mut expect = Expect {
        tree: Some(Tree::new()),
        ..Expect::default()
    };
    let extras = &spec.extras[..spec.extras.len().min(MAX_EXTRAS)];
    expect.closed = extras
        .iter()
        .any(|extra| extra.what() == What::Dir && one(&MODES, extra.how >> 4) & 0o700 != 0o700);
    let mut blobs: Vec<(String, Vec<u8>)> = Vec::new(); // (digest_name, bytes) to write
    let (layer_descs, mut diff_ids) = put_layers(spec, extras, host, &mut blobs, &mut expect);

    let wrong = tamper_diff_ids(spec.tamper, &mut diff_ids);
    let odd = extras.iter().find(|extra| extra.what() == What::Config);
    let odd = odd.map(|extra| extra.config(&diff_ids));
    let ids = odd.as_ref().map_or(Ids::Named, |odd| odd.ids);
    // An empty list only gets a warning.
    let none = ids == Ids::None || ids == Ids::Named && diff_ids.is_empty();
    expect.unnamed = !layer_descs.is_empty() && none;
    expect.refused |= ids == Ids::Refused || wrong && !none;
    expect.unparsed = odd.as_ref().is_some_and(|odd| !odd.parses);
    let config_bytes = match odd {
        Some(odd) => odd.text.into_bytes(),
        None => config_of(serde_json::Map::new(), &diff_ids),
    };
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
    expect.layout_refused = name_images(extras, &mut listed);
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
        // The root of the archive, with no name.
        let _ = ar.append(&h, &b""[..]);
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
) -> std::io::Result<anyhow::Result<UnpackReport>> {
    if piped {
        through_pipe(bytes, |p| scratchsmith::unpack::run_for(p, dest, platform))
    } else {
        Ok(scratchsmith::unpack::run_for(archive, dest, platform))
    }
}

// Each file and folder under `dir` but those at `skip`, as it is now: its inode and mode, and the
// links, size and time of a file. A hard link to a file shows in its number of links.
type Outside = BTreeMap<PathBuf, [i128; 5]>;

fn outside(dir: &Path, skip: &[&Path], found: &mut Outside) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if skip.iter().any(|skip| skip.as_os_str() == path.as_os_str()) {
            continue;
        }
        let meta = path.symlink_metadata()?;
        let mut state = [meta.ino().into(), meta.mode().into(), 0, 0, 0];
        if meta.is_dir() {
            outside(&path, skip, found)?;
        } else {
            let time = i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec());
            state[2..].copy_from_slice(&[meta.nlink().into(), meta.size().into(), time]);
        }
        found.insert(path, state);
    }
    Ok(())
}

fn assert_same(before: &Outside, after: &Outside) {
    if after != before {
        let paths = before.keys().chain(after.keys());
        let changed: Vec<_> = paths.filter(|p| before.get(*p) != after.get(*p)).collect();
        panic!("unpack changed {changed:?} outside its output");
    }
}

// Opens every folder under `dir` to its owner, so that the temporary folder can go.
fn open_up(dir: &Path) -> std::io::Result<()> {
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            open_up(&entry.path())?;
        }
    }
    Ok(())
}

// Whether a warning is about an entry of a layer: a device, a FIFO, a PAX global header, an AUFS
// directory, file capabilities, a file's mode or owner, or one that a runtime refuses. The others are about the index and the config.
fn about_a_layer(warning: &str) -> bool {
    warning.starts_with("wrote an empty file at ")
        || about_other_runtimes(warning)
        || warning.starts_with("container runtimes can disagree about the mode ")
        || warning.starts_with("overlay storage, ")
        || about_a_type(warning)
        || about_the_root(warning)
        || about_the_root_mode(warning)
        || left_out(warning)
        || about_capabilities(warning)
}

// The text of `warning`, with `""` for each text in quotes.
fn unquoted(warning: &str) -> String {
    let (mut text, mut quoted, mut escaped) = (String::new(), false, false);
    for c in warning.chars() {
        if quoted {
            quoted = escaped || c != '"';
            escaped = !escaped && c == '\\';
            if quoted {
                continue;
            }
        } else {
            quoted = c == '"';
        }
        text.push(c);
    }
    text
}

// Whether a warning is one of those on what only some runtimes do. No input here has as many directories of
// another mode, or as many origin attributes, as the limit of their list, so the warnings about that are
// wrong.
fn about_other_runtimes(warning: &str) -> bool {
    let text = unquoted(warning);
    let Some(text) = text.strip_prefix("some container runtimes ") else {
        return false;
    };
    let other_files = text
        .strip_prefix("can show other files than the unpacked tree holds: ")
        .is_some_and(|why| OTHER_FILES.contains(&why));
    other_files
        || text == "cannot use a layer of the image: it holds \"\" more than once"
        || text == "make the directory \"\" for PAX global header \"\" in a layer; unpack does not"
        || about_aufs(text)
        || about_a_reset_mode(text)
}

const OTHER_FILES: [&str; 6] = [
    "the attribute user.fuseoverlayfs.origin of \"\" names \"\"",
    "the whiteout \"\" comes after \"\", which lies beneath a file or link of the same layer",
    "the whiteout \"\" comes after \"\", whose directory has no entry before it",
    "the whiteout \"\" comes after \"\", whose directory has no entry",
    "the whiteout \"\" comes after \"\", which deletes its directory",
    "the opaque whiteout \"\" lies beneath a file of a lower layer",
];

fn about_aufs(text: &str) -> bool {
    let names = text
        .strip_prefix("leave out whatever lies under these directories of the old AUFS storage: ");
    let three = "\"\", \"\", \"\"";
    names.is_some_and(|names| {
        let more = names
            .strip_prefix(three)
            .and_then(|n| n.strip_prefix(" and "));
        let more = more.and_then(|n| n.strip_suffix(" more")?.parse::<usize>().ok());
        ["\"\"", "\"\", \"\"", three].contains(&names) || more.is_some_and(|n| n > 0)
    })
}

fn about_a_reset_mode(text: &str) -> bool {
    let rest = text.strip_prefix("reset the mode of the directory \"\" from ");
    let why = " to 0755, because a later layer uses it and has no entry for it";
    let Some((mode, rest)) = rest.and_then(|rest| rest.split_once(why)) else {
        return false;
    };
    let is_mode = mode.len() == 4 && u32::from_str_radix(mode, 8).is_ok_and(|mode| mode != 0o755);
    let count = rest.strip_prefix(". The same goes for ");
    let many = count.and_then(|n| n.strip_suffix(" more directories")?.parse::<usize>().ok());
    is_mode && (rest.is_empty() || count == Some("1 more directory") || many.is_some_and(|n| n > 1))
}

fn about_a_type(warning: &str) -> bool {
    warning.starts_with("Docker and podman refuse a layer of the image: its entry ")
}

fn about_the_root(warning: &str) -> bool {
    warning.starts_with("some container runtimes, such as podman 5.8.7 and 6.2, refuse a layer ")
}

fn about_the_root_mode(warning: &str) -> bool {
    warning.contains(" give the root directory of a container the mode ")
}

// Whether a warning says that the list of file capabilities can be wrong or incomplete. No input here has as many as
// the limit of the list, so the warning about that is wrong.
fn about_capabilities(warning: &str) -> bool {
    warning.starts_with("unpack cannot decode the file capabilities ")
        || warning.starts_with(UNSURE)
}

const UNSURE: &str = "container runtimes can disagree about the file capabilities ";

// The number of files that `unpack` reports without a platform, or its error. The outer error is the
// target's own: an input that the host cannot set up is skipped.
type Outcome = std::io::Result<Result<usize, String>>;

// Takes out what makes unpack refuse the archive before it reads a layer, which more than half of the
// inputs without extras hold.
fn sound_for_extras(spec: &mut Spec) {
    if spec.extras.is_empty() {
        return;
    }
    spec.manifest_is_index = false;
    spec.drop_first_digest = 0;
    // `open_up` cannot open closed folders at the long path.
    for layer in &mut spec.layers {
        if matches!(layer.dotdot % 16, 10 | 11) {
            layer.dotdot = 0;
        }
    }
    if !sound_layout(spec) {
        spec.tamper |= 1;
        (spec.sparse_index, spec.second_index, spec.docker_manifest) = (0, 0, 0);
    }
}

fn run(spec: &Spec) -> Outcome {
    let tmp = tempfile::tempdir()?;
    let base = tmp.path().canonicalize()?;
    let deep = base.join(DEEP);
    let host = deep.join(HOST);
    std::fs::create_dir_all(host.join("d"))?;
    for file in ["a", "d/a"] {
        std::fs::write(host.join(file), b"host")?;
    }
    let (bytes, expect) = build_archive(spec, &host.to_string_lossy());
    let archive = base.join("img.tar");
    if !spec.piped {
        std::fs::write(&archive, &bytes)?;
    }
    let (out, picked) = (deep.join("out"), deep.join("picked"));
    let mut before = Outside::new();
    outside(&base, &[], &mut before)?;

    let outcome = unpack_and_check(spec, &expect, &archive, &bytes, [&out, &picked]);

    let mut after = Outside::new();
    outside(&base, &[&out, &picked], &mut after).expect("the surroundings stay readable");
    assert_same(&before, &after);
    if expect.closed {
        open_up(&base)?;
    }
    tmp.close().expect("the temporary folder can go");
    outcome
}

// An error quotes text out of the archive (digests, media types, entry paths, tar's own
// header text) and `main` prints it to the terminal. None may carry a character that
// breaks or reorders a line, or the archive could forge a line of scratchsmith's output.
// `breaks_a_line` is the set the escape uses: Cc, the separators, and the bidi controls.
// Entry paths here pass `rel` or come from fixed lists, so what this mainly reaches is an image
// name, and a symlink target that tar quotes in its own errors. A warning quotes such text too.
fn assert_one_line(shown: &str) {
    assert!(
        !shown.chars().any(breaks_a_line),
        "an unpack error or warning carries a character that breaks a line: {shown:?}"
    );
}

// An attribute that unpack must not refuse changes nothing, so no error is about it. The start keeps out
// an error that quotes other text of the input.
fn assert_attribute(expect: &Expect, shown: &str) {
    let about =
        shown.starts_with("refusing entry ") && shown.contains(": its extended attribute `");
    assert!(
        !about || expect.attribute,
        "unpack refused an attribute that it must let pass: {shown}"
    );
}

// The directories of the last layer's whiteouts, which runtimes make, but for one that another whiteout of
// the layer deletes. None for a layer that can write through a link, or for an input with extras.
fn whiteout_dirs(spec: &Spec) -> Vec<String> {
    let last = spec.layers.iter().take(MAX_LAYERS).next_back();
    let entries = last.map_or(&[][..], |layer| &layer.entries);
    let entries = &entries[..entries.len().min(12)];
    // A file or directory can have the name of a whiteout too.
    let odd = |e: &EntrySpec| matches!(e.kind, Kind::Symlink(_)) || is_marker(rel(&e.path));
    if !spec.extras.is_empty() || entries.iter().any(odd) {
        return Vec::new();
    }
    let of = |kind: fn(&Kind) -> bool| entries.iter().filter(move |e| kind(&e.kind));
    let deleted: Vec<String> = of(|k| matches!(k, Kind::Whiteout))
        .map(|e| rel(&e.path))
        .collect();
    let plain = deleted.iter().map(|path| dir_and_base(path).0);
    let opaque = of(|k| matches!(k, Kind::Opaque)).map(|e| opaque_dir(&rel(&e.path)));
    let kept = |dir: &String| !deleted.iter().any(|gone| Path::new(dir).starts_with(gone));
    plain.chain(opaque).filter(kept).collect()
}

// The folder of the file, or of its whiteout, is there too.
fn assert_deep(expect: &Expect, warnings: &[String], out: &Path) {
    let Some(want) = expect
        .deep
        .filter(|_| warnings.iter().all(|w| !left_out(w)))
    else {
        return;
    };
    let mut dir = std::fs::File::open(out).expect("the output opens");
    let below =
        |dir: &std::fs::File, name: &str| format!("/proc/self/fd/{}/{name}", dir.as_raw_fd());
    for part in deep_dir().split('/') {
        dir = std::fs::File::open(below(&dir, part)).expect("the long path is there");
    }
    let there = std::fs::symlink_metadata(below(&dir, "f")).is_ok();
    assert_eq!(there, want, "the file at the long path");
}

fn assert_whiteout_dirs(spec: &Spec, out: &Path) {
    for dir in whiteout_dirs(spec) {
        let kind = std::fs::symlink_metadata(out.join(&dir)).map(|m| m.is_dir());
        assert!(
            matches!(kind, Ok(true)),
            "{dir} of a whiteout is no directory: {kind:?}"
        );
    }
}

// The permitted and the inheritable set, whether they are in effect, and the root ID.
type Sets = (u64, u64, bool, Option<u32>);

// The capability attribute `value` as the kernel reads it. `None` if it takes no such value.
fn decoded(value: &[u8]) -> Option<Sets> {
    // The kernel takes one length for each version, which is in the fourth byte.
    let version = *value.get(3)?;
    if ![(1, 12), (2, 20), (3, 24)].contains(&(version, value.len())) {
        return None;
    }
    let word = |at: usize| {
        let bytes = value.iter().skip(4 * at).take(4).rev();
        bytes.fold(0, |word, byte| word << 8 | u64::from(*byte))
    };
    let root = u32::try_from(word(5)).ok().filter(|_| version == 3);
    let (permitted, inheritable) = (word(1) | word(3) << 32, word(2) | word(4) << 32);
    Some((permitted, inheritable, value[0] & 1 == 1, root))
}

// The file capabilities of the report, by path.
fn reported(report: &UnpackReport) -> Vec<(PathBuf, Sets)> {
    let files = report.file_capabilities.iter().map(|file| {
        let sets = (
            file.permitted,
            file.inheritable,
            file.effective,
            file.root_id,
        );
        (inside(file.path.as_os_str().as_bytes()), sets)
    });
    files.collect()
}

// The report of the first image. A list that is not complete has a warning. If the model knows the files, the
// list has the capabilities of each one that is left, and is complete unless one of these does not decode.
fn assert_capabilities(expect: &Expect, report: &UnpackReport) {
    let warned = report.warnings.iter().any(|w| about_capabilities(w));
    assert_eq!(
        report.file_capabilities_complete, !warned,
        "{:?}",
        report.warnings
    );
    let Some(tree) = &expect.tree else {
        return;
    };
    let held = tree.iter().filter_map(|(path, node)| match node {
        Node::File(_, Some(value)) => Some((path.clone(), decoded(value.as_bytes()))),
        _ => None,
    });
    let held: Vec<_> = held.collect();
    let want = held.iter().cloned();
    let want: Vec<_> = want
        .filter_map(|(path, sets)| Some((path, sets?)))
        .collect();
    assert_eq!(reported(report), want, "other file capabilities");
    assert_eq!(
        report.file_capabilities_complete,
        held.iter().all(|(_, sets)| sets.is_some()),
        "file_capabilities_complete is wrong for {held:?}"
    );
}

// The last image's platform, so a pick often finds one, or several under one platform's names.
fn wanted_platform(spec: &Spec) -> Platform {
    let named = images(spec).last().and_then(|(_, image)| image.flag());
    let named = named.or_else(|| {
        let p = spec.platform.as_deref()?;
        format!("{p}/{p}/{p}").parse().ok()
    });
    named.unwrap_or_else(|| "linux/amd64".parse().expect("a valid platform"))
}

fn assert_type_warning(expect: &Expect, warnings: &[String]) {
    assert_eq!(
        warnings.iter().filter(|w| about_a_type(w)).count(),
        usize::from(expect.refused_type),
        "unpack warns once of the entries that Docker and podman refuse"
    );
    assert_eq!(
        warnings.iter().filter(|w| about_the_root(w)).count(),
        usize::from(expect.root_file),
        "unpack warns once of the entries for the root that are no folder"
    );
    let found: Vec<_> = warnings.iter().filter(|w| about_the_root_mode(w)).collect();
    // A user who is not root is in the group of the root folder or not, and podman makes that group 0.
    let closed = expect.root_mode;
    let closed = closed.filter(|mode| mode & 0o010 == 0 || mode & 0o001 == 0);
    assert_eq!(
        found.len(),
        usize::from(closed.is_some()),
        "unpack warns once, and only of a root folder that keeps out a user: {found:?}"
    );
    for (mode, warning) in closed.iter().zip(found) {
        let text = format!(" the mode {mode:04o} of the layer entry ");
        assert!(warning.contains(&text), "{mode:o}: {warning}");
    }
}

// Unpack into the first folder of `to`, and with a platform into the second.
fn unpack_and_check(
    spec: &Spec,
    expect: &Expect,
    archive: &Path,
    bytes: &[u8],
    to: [&Path; 2],
) -> Outcome {
    let result = unpack(archive, bytes, spec.piped, to[0], None)?;
    let outcome = match result {
        Err(err) => {
            let shown = format!("{err:#}");
            assert_one_line(&shown);
            assert_attribute(expect, &shown);
            Err(shown)
        }
        // Success applied every layer, so it read every entry of every one.
        Ok(report) => {
            assert!(
                !expect.refused && !expect.layout_refused,
                "unpack accepted a sparse or `..` entry, bytes after a layer's end, a wrong diff ID, \
                 a second index.json, `repositories` without a manifest.json, one name for two \
                 images, or an extra that it must refuse"
            );
            assert_eq!(
                report.files, expect.extracted,
                "unpack skipped an entry of a layer"
            );
            assert_eq!(
                report.warnings.iter().all(|w| about_a_layer(w)),
                spec.platform.is_none() && spec.images.is_empty() && !expect.unnamed,
                "but for a layer's own warnings, unpack warns exactly when the index lists a second \
                 manifest, or the config names no layers"
            );
            report.warnings.iter().for_each(|w| assert_one_line(w));
            assert_type_warning(expect, &report.warnings);
            assert_capabilities(expect, &report);
            assert_whiteout_dirs(spec, to[0]);
            assert_deep(expect, &report.warnings, to[0]);
            assert_tree(expect, &report.warnings, to[0]);
            Ok(report.files)
        }
    };

    if !spec.select {
        return Ok(outcome);
    }
    let wanted = wanted_platform(spec);
    let result = unpack(archive, bytes, spec.piped, to[1], Some(&wanted))?;
    let expected = expected_pick(spec, &wanted);
    match result {
        Err(err) => {
            let shown = format!("{err:#}");
            assert_one_line(&shown);
            assert_attribute(expect, &shown);
            if sound_layout(spec) && !expect.layout_refused && !expect.unparsed {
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
                    assert_capabilities(expect, &report);
                }
                // Of the first image, whose files this one does not have.
                Pick::Image(i) => {
                    assert_eq!(
                        std::fs::read(to[1].join("img")).ok(),
                        Some(config_owner(spec, i).to_string().into_bytes()),
                        "unpack --platform applied another image"
                    );
                    assert_eq!(reported(&report), []);
                    assert!(report.file_capabilities_complete);
                }
                _ => panic!("{wanted}: {expected:?} expected, not an unpacked image"),
            }
            let want = pick_warning(spec, expect, &expected);
            let others: Vec<_> = report
                .warnings
                .iter()
                .filter(|w| !about_a_layer(w))
                .collect();
            assert!(
                others.len() == usize::from(want.is_some())
                    && others.iter().zip(want).all(|(w, want)| w.contains(want)),
                "{expected:?}: {want:?} expected, not {:?}",
                report.warnings
            );
        }
    }
    Ok(outcome)
}

// One file or link after a PAX header of `records`.
#[derive(Arbitrary, Debug)]
struct PaxEntry {
    // The low 2 bits pick the kind. Then one bit gives a file 3 bytes of data, and one leaves the size
    // of the tar header at 0, as a writer does that gives it in a record.
    what: u8,
    records: Vec<PaxRecord>,
}

#[derive(Debug)]
struct PaxRecord {
    // A key and a value of the lists below, or past their end that of `raw`. With both `AGAIN` bits,
    // the key is that of the record before, which random picks rarely repeat.
    key: u8,
    value: u8,
    // How the record is written, as `write` reads it.
    how: u8,
    // `key=value`, or only a value. Empty if no list ends before its pick.
    raw: Vec<u8>,
}

// Not derived: a `raw` that nothing reads would take the bytes of the records after it.
impl<'a> Arbitrary<'a> for PaxRecord {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let [key, value, how] = u.arbitrary()?;
        let listed = usize::from(key) % 32 < KEYS.len() + OVERLAY.len()
            && usize::from(value) % 32 < VALUES.len();
        let raw = if listed { Vec::new() } else { u.arbitrary()? };
        Ok(PaxRecord {
            key,
            value,
            how,
            raw,
        })
    }
}

const AGAIN: u8 = 0xc0;
const AFTER_NEWLINE: u8 = 0x30;

// The attributes that unpack must refuse, less the prefix. An `opaque` one only with a `y`.
const OVERLAY: [&str; 11] = [
    "trusted.overlay.metacopy",
    "trusted.overlay.opaque",
    "trusted.overlay.redirect",
    "trusted.overlay.whiteout",
    "trusted.overlay.whiteouts",
    "user.fuseoverlayfs.opaque",
    "user.overlay.metacopy",
    "user.overlay.opaque",
    "user.overlay.redirect",
    "user.overlay.whiteout",
    "user.overlay.whiteouts",
];
const XATTR: &str = "SCHILY.xattr.";
// `OVERLAY` follows these.
const KEYS: [&str; 19] = [
    "path",
    "linkpath",
    "size",
    "uid",
    "gid",
    "comment",
    // Twice, as most checks are about them.
    "path",
    "size",
    "uid",
    "uname",
    "",
    "SCHILY.xattr.user.a",
    "SCHILY.xattr.security.capability",
    "SCHILY.xattr.user.overlay.origin",
    "SCHILY.xattr.user.fuseoverlayfs.origin",
    "LIBARCHIVE.xattr.trusted.overlay.opaque",
    "GNU.sparse.major",
    "GNU.sparse.name",
    "GNU.sparse.map",
];
const VALUES: [&[u8]; 30] = [
    b"",
    b"0",
    b"3",
    b"7",
    b"1000",
    b"-1",
    b"4294967295",
    b"4294967297",
    b"+3",
    b"03",
    b"x",
    b"y",
    b"yy",
    b"a",
    b"b",
    b"b/c",
    b"b/",
    b".wh.a",
    b"../b",
    b"a\0b",
    b"a\nb",
    b"\n",
    b"a\n\nb",
    // File capabilities of version 2, with a newline in them, and of version 3.
    b"\x01\0\0\x02\n\x20\0\0\0\0\0\0\0\x02\0\0\0\0\0\0",
    b"\0\0\0\x03\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\xe8\x03\0\0",
    // From here on, a line of the value is a record to the tar crate.
    b"a\n12 path=tar",
    b"a\n10 size=3",
    b"a\n8 uid=5",
    b"a\n22 GNU.sparse.major=1",
    b"a\n41 SCHILY.xattr.trusted.overlay.opaque=y",
];

type Records<'a> = Vec<(&'a [u8], &'a [u8])>;

impl PaxRecord {
    fn key_and_value(&self) -> (Vec<u8>, &[u8]) {
        let raw = &self.raw[..self.raw.len().min(64)];
        let equals = raw.iter().position(|&b| b == b'=');
        let (raw_key, raw_value) =
            equals.map_or((&b"a"[..], raw), |at| (&raw[..at], &raw[at + 1..]));
        let at = usize::from(self.key) % 32;
        let key = match (KEYS.get(at), OVERLAY.get(at.wrapping_sub(KEYS.len()))) {
            (Some(key), _) => key.as_bytes().to_vec(),
            (_, Some(name)) => format!("{XATTR}{name}").into_bytes(),
            _ => raw_key.to_vec(),
        };
        let value = VALUES.get(usize::from(self.value) % 32);
        (key, value.copied().unwrap_or(raw_value))
    }

    // Most records are right. The others have a wrong length, no newline, or an empty line after them.
    fn write(&self, body: &mut Vec<u8>, before: &mut Vec<u8>) {
        let (mut key, value) = self.key_and_value();
        if self.key & AGAIN == AGAIN && !before.is_empty() {
            key.clone_from(before);
        }
        before.clone_from(&key);
        // The tar crate takes no size after such a value, and Go does.
        if self.how & AFTER_NEWLINE == AFTER_NEWLINE {
            body.extend_from_slice(b"15 comment=a\nb\n");
        }
        let form = self.how % 8;
        let end: &[u8] = if form == 6 { b"" } else { b"\n" };
        let rest = [b" ", &key[..], b"=", value, end].concat();
        // A length counts its own digits. One bit writes it with a zero in front.
        let zero = if self.how & 8 == 0 { "" } else { "0" };
        let mut len = rest.len();
        while format!("{zero}{len}").len() + rest.len() != len {
            len += 1;
        }
        let len = match form {
            4 => len + 1,
            5 => len - 1,
            _ => len,
        };
        body.extend_from_slice(format!("{zero}{len}").as_bytes());
        body.extend_from_slice(&rest);
        if form == 7 {
            body.push(b'\n');
        }
    }
}

// The records as Go splits them, each by its length. `None` if Go refuses the header.
fn go_records(mut body: &[u8]) -> Option<Records<'_>> {
    let mut records = Vec::new();
    while !body.is_empty() {
        let digits = body.split(|&b| b == b' ').next()?;
        let len: i64 = std::str::from_utf8(digits).ok()?.parse().ok()?;
        let len = usize::try_from(len).ok().filter(|len| *len >= 5)?;
        let record = body.get(digits.len() + 1..len)?.strip_suffix(b"\n")?;
        let equals = record.iter().position(|&b| b == b'=')?;
        let (key, value) = (&record[..equals], &record[equals + 1..]);
        let names = [&b"path"[..], b"linkpath", b"uname", b"gname"].contains(&key);
        if key.is_empty() || (if names { value } else { key }).contains(&0) {
            return None;
        }
        records.push((key, value));
        body = &body[len..];
    }
    Some(records)
}

// The value of the last record of `key`, and none if that one is empty.
fn last<'a>(records: &Records<'a>, key: &str) -> Option<&'a [u8]> {
    let (_, value) = records.iter().rfind(|(k, _)| *k == key.as_bytes())?;
    Some(*value).filter(|value| !value.is_empty())
}

fn number(value: &[u8]) -> Option<i64> {
    std::str::from_utf8(value).ok()?.parse().ok()
}

// Whether a runtime sets an attribute that unpack must refuse.
fn overlays(records: &Records) -> bool {
    OVERLAY.iter().any(|name| {
        let key = format!("{XATTR}{name}");
        let set = records.iter().rfind(|(k, _)| *k == key.as_bytes());
        set.is_some_and(|(_, value)| !name.ends_with(".opaque") || value.starts_with(b"y"))
    })
}

// The records that decide what is extracted, and where.
fn deciding<'a>(records: &Records<'a>) -> Records<'a> {
    let decides = |key: &[u8]| {
        [&b"path"[..], b"linkpath", b"size"].contains(&key) || key.starts_with(b"GNU.sparse.")
    };
    records
        .iter()
        .copied()
        .filter(|(k, _)| decides(k))
        .collect()
}

// Letters and digits between single slashes, and not beneath the first file.
fn is_plain_path(path: &[u8]) -> bool {
    let mut parts = path.split(|&b| b == b'/');
    parts.all(|part| !part.is_empty() && part.iter().all(u8::is_ascii_alphanumeric))
        && path.split(|&b| b == b'/').next() != Some(b"a")
}

// Relative to the root, without `.` and `..` parts.
fn inside(path: &[u8]) -> PathBuf {
    let mut clean = PathBuf::new();
    for part in Path::new(OsStr::from_bytes(path)).components() {
        match part {
            Component::Normal(name) => clean.push(name),
            Component::ParentDir => {
                clean.pop();
            }
            _ => {}
        }
    }
    clean
}

fn has_parent_part(path: &[u8]) -> bool {
    path.split(|&b| b == b'/').any(|part| part == b"..")
}

impl PaxEntry {
    // The IDs that the tar header gives.
    const OWNER: [(&'static str, u32); 2] = [("uid", 1000), ("gid", 1001)];

    fn kind(&self) -> tar::EntryType {
        match self.what % 4 {
            0 | 1 => tar::EntryType::Regular,
            2 => tar::EntryType::Symlink,
            _ => tar::EntryType::Link,
        }
    }

    // What the header says. One regular file in 16 has the type 7, which unpack writes as one.
    fn stored_kind(&self) -> tar::EntryType {
        match self.kind() {
            tar::EntryType::Regular if self.what >> 4 == 7 => tar::EntryType::Continuous,
            kind => kind,
        }
    }

    fn data(&self) -> &'static [u8] {
        let has = self.kind() == tar::EntryType::Regular && self.what & 4 != 0;
        if has {
            b"abc"
        } else {
            b""
        }
    }

    fn header_size(&self) -> u64 {
        if self.what & 8 == 0 {
            self.data().len() as u64
        } else {
            0
        }
    }

    fn body(&self) -> Vec<u8> {
        let (mut body, mut before) = (Vec::new(), Vec::new());
        // Few, because one bad record refuses the entry, and hides what the others do.
        for record in self.records.iter().take(3) {
            record.write(&mut body, &mut before);
        }
        body
    }

    // A layer with the file `a`, and then the entry. Its own header names it `own`, and `a` as the
    // target of a link.
    fn layer(&self) -> Vec<u8> {
        let mut ar = tar::Builder::new(Vec::new());
        put_file(&mut ar, "a", b"first");
        let body = self.body();
        let mut h = header(body.len() as u64, tar::EntryType::XHeader);
        h.set_cksum();
        let _ = ar.append(&h, &body[..]);
        let mut h = header(self.header_size(), self.stored_kind());
        h.as_old_mut().name[..3].copy_from_slice(b"own");
        if self.kind() != tar::EntryType::Regular {
            h.as_old_mut().linkname[0] = b'a';
        }
        // The report gives the owner of a setuid file only.
        h.set_mode(0o4755);
        h.set_uid(Self::OWNER[0].1.into());
        h.set_gid(Self::OWNER[1].1.into());
        h.set_cksum();
        let _ = ar.append(&h, self.data());
        ar.into_inner().unwrap_or_default()
    }

    // Whether Go and tar read the same sound entry, so that unpack must take it.
    fn is_plain(&self) -> bool {
        let body = self.body();
        let Some(records) = go_records(&body) else {
            return false;
        };
        let by_tar: Records = tar_records(&body);
        let decide = deciding(&records);
        let once = |key: &str| {
            let mut values = decide.iter().filter(|(k, _)| *k == key.as_bytes());
            let value = values.next().map(|(_, value)| *value);
            (values.next().is_none() && value != Some(b"")).then_some(value)
        };
        let (Some(path), Some(link), Some(size)) = (once("path"), once("linkpath"), once("size"))
        else {
            return false;
        };
        // tar takes no size after a line that is no record.
        let sized = tar::PaxExtensions::new(&body)
            .map_while(Result::ok)
            .any(|record| record.key_bytes() == b"size");
        let sound_size = size.is_none_or(|size| {
            size.iter().all(u8::is_ascii_digit)
                && number(size) == i64::try_from(self.data().len()).ok()
                && (sized || self.header_size() == self.data().len() as u64)
        });
        let sound_id = |key| last(&records, key).is_none_or(|value| number(value).is_some());
        decide == deciding(&by_tar)
            && decide.iter().all(|(key, _)| !key.starts_with(b"GNU."))
            && !records.iter().any(|(key, _)| key.ends_with(b"time"))
            && !overlays(&records)
            && path.is_none_or(is_plain_path)
            && link.is_none_or(|link| link == b"a")
            && sound_size
            && (size.is_some() || self.header_size() == self.data().len() as u64)
            && sound_id("uid")
            && sound_id("gid")
    }

    // The names of the regular file that the entry makes or links. None if it makes no such file.
    fn file_names(&self, records: &Records) -> Vec<PathBuf> {
        let raw = last(records, "path").unwrap_or(b"own");
        let name = inside(raw);
        if self.kind() == tar::EntryType::Symlink
            || is_marker(OsStr::from_bytes(raw))
            || name.as_os_str().is_empty()
        {
            return Vec::new();
        }
        let mut names = vec![name];
        if self.kind() == tar::EntryType::Link {
            names.push(inside(last(records, "linkpath").unwrap_or(b"a")));
        }
        names.sort();
        names
    }

    // The report must give the capabilities of the last record of the attribute to each name of the
    // file, and must not call the list complete if, and only if, that value does not decode.
    fn assert_capabilities(&self, records: &Records, report: &UnpackReport) {
        let names = self.file_names(records);
        let key = format!("{XATTR}security.capability");
        let value = records.iter().rfind(|(k, _)| *k == key.as_bytes());
        let value = value.map(|(_, value)| *value).filter(|_| !names.is_empty());
        let want = value.and_then(decoded);
        let wanted = names.into_iter().filter_map(|name| Some((name, want?)));
        assert_eq!(
            reported(report),
            wanted.collect::<Vec<_>>(),
            "other file capabilities"
        );
        assert_eq!(
            report.file_capabilities_complete,
            value.is_none() || want.is_some(),
            "file_capabilities_complete is wrong for {value:?}"
        );
    }

    // What unpack wrote to `out` must be what Go makes of the entry.
    fn check(&self, out: &Path, report: &UnpackReport) {
        let body = self.body();
        let by_tar = tar_records(&body);
        let by_go = go_records(&body);
        self.assert_capabilities(by_go.as_ref().unwrap_or(&by_tar), report);
        let Some(records) = by_go else {
            // A runtime fails on the header, so only what tar reads can be checked.
            let split = tar::PaxExtensions::new(&body).all(|record| record.is_ok());
            assert!(split, "unpack accepted a header that no reader can split");
            let marker = by_tar.iter().find(|(key, _)| *key == b"path");
            let marker = marker.is_some_and(|(_, path)| is_marker(OsStr::from_bytes(path)));
            assert!(marker || !overlays(&by_tar), "unpack accepted an attribute");
            return;
        };
        assert!(
            !records
                .iter()
                .any(|(key, _)| key.starts_with(b"GNU.sparse.")),
            "unpack accepted a sparse entry"
        );
        let name = last(&records, "path").unwrap_or(b"own");
        if is_marker(OsStr::from_bytes(name)) {
            return;
        }
        assert!(!overlays(&records), "unpack accepted an attribute");
        let link = last(&records, "linkpath").unwrap_or(b"a");
        // `inside` drops each `..`, so these come first.
        assert!(!has_parent_part(name), "unpack accepted a name with `..`");
        assert!(
            self.kind() != tar::EntryType::Link || !leaves_root(&String::from_utf8_lossy(link)),
            "unpack accepted a hard link that leaves the root"
        );
        let name = inside(name);
        // The root itself, for which unpack writes nothing.
        if name.as_os_str().is_empty() {
            return;
        }
        let at = out.join(&name);
        let meta = at.symlink_metadata();
        let meta =
            meta.unwrap_or_else(|e| panic!("Go reads another name, {}: {e}", name.display()));
        match self.kind() {
            tar::EntryType::Symlink => {
                let target = std::fs::read_link(&at).expect("a symlink");
                assert_eq!(
                    target.as_os_str().as_bytes(),
                    link,
                    "Go reads another target"
                );
                return;
            }
            tar::EntryType::Link => {
                let target = out.join(inside(link)).symlink_metadata();
                assert_eq!(
                    target.ok().map(|target| target.ino()),
                    Some(meta.ino()),
                    "Go reads another target"
                );
                return;
            }
            _ => {}
        }
        let size = last(&records, "size").map_or(i64::try_from(self.header_size()).ok(), number);
        assert_eq!(
            size,
            i64::try_from(meta.len()).ok(),
            "Go reads another size"
        );
        let mut paths = report.privileged_paths.iter();
        let given = paths.find(|given| inside(given.path.as_os_str().as_bytes()) == name);
        let given = given.expect("a setuid file is in the report");
        for ((key, header), reported) in Self::OWNER.into_iter().zip([given.uid, given.gid]) {
            // Go refuses a value that is no number, and lchown leaves the owner alone for -1.
            let id = last(&records, key).map_or(Some(header.into()), number);
            let id = id.and_then(|id| u32::try_from(id & 0xffff_ffff).ok());
            let id = id.filter(|id| *id != u32::MAX);
            assert!(
                reported.is_none() || reported == id,
                "{key}: {reported:?} reported, but Go reads {id:?}"
            );
            // unpack may not tell if the last record is empty, or if only tar sees one.
            let seen = |records: &Records| records.iter().any(|(k, _)| *k == key.as_bytes());
            let sure = last(&records, key).is_some() || !seen(&records) && !seen(&by_tar);
            assert!(!sure || reported == id, "{key}: {id:?} is not reported");
        }
    }
}

// The records as the tar crate finds them, one a line up to an empty one.
fn tar_records(body: &[u8]) -> Records<'_> {
    let records = tar::PaxExtensions::new(body).flatten();
    records
        .map(|record| (record.key_bytes(), record.value_bytes()))
        .collect()
}

// An archive of one image with one plain layer.
fn one_layer(layer: Vec<u8>) -> Vec<u8> {
    let digest = |bytes: &[u8]| format!("sha256:{}", hex(Sha256::digest(bytes)));
    let config = config_of(serde_json::Map::new(), &[digest(&layer)]);
    let media = "application/vnd.oci.image.layer.v1.tar";
    let manifest = serde_json::json!({
        "config": { "digest": digest(&config) },
        "layers": [{ "mediaType": media, "digest": digest(&layer) }],
    });
    let manifest = manifest.to_string().into_bytes();
    let index = serde_json::json!({ "manifests": [{ "digest": digest(&manifest) }] });
    let mut ar = tar::Builder::new(Vec::new());
    put_file(&mut ar, "oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#);
    put_file(&mut ar, "index.json", index.to_string().as_bytes());
    for blob in [layer, config, manifest] {
        let name = digest(&blob).replace(':', "/");
        put_file(&mut ar, &format!("blobs/{name}"), &blob);
    }
    ar.into_inner().unwrap_or_default()
}

fn run_pax(entry: &PaxEntry) -> std::io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let archive = tmp.path().join("img.tar");
    std::fs::write(&archive, one_layer(entry.layer()))?;
    let out = tmp.path().join(DEEP).join("out");
    std::fs::create_dir_all(tmp.path().join(DEEP))?;
    let mut before = Outside::new();
    outside(tmp.path(), &[], &mut before)?;
    let unpacked = scratchsmith::unpack::run(&archive, &out);
    let mut after = Outside::new();
    outside(tmp.path(), &[&out], &mut after).expect("the surroundings stay readable");
    assert_same(&before, &after);
    match unpacked {
        Ok(report) => {
            report.warnings.iter().for_each(|w| assert_one_line(w));
            entry.check(&out, &report);
        }
        Err(err) => {
            let shown = format!("{err:#}");
            assert_one_line(&shown);
            assert!(!entry.is_plain(), "unpack refused a sound entry: {shown}");
        }
    }
    Ok(())
}

// An input that holds nothing but these extras.
fn only(extras: Vec<Extra>) -> Spec {
    // A name needs a second image to clash with.
    let second = ImageSpec {
        os: 0,
        arch: 0,
        variant: 0,
        place: 0,
        nested: false,
        by_config: false,
        text: String::new(),
    };
    let named = extras.iter().any(|extra| extra.what() == What::Name);
    Spec {
        layers: Vec::new(),
        tamper: 1,
        include_dir_entry: false,
        manifest_is_index: false,
        drop_first_digest: 0,
        sparse_index: 0,
        second_index: 0,
        docker_manifest: 0,
        platform: None,
        select: false,
        piped: false,
        images: named.then_some(second).into_iter().collect(),
        extras,
    }
}

fn layers_that_unpack() {
    whiteouts_over_a_lower_layer_unpack();
    a_whiteout_beneath_a_replaced_link_unpacks();
    a_whiteout_of_the_name_of_another_unpacks();
    #[cfg(fuzzing)]
    a_layer_of_too_many_entries_is_refused();
    a_lower_directory_that_is_back_refuses_the_layer();
    a_long_path_unpacks();
    an_empty_long_name_refuses_the_layer();
    refused_types_unpack();
    a_whiteout_beneath_another_one_unpacks();
    capabilities_across_layers_match();
    a_root_with_no_name_unpacks();
    a_root_that_is_no_folder_unpacks();
    closed_roots_unpack();
}

// The image root as a folder of each mode, by each name, and then another one in the next layer. `run`
// checks the warning.
fn closed_roots_unpack() {
    let root = |layer: u8, at, mode: u8, form| Extra {
        what: layer << 4 | 1,
        at,
        to: 0,
        how: mode << 4 | form,
    };
    for (mode, bits) in (0..).zip(ROOT_MODES) {
        for (at, form) in [(0, 14), (1, 14), (2, 14), (0, 15)] {
            let (first, next) = (root(0, at, mode, form), root(1, at, 0, form));
            let spec = only(vec![first]);
            let expect = build_archive(&spec, "/host").1;
            assert_eq!(expect.root_mode, Some(bits));
            assert_eq!(run(&spec).expect("the target's own files"), Ok(1));
            for both in [
                [first, next],
                [root(0, at, 0, form), root(1, at, mode, form)],
            ] {
                let spec = only(both.to_vec());
                assert_eq!(run(&spec).expect("the target's own files"), Ok(2));
            }
        }
    }
}

// A file, a symlink and a FIFO for the image root, each before a file. `run` checks the warning and the files.
fn a_root_that_is_no_folder_unpacks() {
    for (what, at) in [(0, 0), (2, 1), (6, 2)] {
        let extra = |what, at, how| Extra {
            what,
            at,
            to: 0,
            how,
        };
        let spec = only(vec![extra(what, at, 13), extra(0, 0, 0)]);
        assert!(build_archive(&spec, "/host").1.root_file);
        assert_eq!(run(&spec).expect("the target's own files"), Ok(2));
    }
}

// The image root as a closed folder with no name, before a file. A second one refuses the layer. `run`
// compares the files.
fn a_root_with_no_name_unpacks() {
    let extra = |what, how| Extra {
        what,
        at: 0,
        to: 0,
        how,
    };
    let (root, file) = (extra(1, 0x2f), extra(0, 0));
    assert!(root.what() == What::Dir);
    let spec = only(vec![root, file]);
    let (_, expect) = build_archive(&spec, "/host");
    assert_eq!(expect.tree.map(|tree| tree.len()), Some(1));
    assert_eq!(run(&spec).expect("the target's own files"), Ok(2));
    let twice = run(&only(vec![root, file, root])).expect("the target's own files");
    let err = twice.expect_err("two entries for the root");
    assert!(err.contains("two entries for the image root"), "{err}");
}

// Without this, an `unpack` that refuses every extra would pass, and a short run could miss the links
// that lead to the host.
fn before_the_first_run() {
    // `.wh..wh.plnk/f`, and a mode with the setuid bit.
    const KEPT: u8 = 0o43;
    const SETUID: u8 = 0x40;
    let attribute = "its extended attribute `";
    let extra = |what, at, to, how| Extra {
        what: (0..)
            .zip(WHATS)
            .find(|(_, w)| *w == what)
            .map_or(0, |(i, _)| i),
        at,
        to,
        how,
    };
    let next_layer = |extra: Extra| Extra {
        what: extra.what | 0x10,
        ..extra
    };
    let leading = |extra: Extra| Extra {
        what: extra.what | 0x80,
        ..extra
    };
    // With the attribute at `at` + `to` in the list. unpack must refuse the first 11 and the one at 24.
    let with = |extra: Extra| Extra {
        what: extra.what | 0x40,
        how: extra.how | 0x80,
        ..extra
    };
    // `a`, a link to the folder beside the output.
    let by_path = extra(What::Symlink, 0, 0, 5);
    let by_root = extra(What::Symlink, 0, 0, 4);
    let beneath = extra(What::File, 0o10, 0, 0);
    let folder = next_layer(extra(What::Dir, 0, 0, 0));
    let clear = next_layer(extra(What::Marker, 0, 0o14, 0));
    let origin = with(extra(What::File, 0, 22, 0));
    let cases = [
        // A hard link to a file in an AUFS directory, nodes, and a closed folder that gets a file.
        (
            vec![
                leading(extra(What::Global, 0o42, 0, 0)),
                extra(What::File, KEPT, 0, SETUID),
                extra(What::HardLink, 1, 0, SETUID),
                extra(What::CharDevice, 0o12, 0, 0),
                extra(What::Fifo, 0o22, 0, 0),
                extra(What::Dir, 0, 0, 0x30),
                next_layer(beneath),
            ],
            Ok(6),
        ),
        // It gets the warning about AUFS directories, which is not one about the index.
        (vec![extra(What::File, KEPT, 0, 0)], Ok(1)),
        // An absolute link starts at the image root.
        (vec![by_root, beneath], Ok(2)),
        (
            vec![by_path, beneath],
            Err("a symlink that leaves the target"),
        ),
        (
            vec![by_path, next_layer(beneath)],
            Err("a symlink from a lower layer"),
        ),
        (vec![by_root, clear], Err("a symlink from a lower layer")),
        // A marker for all beneath a folder that replaced the link, which must not clear the host's.
        (vec![by_path, folder, clear], Ok(2)),
        (
            vec![extra(What::HardLink, 0, 1, 5)],
            Err("outside the target"),
        ),
        (vec![extra(What::HardLink, 0, 1, 4)], Err("does not exist")),
        (
            vec![extra(What::Name, 0, 0, 0), extra(What::Name, 1, 0, 0)],
            Err("to two images"),
        ),
        // Harmless attributes, and a refused one on a marker, for which no runtime makes a file.
        (
            vec![
                with(extra(What::File, 0o20, 0, 0)),
                with(extra(What::HardLink, 1, 0o20, 1)),
                with(extra(What::Dir, 2, 0o11, 0)),
                with(extra(What::Marker, 0, 0o154, 0)),
            ],
            Ok(3),
        ),
        // The origin of fuse-overlayfs, which names the first file.
        (vec![extra(What::File, 1, 0, 0), origin], Ok(2)),
        (vec![with(extra(What::File, 0, 0, 0))], Err(attribute)),
        // The two `metacopy` forms, the name of fuse-overlayfs, and `whiteouts`.
        (vec![with(extra(What::File, 0, 7, 0))], Err(attribute)),
        (vec![with(extra(What::File, 0, 8, 0))], Err(attribute)),
        (vec![with(extra(What::File, 0, 24, 0))], Err(attribute)),
        (vec![with(extra(What::Dir, 0, 10, 0))], Err(attribute)),
        (vec![with(extra(What::Dir, 0, 0, 0))], Err(attribute)),
        (
            vec![beneath, with(extra(What::HardLink, 1, 0, 0))],
            Err(attribute),
        ),
    ];
    for (extras, expected) in cases {
        let spec = only(extras);
        let outcome = run(&spec).expect("the target's own files");
        let right = match (&outcome, expected) {
            (Ok(files), Ok(expected)) => *files == expected,
            (Err(err), Err(expected)) => err.contains(expected),
            _ => false,
        };
        assert!(right, "{expected:?} expected, not {outcome:?}: {spec:?}");
    }
    layers_that_unpack();
    blank_modes_match();
    a_sound_pax_entry_unpacks();
    odd_paths_match();
}

// A blank mode on each kind, which only a folder may not have. The hard link `b` names the file `d/a`, and
// `d/b` the symlink `a`.
fn blank_modes_match() {
    let blank = |what: u8, at, to, form: u8| Extra {
        what: 0x40 | what,
        at,
        to,
        how: 0x30 | form,
    };
    let kinds = vec![
        blank(0, 0o12, 0, 0),
        blank(6, 0o132, 0, 0),
        blank(4, 0o42, 0, 0),
        blank(2, 0, 0o12, 1),
        blank(3, 1, 0o12, 1),
        blank(3, 0o22, 0, 1),
        blank(5, 0o232, 0, 0),
    ];
    assert_eq!(run(&only(kinds)).expect("the target's own files"), Ok(7));
    let outcome = run(&only(vec![blank(1, 0, 0, 0)])).expect("the target's own files");
    let err = outcome.expect_err("a blank mode");
    assert!(err.contains("not a plain octal number"), "{err}");
}

// Files of type 7 and `V`, also with capabilities, which the report lists. `run` checks the warning too.
fn refused_types_unpack() {
    for (form, kind) in [(6, b'7'), (7, b'V')] {
        // The second has the attribute at 25 in `ATTRIBUTES`.
        for (what, to, how, held) in [(0, 0, form, 0), (0x40, 25, 0x80 | form, 1)] {
            let file = Extra {
                what,
                at: 0,
                to,
                how,
            };
            assert_eq!(file.file_type().as_byte(), kind);
            let spec = only(vec![file]);
            assert_eq!(run(&spec).expect("the target's own files"), Ok(1));
            let report = report_of(&spec).expect("the target's own files");
            assert_eq!(reported(&report).len(), held);
        }
    }
}

fn plain_layer(entries: Vec<(&str, Kind)>) -> LayerSpec {
    LayerSpec {
        entries: entries
            .into_iter()
            .map(|(path, kind)| EntrySpec {
                path: path.into(),
                kind,
            })
            .collect(),
        media: Media::Tar,
        split: 0,
        trail: 0,
        dotdot: 0,
    }
}

// The layer deletes the folder `n/m`, and has a whiteout in `n/m/k`, whose folder goes too. `run` compares
// the files.
fn a_whiteout_beneath_another_one_unpacks() {
    let first = || plain_layer(vec![("n/m/x", Kind::File(vec![1]))]);
    let last = || plain_layer(vec![("n/m", Kind::Whiteout), ("n/m/k/q", Kind::Whiteout)]);
    for (layers, files) in [(vec![last()], 0), (vec![first(), last()], 1)] {
        let mut spec = only(Vec::new());
        spec.layers = layers;
        let (_, expect) = build_archive(&spec, "/host");
        let want = Tree::from([(PathBuf::from("n"), Node::Dir)]);
        assert_eq!(expect.tree, Some(want));
        assert_eq!(run(&spec).expect("the target's own files"), Ok(files));
    }
}

// Over a file `a` and a directory `d`, whiteouts whose directory the image lacks, or has as a file, or
// that an opaque one clears. `run` checks that each gets its directory.
fn whiteouts_over_a_lower_layer_unpack() {
    let mut spec = only(Vec::new());
    spec.layers = vec![
        plain_layer(vec![
            ("a", Kind::File(vec![1])),
            ("d/e/f", Kind::File(vec![1])),
        ]),
        plain_layer(vec![
            ("n/m/q", Kind::Whiteout),
            ("a/q", Kind::Opaque),
            ("a/b/q", Kind::Whiteout),
            ("d/e/f", Kind::Whiteout),
            ("d/i/f", Kind::File(vec![1])),
            ("d/q", Kind::Opaque),
        ]),
    ];
    assert_eq!(whiteout_dirs(&spec).len(), 5);
    let outcome = run(&spec).expect("the target's own files");
    assert_eq!(outcome, Ok(3));
}

// A file at a path that is too long for one call, its whiteout, and a whiteout alone.
fn a_long_path_unpacks() {
    for (kinds, files) in [(&[10][..], 1), (&[10, 11], 1), (&[11], 0)] {
        let mut spec = only(Vec::new());
        let layer = |dotdot: &u8| LayerSpec {
            entries: Vec::new(),
            media: Media::Tar,
            split: 0,
            trail: 0,
            dotdot: *dotdot,
        };
        spec.layers = kinds.iter().map(layer).collect();
        assert_eq!(run(&spec).expect("the target's own files"), Ok(files));
    }
}

// Without the long name, unpack takes the folder.
fn an_empty_long_name_refuses_the_layer() {
    for dotdot in [12, 13] {
        let mut spec = only(Vec::new());
        spec.layers = vec![plain_layer(Vec::new())];
        spec.layers[0].dotdot = dotdot;
        let err = run(&spec).expect("the target's own files");
        let err = err.expect_err("an empty long name");
        assert!(err.contains("its name is empty"), "{err}");
    }
}

// The first layer has the link `d` to the folder `a`. The second one replaces it with a folder, in which its
// whiteout of `d/a` deletes nothing, so `a/a` stays. `run` compares the files.
fn a_whiteout_beneath_a_replaced_link_unpacks() {
    let extra = |what, at, to, how| Extra { what, at, to, how };
    let spec = only(vec![
        extra(0, 0x08, 0, 0x10),
        extra(2, 0x02, 0, 1),
        extra(0x11, 0x02, 0, 0),
        extra(0x18, 0x02, 8 << 2, 0),
    ]);
    let (_, expect) = build_archive(&spec, "/host");
    let tree = expect.tree.expect("a tree of plain entries");
    let want = [
        ("a", Node::Dir),
        ("a/a", Node::File(vec![0x10], None)),
        ("d", Node::Dir),
    ];
    let want = want.map(|(path, node)| (PathBuf::from(path), node));
    assert_eq!(tree, Tree::from(want));
    assert_eq!(run(&spec).expect("the target's own files"), Ok(3));
}

// A record that a later layer drops or replaces, and hard links, for which the target has no model of the
// files. The last two leave the list unsure: a link in a later layer than another one of its file, and a link
// to a file in an AUFS directory, each without the capabilities of that file. `run` checks each case too.
fn capabilities_across_layers_match() {
    const A: u8 = 0;
    const B: u8 = 1;
    const D: u8 = 2;
    const D_A: u8 = 0o12;
    const AUFS: u8 = 0o43;
    // By their place in `ATTRIBUTES`.
    const NET: u8 = 25;
    const ROOT: u8 = 26;
    const CUT: u8 = 27;
    let plain = |what, at, to| Extra {
        what,
        at,
        to,
        how: 0,
    };
    let with = |what: u8, at: u8, value: u8| Extra {
        what: 0x40 | what,
        at,
        to: value.wrapping_sub(at),
        how: 0x80,
    };
    let [file, link, marker, later] = [0, 3, 8, 0x10];
    let [net, root] = [0x2000, 1 | 3 << 32];
    let first = || vec![with(file, D_A, NET), with(file, A, NET)];
    let cases = [
        (
            vec![with(file, A, NET), with(file, B, ROOT), with(file, D, CUT)],
            vec![("a", net), ("b", root)],
            false,
        ),
        // The markers `.wh.d` and `d/.wh..wh..opq`, and an entry with no attribute.
        (
            [first(), vec![plain(later | marker, 0, 10 << 2 | 3)]].concat(),
            vec![("a", net)],
            true,
        ),
        (
            [first(), vec![plain(later | marker, D, 3 << 2)]].concat(),
            vec![("a", net)],
            true,
        ),
        (
            [first(), vec![plain(later | file, A, 0)]].concat(),
            vec![("d/a", net)],
            true,
        ),
        // Of a value that does not decode.
        (
            vec![with(file, D, CUT), plain(later | file, D, 0)],
            vec![],
            true,
        ),
        // A link gives its own to the file.
        (
            vec![with(file, A, NET), with(link, B, ROOT)],
            vec![("a", root), ("b", root)],
            true,
        ),
        (
            vec![
                with(file, A, NET),
                with(link, B, NET),
                plain(later | link, D, 0),
            ],
            vec![],
            false,
        ),
        (
            vec![with(file, AUFS, NET), plain(link, A, 0)],
            vec![],
            false,
        ),
    ];
    for (i, (extras, want, complete)) in cases.into_iter().enumerate() {
        let spec = only(extras);
        run(&spec)
            .expect("the target's own files")
            .expect("the case unpacks");
        let report = report_of(&spec).expect("the target's own files");
        let given = reported(&report).into_iter();
        let given: Vec<_> = given.map(|(path, sets)| (path, sets.0)).collect();
        let want = want.into_iter().map(|(path, set)| (path.into(), set));
        assert_eq!(given, want.collect::<Vec<_>>(), "case {i}");
        assert_eq!(report.file_capabilities_complete, complete, "case {i}");
        let unsure = report.warnings.iter().any(|w| w.starts_with(UNSURE));
        assert_eq!(unsure, i >= 6, "case {i}: {:?}", report.warnings);
    }
}

// As many entries as a layer can have, which the real limit keeps out of reach, and one more.
#[cfg(fuzzing)]
fn a_layer_of_too_many_entries_is_refused() {
    let unpack = |entries: usize| {
        let mut ar = tar::Builder::new(Vec::new());
        (0..entries).for_each(|_| put_file(&mut ar, "a", b""));
        let tmp = tempfile::tempdir().expect("a folder");
        let archive = tmp.path().join("img.tar");
        let layer = ar.into_inner().expect("a layer in memory");
        std::fs::write(&archive, one_layer(layer)).expect("the archive");
        let unpacked = scratchsmith::unpack::run(&archive, &tmp.path().join("out"));
        unpacked
            .map(|report| report.files)
            .map_err(|e| format!("{e:#}"))
    };
    assert!(unpack(1024).is_ok());
    let err = unpack(1025).expect_err("one entry too many");
    assert!(err.contains("more than 1024 entries"), "{err}");
}

fn report_of(spec: &Spec) -> std::io::Result<UnpackReport> {
    let tmp = tempfile::tempdir()?;
    let archive = tmp.path().join("img.tar");
    std::fs::write(&archive, build_archive(spec, "/host").0)?;
    let report = scratchsmith::unpack::run(&archive, &tmp.path().join("out"));
    Ok(report.expect("the case unpacks"))
}

// An opaque marker in `a`, and the marker that deletes a file of that name. Both make `a`, which `run` checks.
fn a_whiteout_of_the_name_of_another_unpacks() {
    let marker = |to| Extra {
        what: 8,
        at: 0,
        to,
        how: 0,
    };
    let spec = only(vec![marker(3 << 2), marker(15 << 2)]);
    assert_eq!(run(&spec).expect("the target's own files"), Ok(0));
}

// The file `a/a/a`. Then a link `b` to `a`, a whiteout of `a/a` or a file there, and the folder `b/a` or
// `b/b`. Then that file and the folder `a/a`, with no link.
fn a_lower_directory_that_is_back_refuses_the_layer() {
    let extra = |what, at, to, how| Extra { what, at, to, how };
    let (lower, link) = (extra(0, 0o110, 0, 0), extra(0x12, 1, 0, 1));
    let (whiteout, file) = (extra(0x18, 0, 8 << 2, 0), extra(0x10, 0o10, 0, 0));
    let folder = |at| extra(0x11, at, 0, 8);
    let again = extra(0x11, 0o10, 0, 0);
    let run = |extras| run(&only(extras)).expect("the target's own files");
    for (extras, by) in [
        (vec![lower, link, whiteout, folder(0)], "a whiteout"),
        (vec![lower, link, file, folder(0)], "the entry \"a/a\""),
        (vec![lower, file, again], "the entry \"a/a\""),
    ] {
        let err = run(extras).expect_err("lower files come back");
        let want = format!("the directory \"/a/a\", whose lower files {by} of the same layer");
        assert!(err.contains(&want), "{err}");
    }
    assert_eq!(run(vec![lower, link, whiteout, folder(1)]), Ok(3));
    assert_eq!(run(vec![lower, link, file, folder(1)]), Ok(4));
}

// Without this, an `unpack` that refuses every PAX header with a newline in a value could pass a short
// run.
fn a_sound_pax_entry_unpacks() {
    let record = |key: &[u8], value: &[u8]| PaxRecord {
        key: 31,
        value: u8::MAX,
        how: 0,
        raw: [key, b"=", value].concat(),
    };
    let headers = [
        vec![
            record(b"comment", b"a\nb"),
            record(b"path", b"b/c"),
            record(b"uid", b"7"),
        ],
        // Only tar sees an owner.
        vec![record(b"comment", b"a\n8 uid=5")],
        // Version 3 with a number in each field, and version 2 cut short.
        vec![record(
            b"SCHILY.xattr.security.capability",
            b"\x01\0\0\x03\x01\0\0\0\x02\0\0\0\x03\0\0\0\x04\0\0\0\x05\0\0\0",
        )],
        vec![record(
            b"SCHILY.xattr.security.capability",
            b"\x01\0\0\x02\x01\0\0\0",
        )],
    ];
    for records in headers {
        let entry = PaxEntry {
            what: 0b100,
            records,
        };
        assert!(entry.is_plain(), "{entry:?}");
        run_pax(&entry).expect("the target's own files");
    }
}

// Paths that name the image root, a marker with more after its name, and a target with a `..` part. The
// kinds are a file, a symlink and a hard link.
fn odd_paths_match() {
    let paths: [(&[u8], &[u8]); 12] = [
        (b"path", b"."),
        (b"path", b"/"),
        (b"path", b".//."),
        (b"path", b".wh.z/."),
        (b"path", b"b/.wh.z//"),
        (b"path", b".wh./."),
        (b"path", b".wh..wh..opq/."),
        (b"path", b".wh..wh.plnk/."),
        (b"path", b".wh..wh.plnk/b/."),
        (b"path", b"b//c/."),
        (b"linkpath", b"b/../a"),
        (b"linkpath", b"/a//."),
    ];
    for (key, value) in paths {
        for what in [0b100, 2, 3] {
            let record = PaxRecord {
                key: 31,
                value: u8::MAX,
                how: 0,
                raw: [key, b"=", value].concat(),
            };
            let entry = PaxEntry {
                what,
                records: vec![record],
            };
            run_pax(&entry).expect("the target's own files");
        }
    }
}

fuzz_target!(init: before_the_first_run(), |input: Input| {
    let mut spec = input.spec;
    sound_for_extras(&mut spec);
    let _ = run(&spec);
    if !input.pax.records.is_empty() {
        let _ = run_pax(&input.pax);
    }
});
