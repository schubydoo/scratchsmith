use super::*;
use crate::registry::tests::block_on;
use goblin::elf::header::{EM_386, EM_AARCH64, EM_X86_64};
use serde_json::json;
use std::cell::RefCell;
use std::os::unix::fs::PermissionsExt;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn digest_of(bytes: &[u8]) -> String {
    format!("sha256:{}", hex(Sha256::digest(bytes)))
}

fn descriptor(blob: &[u8]) -> Value {
    json!({
        "mediaType": "application/vnd.oci.image.layer.v1.tar",
        "digest": digest_of(blob),
        "size": blob.len(),
    })
}

// A layer with a directory that its owner cannot write to, as Fedora's /usr/bin, and `who` in it.
fn layer(who: &str) -> Vec<u8> {
    layer_with_root(0o755, who)
}

fn layer_with_root(mode: u32, who: &str) -> Vec<u8> {
    let mut tar = tar::Builder::new(Vec::new());
    let dir = tar::EntryType::Directory;
    for (name, kind, mode, data) in [
        ("./", dir, mode, ""),
        ("usr/", dir, 0o755, ""),
        ("usr/bin/", dir, 0o555, ""),
        ("usr/bin/who", tar::EntryType::Regular, 0o755, who),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(kind);
        header.set_mode(mode);
        header.set_size(data.len() as u64);
        tar.append_data(&mut header, name, data.as_bytes()).unwrap();
    }
    tar.into_inner().unwrap()
}

fn config(architecture: &str, layers: &[&[u8]]) -> Vec<u8> {
    let ids: Vec<_> = layers.iter().map(|layer| digest_of(layer)).collect();
    let config = json!({
        "os": "linux", "architecture": architecture,
        "rootfs": { "type": "layers", "diff_ids": ids },
    });
    serde_json::to_vec(&config).unwrap()
}

// A registry with the repository `app`, and the size of each manifest in it by its digest.
struct Registry(MockServer, RefCell<BTreeMap<String, usize>>);

impl Registry {
    fn new() -> Self {
        Registry(block_on(MockServer::start()), RefCell::default())
    }

    // Serve `bytes` as the `kind` (manifests or blobs) of this digest.
    fn serve(&self, kind: &str, digest: &str, bytes: &[u8]) {
        block_on(
            Mock::given(method("GET"))
                .and(path(format!("/v2/app/{kind}/{digest}")))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(bytes))
                .mount(&self.0),
        );
    }

    fn blob(&self, bytes: &[u8]) -> Value {
        self.serve("blobs", &digest_of(bytes), bytes);
        descriptor(bytes)
    }

    fn manifest(&self, manifest: &Value) -> String {
        let bytes = serde_json::to_vec(manifest).unwrap();
        let digest = digest_of(&bytes);
        self.serve("manifests", &digest, &bytes);
        self.1.borrow_mut().insert(digest.clone(), bytes.len());
        digest
    }

    // An image for `architecture` with one layer that holds `who`.
    fn image(&self, architecture: &str, who: &str) -> String {
        let layer = layer(who);
        let config = self.blob(&config(architecture, &[&layer]));
        self.manifest(&json!({ "config": config, "layers": [self.blob(&layer)] }))
    }

    fn index(&self, images: &[(&str, &str)]) -> String {
        let manifests: Vec<_> = images
            .iter()
            .map(|(platform, digest)| {
                let parts: Vec<&str> = platform.split('/').collect();
                let mut platform = json!({ "os": parts[0], "architecture": parts[1] });
                if let Some(variant) = parts.get(2) {
                    platform["variant"] = (*variant).into();
                }
                let size = self.1.borrow().get(*digest).copied().unwrap_or(1);
                json!({ "digest": digest, "size": size, "platform": platform })
            })
            .collect();
        self.manifest(&json!({ "manifests": manifests }))
    }

    fn pull(&self, digest: &str, machine: u16) -> Result<(DirAtSignal, Vec<String>)> {
        pull_root(&format!("{}/app@{digest}", self.0.address()), machine)
    }

    fn refusal(&self, digest: &str) -> String {
        format!("{:#}", self.pull(digest, EM_X86_64).unwrap_err())
    }

    // How many requests named `digest`.
    fn asked_for(&self, digest: &str) -> usize {
        let seen = block_on(self.0.received_requests()).unwrap();
        let named = |request: &&wiremock::Request| request.url.path().ends_with(digest);
        seen.iter().filter(named).count()
    }
}

fn who(root: &DirAtSignal) -> String {
    std::fs::read_to_string(root.path().join("usr/bin/who")).unwrap()
}

#[test]
fn an_image_is_pulled_by_its_digest_into_a_private_root() {
    let registry = Registry::new();
    let (lower, upper) = (layer("lower"), layer("upper"));
    // One layer twice, as an image can list an empty one.
    let config = registry.blob(&config("amd64", &[&lower, &upper, &upper]));
    let layers = [&lower, &upper, &upper].map(|layer| registry.blob(layer));
    let digest = registry.manifest(&json!({ "config": config, "layers": layers }));

    let (root, warnings) = registry.pull(&digest, EM_X86_64).unwrap();
    assert_eq!(who(&root), "upper");
    assert_eq!(warnings, Vec::<String>::new());
    assert_eq!(registry.asked_for(&digest_of(&upper)), 1);
    // A pin can be another digest than the one that the archive names.
    let manifest = json!({ "config": config, "layers": layers });
    let manifest = serde_json::to_vec(&manifest).unwrap();
    let sha512 = format!("sha512:{}", hex(sha2::Sha512::digest(&manifest)));
    registry.serve("manifests", &sha512, &manifest);
    assert_eq!(who(&registry.pull(&sha512, EM_X86_64).unwrap().0), "upper");
    // The layer's own entry for the root says 0755.
    let mode = std::fs::metadata(root.path()).unwrap().permissions().mode();
    assert_eq!(mode & 0o7777, 0o700);
    let at = root.path().to_path_buf();
    drop(root);
    assert!(!at.exists(), "the root stayed behind");
}

// TASK-1194: unpack's warning about such a mode is for who runs the image.
#[test]
fn the_mode_of_the_image_root_gives_no_warning() {
    let registry = Registry::new();
    let layer = layer_with_root(0o700, "who");
    let config = registry.blob(&config("amd64", &[&layer]));
    let image = json!({ "config": config, "layers": [registry.blob(&layer)] });
    let (root, warnings) = registry
        .pull(&registry.manifest(&image), EM_X86_64)
        .unwrap();
    assert_eq!(who(&root), "who");
    assert_eq!(warnings, Vec::<String>::new());
}

#[test]
fn a_reference_without_a_digest_is_a_usage_error() {
    let registry = Registry::new();
    for name in ["app", "app:1.0"] {
        let image = format!("{}/{name}", registry.0.address());
        let err = pull_root(&image, EM_X86_64).unwrap_err();
        assert!(crate::error::is_usage(&err), "{err:#}");
        assert!(err.to_string().contains("names no digest"), "{err:#}");
    }
    let seen = block_on(registry.0.received_requests()).unwrap();
    assert!(seen.is_empty(), "{seen:?}");
}

#[test]
fn a_changed_manifest_config_or_layer_is_refused() {
    let registry = Registry::new();
    let good = layer("good");
    let evil = layer("evil");
    assert_eq!(good.len(), evil.len());
    let good_config = config("amd64", &[&good]);
    let image = |config: Value, layer: Value| json!({ "config": config, "layers": [layer] });

    let changed = image(descriptor(&good_config), descriptor(&evil));
    let pinned = image(descriptor(&good_config), descriptor(&good));
    let pinned = digest_of(&serde_json::to_vec(&pinned).unwrap());
    registry.serve("manifests", &pinned, &serde_json::to_vec(&changed).unwrap());
    let err = registry.refusal(&pinned);
    assert!(err.contains("Invalid digest"), "manifest: {err}");

    // The same length, so that only the digest can tell.
    let evil_config = config("amd64", &[&evil]);
    registry.serve("blobs", &digest_of(&good_config), &evil_config);
    let digest = registry.manifest(&image(descriptor(&good_config), registry.blob(&evil)));
    let err = registry.refusal(&digest);
    assert!(err.contains("Invalid digest"), "config: {err}");
    assert_eq!(
        registry.asked_for(&digest_of(&evil)),
        0,
        "a layer was pulled"
    );

    let registry = Registry::new();
    registry.serve("blobs", &digest_of(&good), &evil);
    let digest = registry.manifest(&image(registry.blob(&good_config), descriptor(&good)));
    let err = registry.refusal(&digest);
    assert!(err.contains("Invalid digest"), "layer: {err}");
}

#[test]
fn an_index_gives_the_image_for_the_machine_of_the_binary() {
    let registry = Registry::new();
    let amd64 = registry.image("amd64", "amd64");
    let arm64 = registry.image("arm64", "arm64");
    let both = registry.index(&[
        ("linux/arm64/v8", &arm64),
        ("unknown/unknown", &digest_of(b"attestation")),
        ("linux/amd64", &amd64),
    ]);
    for (machine, want) in [(EM_X86_64, "amd64"), (EM_AARCH64, "arm64")] {
        let (root, _) = registry.pull(&both, machine).unwrap();
        assert_eq!(who(&root), want);
    }
    // Neither machine falls back to the host's.
    for (listed, digest, machine, wants) in [
        ("linux/amd64", &amd64, EM_AARCH64, "linux/arm64"),
        ("linux/arm64", &arm64, EM_X86_64, "linux/amd64"),
    ] {
        let index = registry.index(&[(listed, digest)]);
        let err = format!("{:#}", registry.pull(&index, machine).unwrap_err());
        let no_image =
            format!("no image for {wants}, the platform of the binary. It lists {listed}");
        assert!(err.contains(&no_image), "{err}");
        // The index can lie, and a digest can name an image and no index.
        let lies = registry.index(&[(wants, digest)]);
        for digest in [&lies, digest] {
            let err = format!("{:#}", registry.pull(digest, machine).unwrap_err());
            let other = format!("the image is for {listed}, and the binary needs {wants}");
            assert!(err.contains(&other), "{err}");
        }
    }
    let err = format!("{:#}", registry.pull(&both, EM_386).unwrap_err());
    assert!(err.contains("x86_64 or aarch64 binary only"), "{err}");
}

#[test]
fn an_index_with_no_single_image_is_refused() {
    let registry = Registry::new();
    let (one, two) = (registry.image("amd64", "1"), registry.image("amd64", "2"));
    let index = registry.index(&[("linux/amd64", &one), ("linux/amd64/v3", &two)]);
    let err = registry.refusal(&index);
    assert!(err.contains("2 images for linux/amd64"), "{err}");
    assert!(err.contains(&one) && err.contains(&two), "{err}");

    let nested = registry.index(&[("linux/amd64", &index)]);
    let err = registry.refusal(&nested);
    assert!(err.contains("names another image index"), "{err}");

    let size = registry.1.borrow()[&one];
    for wrong in [size - 1, size + 1] {
        registry.1.borrow_mut().insert(one.clone(), wrong);
        let err = registry.refusal(&registry.index(&[("linux/amd64", &one)]));
        let want = format!("is {size} bytes, and the index says {wrong}");
        assert!(err.contains(&want), "{err}");
    }

    let bare = registry.manifest(&json!({ "manifests": [{ "digest": one, "size": 1 }] }));
    let err = registry.refusal(&bare);
    assert!(err.contains("names no platform"), "{err}");
}

#[test]
fn an_oversized_or_misdeclared_image_is_refused() {
    let registry = Registry::new();
    let layer = layer("who");
    let config = registry.blob(&config("amd64", &[&layer]));
    let good = registry.blob(&layer);
    let with = |key: &str, value: Value| {
        let mut changed = good.clone();
        changed[key] = value;
        changed
    };
    let fake = |n: u64, size: u64| json!({ "digest": format!("sha256:{n:064x}"), "size": size });
    let len = layer.len() as u64;
    let many = vec![good.clone(); MAX_LAYERS + 1];
    let large: Vec<_> = (0..9).map(|n| fake(n, MAX_TOTAL_BYTES / 8)).collect();
    // The refusal, and whether it comes before any blob is pulled.
    for (layers, want, early) in [
        (many, "501 layers, over the limit of 500", true),
        (large, "over the limit of 17179869184 bytes", true),
        (
            vec![fake(1, MAX_ENTRY_BYTES + 1)],
            "over the limit of",
            true,
        ),
        (vec![with("size", Value::Null)], "has no size", true),
        (
            vec![
                good.clone(),
                with(
                    "mediaType",
                    json!("application/vnd.oci.image.layer.v1.tar+zstd"),
                ),
            ],
            "unsupported layer media type: \"application/vnd.oci.image.layer.v1.tar+zstd\"",
            true,
        ),
        (vec![with("size", json!(-1))], "has no size", true),
        (
            vec![with("digest", json!("sha256:../../x"))],
            "no sha256 digest",
            true,
        ),
        (
            vec![with("size", json!(len - 1))],
            "over its declared size",
            false,
        ),
        (vec![with("size", json!(len + 1))], "1 bytes short", false),
    ] {
        let registry = Registry::new();
        registry.serve(
            "blobs",
            config["digest"].as_str().unwrap(),
            &config_bytes(&layer),
        );
        registry.blob(&layer);
        let digest = registry.manifest(&json!({ "config": config, "layers": layers }));
        let err = registry.refusal(&digest);
        assert!(err.contains(want), "{want}: {err}");
        let config = config["digest"].as_str().unwrap();
        assert_eq!(registry.asked_for(config) == 0, early, "{want}");
    }
    let mut config = config;
    config["size"] = json!(MAX_JSON_BYTES + 1);
    let digest = registry.manifest(&json!({ "config": config, "layers": [good] }));
    let err = registry.refusal(&digest);
    assert!(err.contains("over the limit of 4194304 bytes"), "{err}");
}

fn config_bytes(layer: &[u8]) -> Vec<u8> {
    config("amd64", &[layer])
}

// oci-client reads a manifest and the text of an error whole into memory.
#[test]
fn an_answer_over_the_json_limit_is_refused_but_a_large_layer_is_not() {
    let registry = Registry::new();
    let limit = usize::try_from(MAX_JSON_BYTES).unwrap();
    for (size, refused) in [(limit, false), (limit + 1, true)] {
        let mut manifest = br#"{"layers":[]}"#.to_vec();
        manifest.resize(size, b' ');
        let digest = digest_of(&manifest);
        registry.serve("manifests", &digest, &manifest);
        let err = registry.refusal(&digest);
        assert_eq!(
            err.contains("over 4194304 bytes; refusing"),
            refused,
            "{err}"
        );
    }
    let config = registry.blob(&config("amd64", &[]));
    let missing = descriptor(b"missing");
    let missing_digest = missing["digest"].as_str().unwrap();
    block_on(
        Mock::given(path(format!("/v2/app/blobs/{missing_digest}")))
            .respond_with(ResponseTemplate::new(500).set_body_bytes(vec![b'x'; limit + 1]))
            .mount(&registry.0),
    );
    let digest = registry.manifest(&json!({ "config": config, "layers": [missing] }));
    let err = registry.refusal(&digest);
    assert!(err.contains("over 4194304 bytes; refusing"), "{err}");

    // Also over the limit of the other sessions, `session::capped::LIMIT`.
    let size = 17 << 20;
    let digest = registry.image("amd64", &"x".repeat(size));
    let (root, _) = registry.pull(&digest, EM_X86_64).unwrap();
    assert_eq!(who(&root).len(), size);
}

#[test]
fn a_registry_that_goes_quiet_in_a_layer_ends_the_pull() {
    use std::io::{BufRead, BufReader};
    let layer = layer("who");
    let config = config("amd64", &[&layer]);
    let manifest = json!({ "config": descriptor(&config), "layers": [descriptor(&layer)] });
    let manifest = serde_json::to_vec(&manifest).unwrap();
    let digest = digest_of(&manifest);
    let layer_digest = digest_of(&layer);
    let layer_path = format!("/v2/app/blobs/{layer_digest}");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let image = format!("{}/app@{digest}", listener.local_addr().unwrap());
    // Ends with the test process.
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
            let request = lines.next().unwrap().unwrap();
            lines.find(|line| line.as_ref().unwrap().is_empty());
            let at = request.split(' ').nth(1).unwrap();
            let body: &[u8] = if at.contains("/manifests/") {
                &manifest
            } else if at == layer_path {
                &layer
            } else if at.contains("/blobs/") {
                &config
            } else {
                b""
            };
            let len = body.len();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {len}\r\n\r\n"
            )
            .unwrap();
            if at == layer_path {
                stream.write_all(&body[..len / 2]).unwrap();
                held.push(stream);
            } else {
                stream.write_all(body).unwrap();
            }
        }
    });
    let err = format!("{:#}", pull_root(&image, EM_X86_64).unwrap_err());
    let layer = format!("pulling blob {layer_digest}");
    assert!(err.contains(&layer) && err.contains("timed out"), "{err}");
}

// The registry chooses the address of the token server, so it can look like the one of a blob.
#[test]
fn a_token_answer_over_the_limit_is_refused_at_any_address() {
    let registry = Registry::new();
    let digest = digest_of(b"private");
    let realm = format!("/v2/app/blobs/{digest}");
    let challenge = format!("Bearer realm=\"{}{realm}\"", registry.0.uri());
    block_on(
        Mock::given(path(format!("/v2/app/manifests/{digest}")))
            .respond_with(
                ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge.as_str()),
            )
            .mount(&registry.0),
    );
    let mut token = br#"{"token":"t"}"#.to_vec();
    token.resize(usize::try_from(MAX_JSON_BYTES).unwrap() + 1, b' ');
    registry.serve("blobs", &digest, &token);
    let err = registry.refusal(&digest);
    assert!(err.contains("over 4194304 bytes; refusing"), "{err}");
}

#[test]
fn a_failed_pull_leaves_nothing_in_the_temporary_directory() {
    const NAME: &str =
        "registry::pull::tests::a_failed_pull_leaves_nothing_in_the_temporary_directory";
    const VAR: &str = "SCRATCHSMITH_TEST_FAILED_PULL";
    // `$TMPDIR` is for the whole process, so in one of its own.
    if std::env::var_os(VAR).is_none() {
        let tmp = tempfile::tempdir().unwrap();
        let env = [(VAR, "1"), ("TMPDIR", tmp.path().to_str().unwrap())];
        crate::test_support::rerun(NAME, env).unwrap_or_else(|out| panic!("{out:?}"));
        return;
    }
    let left = || std::fs::read_dir(std::env::temp_dir()).unwrap().count();
    let registry = Registry::new();
    let (first, second) = (layer("first"), layer("second"));
    // `unpack` refuses the second layer, with the first in the root.
    let config = registry.blob(&config("amd64", &[&first, &first]));
    let layers = [registry.blob(&first), registry.blob(&second)];
    let late = registry.manifest(&json!({ "config": config, "layers": layers }));
    let err = registry.refusal(&late);
    assert!(err.contains("rootfs.diff_ids"), "{err}");
    assert_eq!(left(), 0, "after a refusal of unpack");

    let layers = [layers[0].clone(), descriptor(b"missing")];
    let early = registry.manifest(&json!({ "config": config, "layers": layers }));
    registry.refusal(&early);
    assert_eq!(left(), 0, "after a failed download");

    let kept = registry.pull(&registry.image("amd64", "who"), EM_X86_64);
    assert_eq!(left(), 1, "only the root is there after a pull");
    drop(kept);
    assert_eq!(left(), 0);
}
