use super::*;
use crate::test_support::optional;
use crate::unpack::archive::{read_archive, Layout};
use crate::unpack::fixtures::{
    archive_of_layers, digest_of, gzip_of, hex_of, oci_archive, one_layer_archive, padded, piped,
    rewrite_in_place, tar_of, test_image, GZIP_LAYER, TAR,
};
use crate::unpack::run;

// TASK-449: a spool file shorter than a blob's region reads as an error, not a clean end.
#[test]
fn a_short_spool_region_is_an_unexpected_eof() {
    let file = tempfile::tempfile().unwrap();
    file.write_all_at(b"abc", 0).unwrap();
    let mut bytes = Vec::new();
    let err = Region::new(&file, SPOOL, "ab12", (1, 8))
        .read_to_end(&mut bytes)
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof, "{err}");
    assert_eq!(
        err.to_string(),
        "the spool file ends before the end of blob sha256:ab12; refusing"
    );
    assert_eq!(bytes, b"bc");
}

// TASK-571: an archive file is read again in place, so a JSON blob rewritten after
// `read_archive` verified it is refused at use.
#[test]
fn a_json_blob_rewritten_after_the_check_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let body = br#"{"layers":[]}"#;
    let digest = hex_of(body);
    let path = tmp.path().join("img.tar");
    std::fs::write(
        &path,
        tar_of(&[
            (&format!("blobs/sha256/{digest}"), body),
            ("index.json", b"{}"),
        ]),
    )
    .unwrap();
    let Layout { blobs, .. } = read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap();
    rewrite_in_place(&path, body, br#"{"layers":{}}"#);
    let err = format!("{:#}", blob(&blobs, &digest).unwrap_err());
    assert_eq!(
        err,
        format!("blob sha256:{digest} changed in the archive after unpack verified it; refusing")
    );
}

// TASK-571: an archive file of large distinct blobs, sparse on disk, spools no blob, and
// each layer once while it is applied. A piped archive still spools its blobs.
#[test]
fn a_sparse_archive_spools_only_the_layer_being_applied() {
    let tmp = tempfile::tempdir().unwrap();
    let zeros = vec![0u8; 1 << 20];
    let layers: Vec<Vec<u8>> = ["a", "b", "c"]
        .iter()
        .map(|name| tar_of(&[(name, &zeros[..])]))
        .collect();
    let gzipped = gzip_of(&layers[2]);
    let listed: Vec<(&str, &[u8])> =
        vec![(TAR, &layers[0]), (TAR, &layers[1]), (GZIP_LAYER, &gzipped)];
    let dense = std::fs::read(archive_of_layers(tmp.path(), &listed)).unwrap();
    // Holes where the archive is zeros, as a sparse or compressed-on-disk file reads.
    let path = tmp.path().join("sparse.tar");
    let file = std::fs::File::create(&path).unwrap();
    file.set_len(dense.len() as u64).unwrap();
    for (i, block) in dense.chunks(4096).enumerate() {
        if block.iter().any(|&b| b != 0) {
            file.write_all_at(block, (i * 4096) as u64).unwrap();
        }
    }
    drop(file);
    let spooled = || {
        let files = SPOOL_FILES.take().unwrap();
        files
            .iter()
            .map(|f| f.metadata().unwrap().len())
            .collect::<Vec<_>>()
    };

    SPOOL_FILES.set(Some(Vec::new()));
    run(&path, &tmp.path().join("out")).unwrap();
    let sizes = spooled();
    // The blob spool, then one spool per layer, each the layer as tar reads it.
    let layer_lens: Vec<u64> = layers.iter().map(|l| l.len() as u64).collect();
    assert_eq!(sizes, [&[0][..], &layer_lens].concat());

    let piped = piped(tmp.path(), dense.clone());
    SPOOL_FILES.set(Some(Vec::new()));
    run(&piped, &tmp.path().join("out2")).unwrap();
    let sizes = spooled();
    // Every blob in the blob spool; only the gzip layer gets a spool of its own.
    let blobs_len: u64 = tar::Archive::new(&dense[..])
        .entries()
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| e.path().unwrap().starts_with("blobs"))
        .map(|e| e.size())
        .sum();
    assert_eq!(sizes, [blobs_len, layer_lens[2]]);
}

// TASK-449: an archive refused after its blobs or a layer were spooled leaves no file, with
// `dest` there before or not (the spool is in its parent either way).
#[test]
fn a_refused_archive_leaves_no_spool_file() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    std::fs::create_dir(&src).unwrap();
    // Refused once it is inflated: data after the end of its tar.
    let mut layer = tar_of(&[("a", b"x")]);
    layer.extend_from_slice(b"junk");
    let late = one_layer_archive(&src, GZIP_LAYER, &gzip_of(&layer));
    let tampered = src.join("tampered.tar");
    std::fs::write(
        &tampered,
        tar_of(&[("blobs/sha256/deadbeef", b"not-that-hash")]),
    )
    .unwrap();
    for (archive, refusal) in [
        (&late, "data after the end of its tar archive"),
        (&tampered, "does not match its content"),
    ] {
        for dest_exists in [true, false] {
            let work = tmp.path().join("work");
            let dest = work.join("out");
            std::fs::create_dir(&work).unwrap();
            if dest_exists {
                std::fs::create_dir(&dest).unwrap();
            }
            let err = format!("{:#}", run(archive, &dest).unwrap_err());
            assert!(err.contains(refusal), "{err}");
            let left: Vec<_> = walkdir::WalkDir::new(&work)
                .min_depth(1)
                .into_iter()
                .map(|e| e.unwrap().into_path())
                .filter(|p| p != &dest || !p.is_dir())
                .collect();
            assert!(
                left.is_empty(),
                "{refusal}, dest_exists {dest_exists}: {left:?}"
            );
            std::fs::remove_dir_all(&work).unwrap();
        }
    }
}

// TASK-570: an existing `dest` spools first in the parent of its canonical path, so a spool
// file that keeps a name (NFS has no O_TMPFILE) is not in the tree being extracted; a missing
// one in its nearest ancestor.
#[test]
fn the_spool_is_outside_the_target_tree() {
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let above = root.parent().unwrap().to_path_buf();
    let dest = tmp.path().join("out");
    assert_eq!(spool_dirs(&dest.join("a/b")), [tmp.path()]);
    std::fs::create_dir(&dest).unwrap();
    assert_eq!(spool_dirs(&dest), [root.clone(), dest.clone()]);
    assert_eq!(spool_dirs(&dest.join("a")), std::slice::from_ref(&dest));
    // A relative `dest` with no existing ancestor spools in the working directory.
    assert_eq!(
        spool_dirs(Path::new("no-such-dir-570/out")),
        [Path::new(".")]
    );
    // `x/..`, `.` and a symlink to an ancestor name the tree itself, not a directory in it.
    let up = dest.join("..");
    assert_eq!(spool_dirs(&up), [above.clone(), up]);
    let cwd = std::env::current_dir().unwrap();
    match cwd.parent().filter(|p| same_dev(&cwd, p)) {
        Some(parent) => assert_eq!(spool_dirs(Path::new("."))[0], parent),
        // A working directory that is a mount root, or `/`, spools in itself.
        None => assert_eq!(spool_dirs(Path::new(".")), [Path::new(".")]),
    }
    let link = dest.join("link");
    std::os::unix::fs::symlink(tmp.path(), &link).unwrap();
    assert_eq!(spool_dirs(&link), [above, link]);
    // The root has no parent.
    assert_eq!(spool_dirs(Path::new("/")), [Path::new("/")]);
}

// TASK-570: the spool goes to the first directory that takes a file, and stays there.
#[test]
fn the_spool_falls_back_to_a_directory_that_takes_it() {
    let tmp = tempfile::tempdir().unwrap();
    let missing = tmp.path().join("missing");
    let (_, dir) = first_spool(&[missing.clone(), tmp.path().to_path_buf()]).unwrap();
    assert_eq!(dir, tmp.path());
    // Of two that take it, the first.
    let other = tmp.path().join("other");
    std::fs::create_dir(&other).unwrap();
    let (_, dir) = first_spool(&[other.clone(), tmp.path().to_path_buf()]).unwrap();
    assert_eq!(dir, other);
    // `run` spools an existing `dest` in its writable parent on the same file system.
    let (_, dir) = spool_for(&other).unwrap();
    assert_eq!(dir, std::fs::canonicalize(tmp.path()).unwrap());
    let err = format!("{:#}", first_spool(&[missing]).unwrap_err());
    assert!(err.contains("making a spool file in"), "{err}");
}

// TASK-570: a parent that refuses the spool leaves it in `dest`, for the blobs and for each
// inflated layer, as in 2.6.2.
#[test]
fn the_spool_is_in_the_target_when_its_parent_refuses_it() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    if rustix::process::getuid().is_root() {
        return crate::test_support::skip_required("root writes into a read-only directory");
    }
    let archive = one_layer_archive(tmp.path(), GZIP_LAYER, &gzip_of(&tar_of(&[("a", b"x")])));
    let parent = tmp.path().join("ro");
    let dest = parent.join("out");
    std::fs::create_dir_all(&dest).unwrap();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o555)).unwrap();
    let result = run(&archive, &dest);
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755)).unwrap();
    result.unwrap();
    assert_eq!(std::fs::read(dest.join("a")).unwrap(), b"x");
}

// TASK-570: a `dest` on another file system than its parent spools in `dest`, the file
// system that must hold the layers anyway.
#[test]
fn the_spool_is_in_the_target_when_its_parent_is_another_file_system() {
    let shm = Path::new("/dev/shm");
    optional!(
        shm.is_dir()
            .then_some(())
            .filter(|()| !same_dev(shm, Path::new("/dev"))),
        "no /dev/shm mounted apart from /dev"
    );
    assert_eq!(spool_dirs(shm), [shm]);
}

#[test]
fn a_gzip_layer_of_two_members_unpacks_both() {
    // Go's gzip reader, and so Docker, reads every member. Reading only the first let the
    // second carry files the audit never saw.
    let tmp = tempfile::tempdir().unwrap();
    let tar = tar_of(&[("a", b"first"), ("b", b"second")]);
    // Cut mid-archive, inside the second entry's header block.
    let (head, tail) = tar.split_at(1024 + 100);
    let mut blob = gzip_of(head);
    blob.extend(gzip_of(tail));
    let archive = one_layer_archive(tmp.path(), GZIP_LAYER, &blob);
    let dest = tmp.path().join("out");
    let report = run(&archive, &dest).unwrap();
    assert_eq!(report.files, 2);
    assert_eq!(std::fs::read(dest.join("b")).unwrap(), b"second");
}

#[test]
fn a_gzip_layer_with_trailing_bytes_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let mut blob = gzip_of(&tar_of(&[("a", b"x")]));
    blob.extend_from_slice(b"hidden");
    let archive = one_layer_archive(tmp.path(), GZIP_LAYER, &blob);
    let err = run(&archive, &tmp.path().join("out")).unwrap_err();
    assert!(
        format!("{err:#}").contains("decompressing layer"),
        "{err:#}"
    );
}

// TASK-573: a manifest the index names is refused over MAX_JSON_BYTES, before it is read, and
// the error names its digest and the limit. One of exactly MAX_JSON_BYTES still unpacks.
#[test]
fn a_manifest_over_the_json_limit_is_refused_before_it_is_read() {
    let tmp = tempfile::tempdir().unwrap();
    let image = test_image("amd64", "me");
    for (len, refused) in [(MAX_JSON_BYTES, false), (MAX_JSON_BYTES + 1, true)] {
        let manifest = padded(image.manifest.clone(), len);
        let index = serde_json::json!({ "manifests": [{ "digest": digest_of(&manifest) }] });
        let archive = oci_archive(
            tmp.path(),
            &index,
            &[&manifest, &image.config, &image.layer],
        );
        let dest = tmp.path().join(format!("out{len}"));
        let result = run(&archive, &dest);
        if !refused {
            result.unwrap();
            continue;
        }
        let err = format!("{:#}", result.unwrap_err());
        assert!(err.contains(&digest_of(&manifest)), "{err}");
        assert!(
            err.contains("over the limit of 4194304 bytes (4 MiB)"),
            "{err}"
        );
        assert!(!dest.exists(), "{err}");
    }
}

// TASK-489: a read of a layer that a signal interrupts is tried again.
#[test]
fn copy_layer_reads_again_after_an_interrupted_read() {
    struct Interrupted(bool);
    impl Read for Interrupted {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            if std::mem::replace(&mut self.0, false) {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            Ok(0)
        }
    }
    let file = tempfile::tempfile().unwrap();
    copy_layer(
        (&b"ab"[..]).chain(Interrupted(true)).chain(&b"cd"[..]),
        &file,
    )
    .unwrap();
    let mut bytes = Vec::new();
    Region::new(&file, SPOOL, "ab12", (0, 4))
        .read_to_end(&mut bytes)
        .unwrap();
    assert_eq!(bytes, b"abcd");
}
