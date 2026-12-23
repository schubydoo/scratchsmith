//! `private_tempdir`, the owner-only temporary directory (the fix for TASK-327, 359 and 377).
//! Its own module so the fix is in one place to audit, and so `rpm`, `fetch`, `pack`, `packages`
//! and `image` need not depend on `stager` for it.

/// A temporary directory only its owner can enter, whatever the umask. `tempfile` gives a
/// directory no mode of its own, so under the usual 022 umask it is 0755, and every local user
/// could read what is staged there (or, under 000, replace it) until the pack finishes.
pub(crate) fn private_tempdir(prefix: &str) -> std::io::Result<tempfile::TempDir> {
    private_tempdir_in(&std::env::temp_dir(), prefix)
}

/// As [`private_tempdir`], in `dir`. Another user who can rename entries in `dir` can put a
/// directory of their own in its place, so that is for the caller to rule out.
// The one sanctioned tempdir call: it sets 0700 itself.
#[allow(clippy::disallowed_methods)]
pub(crate) fn private_tempdir_in(
    dir: &std::path::Path,
    prefix: &str,
) -> std::io::Result<tempfile::TempDir> {
    use std::os::unix::fs::PermissionsExt;
    tempfile::Builder::new()
        .prefix(prefix)
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn private_tempdir_is_owner_only_whatever_the_umask() {
        // TASK-327, 359, 377: a bare `tempfile::tempdir()` takes the umask, 0755 under 022.
        use std::os::unix::fs::PermissionsExt;
        let dir = private_tempdir("scratchsmith-test-").unwrap();
        let mode = fs::metadata(dir.path()).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o700);
        let name = dir.path().file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with("scratchsmith-test-"), "{name}");
    }
}
