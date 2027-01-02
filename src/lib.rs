//! Scratchsmith: pack a prebuilt dynamic Linux ELF binary into a minimal,
//! daemonless `FROM scratch` OCI image.
//!
//! Logic lives in the library so it can be unit-tested; `main.rs` is a thin shell.
//! Modules mirror the pack pipeline: resolver -> stager -> image -> registry, with
//! lint / supplychain / report as cross-cutting steps.

pub mod actions;
pub mod cli;
pub mod config;
pub(crate) mod confine;
pub mod diff;
pub mod display;
pub mod doctor;
pub mod elf;
pub mod error;
pub mod fetch;
pub mod graph;
pub mod hooks;
pub mod image;
pub mod ldcache;
pub mod lint;
pub mod pack;
pub mod packages;
pub mod platform;
pub mod proc;
pub(crate) mod provenance;
pub mod registry;
pub mod report;
pub mod resolver;
pub mod rpm;
pub mod smoke;
pub mod stager;
pub mod stderr;
pub mod stdout;
pub mod supplychain;
pub(crate) mod tempdir;
#[cfg(test)]
mod test_support;
pub mod unpack;
pub mod verbose;
pub mod verify;
pub mod watch;

/// A walk of the tree at `root` that does not follow links. walkdir 3 keeps one directory open
/// per level by default, so a deep tree, from an image or a `--sysroot`, could use up the
/// process's file descriptors and make the next open fail. Past this many open directories,
/// the walk reads the deeper ones by path, as walkdir 2 did past its default of 10.
pub(crate) fn walk(root: &std::path::Path) -> walkdir::WalkDir {
    walkdir::WalkDir::new(root).follow_links(false).max_open(32)
}

/// An error of `walk` on one line. Its text quotes the path, and walkdir 3 keeps the cause apart.
pub(crate) fn walk_error(err: walkdir::Error) -> anyhow::Error {
    let text = format!("{:#}", anyhow::Error::new(err));
    anyhow::Error::msg(display::escape_if_line_breaking(&text).into_owned())
}

#[cfg(test)]
pub(crate) mod tests {
    /// `read` fails to walk a tree whose path holds what breaks a line. Its error must show neither
    /// raw, and still name the path and the cause.
    pub(crate) fn escapes_a_walk_error<T>(read: impl Fn(&std::path::Path) -> anyhow::Result<T>) {
        let err = read("/nonexistent/a\nerror: b\x1b[2J".as_ref()).err();
        let text = format!("{:#}", err.expect("the walk must fail"));
        assert!(!text.contains(crate::display::breaks_a_line), "{text:?}");
        assert!(
            text.contains(r"/nonexistent/a\nerror: b\u{1b}[2J"),
            "{text}"
        );
        assert!(text.contains("No such file or directory"), "{text}");
    }
}
