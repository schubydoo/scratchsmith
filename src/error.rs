//! Error types that the code asks for by type: `UsageError`, a refusal of the command line that
//! `main` exits 2 for, and `ToolFailed`, a tool that failed on the staged files. A leaf module, so
//! the core modules can raise them without depending on `cli` or `pack`.

/// A refusal of the command line itself (a flag pair, a missing argument, a bad value) that
/// clap cannot see, because it needs the config or the other flags. `main` exits 2 for it, the
/// same code as a clap parse error, so a script can tell "called wrong" from "the pack failed".
#[derive(Debug)]
pub struct UsageError(pub String);

impl std::fmt::Display for UsageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UsageError {}

/// Mark an error from a value check as a usage error. The text, cause chain included, is kept.
#[must_use]
#[allow(clippy::needless_pass_by_value)] // by value, so `map_err(usage)` works
pub fn usage(err: anyhow::Error) -> anyhow::Error {
    UsageError(format!("{err:#}")).into()
}

/// Whether `err`, or any cause in its chain, is a usage error.
#[must_use]
pub fn is_usage(err: &anyhow::Error) -> bool {
    err.chain().any(<dyn std::error::Error>::is::<UsageError>)
}

/// The failure of a tool that rewrites the staged files (strip, upx or ldconfig). Such a tool gives
/// the reason only in words, so `--no-build` asks the kernel if room was short, and can then run the
/// pack again. So never mark the refusal of a gate, which must get no second run.
#[derive(Debug)]
pub(crate) struct ToolFailed(anyhow::Error);

impl std::fmt::Display for ToolFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for ToolFailed {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.source()
    }
}

/// Mark `err` as [`ToolFailed`], with its text and causes kept. An I/O error stays as it is: it
/// has its own reason, such as a tool that is not installed.
pub(crate) fn tool_failed(err: anyhow::Error) -> anyhow::Error {
    if err
        .chain()
        .any(<dyn std::error::Error>::is::<std::io::Error>)
    {
        return err;
    }
    ToolFailed(err).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_tool_keeps_its_text_and_causes() {
        let marked = tool_failed(anyhow::anyhow!("inner").context("outer"));
        assert!(marked.is::<ToolFailed>());
        assert_eq!(format!("{marked:#}"), "outer: inner");
        let absent = std::io::Error::from(std::io::ErrorKind::NotFound);
        let absent = tool_failed(anyhow::Error::from(absent).context("strip not found"));
        assert!(!absent.is::<ToolFailed>());
    }

    #[test]
    fn a_marked_error_keeps_its_text_and_a_plain_one_is_not_usage() {
        let plain = anyhow::anyhow!("inner").context("outer");
        assert!(!is_usage(&plain));
        let marked = usage(plain);
        assert!(is_usage(&marked));
        assert_eq!(format!("{marked:#}"), "outer: inner");
        // A context added on top must not hide the mark.
        assert!(is_usage(&marked.context("more")));
    }
}
