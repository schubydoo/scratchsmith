//! Error types that the code asks for by type: `UsageError`, a refusal of the command line that
//! `main` exits 2 for, and `ToolFailed`, the failure of a tool that scratchsmith ran. A leaf module, so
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

/// The failure of a tool that scratchsmith ran. The text can quote what the tool said.
#[derive(Debug)]
pub(crate) struct ToolFailed {
    err: anyhow::Error,
    /// The tool, if it could pass on a tree in another place. It can see only some directories, or
    /// have no room, and gives the reason only in words. `--no-build` reads this for a tool that
    /// worked on the private tree: it then runs the whole pack again in the output directory. `run_grype`
    /// reads it to run grype again in the form for an old version.
    /// Never set it for the refusal of a gate, or for a time limit.
    pub(crate) retry: Option<String>,
}

impl std::fmt::Display for ToolFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.err.fmt(f)
    }
}

impl std::error::Error for ToolFailed {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.err.source()
    }
}

/// A tool that is not installed, so a caller can try it at another place.
#[derive(Debug)]
pub(crate) struct ToolMissing(pub(crate) String);

impl std::fmt::Display for ToolMissing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ToolMissing {}

/// Mark `err` as [`ToolFailed`], with its text and causes kept. An I/O error stays as it is: it
/// has its own reason, such as a tool that is not installed.
pub(crate) fn tool_failed(retry: Option<&str>, err: anyhow::Error) -> anyhow::Error {
    if err
        .chain()
        .any(<dyn std::error::Error>::is::<std::io::Error>)
    {
        return err;
    }
    let retry = retry.map(str::to_string);
    ToolFailed { err, retry }.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_tool_keeps_its_text_and_causes() {
        let marked = tool_failed(None, anyhow::anyhow!("inner").context("outer"));
        assert!(marked.is::<ToolFailed>());
        assert_eq!(format!("{marked:#}"), "outer: inner");
        let absent = std::io::Error::from(std::io::ErrorKind::NotFound);
        let absent = tool_failed(
            Some("strip"),
            anyhow::Error::from(absent).context("strip not found"),
        );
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
