//! The usage-error type: a refusal of the command line that `main` exits 2 for. A leaf module,
//! so the core modules can raise it without depending on `cli`.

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

#[cfg(test)]
mod tests {
    use super::*;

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
