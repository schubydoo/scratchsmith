//! The `lint` report: the hardening checks and the `--fail-on` gates.

use super::TextReport;
use serde::Serialize;

/// The `lint --format json` report. Its fields are a v2 contract, like `PackReport`.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct LintReport {
    /// The binary's path as given on the command line (lossy UTF-8).
    pub binary: String,
    pub hardening: crate::lint::Hardening,
    /// The `--fail-on` gates asked for, in their flag spelling, each once, in the order given.
    pub fail_on: Vec<String>,
    /// The gates in `fail_on` this binary fails, same spelling and order. Empty on a pass.
    pub violations: Vec<String>,
    /// The C library the binary loads through: `glibc`, `musl`, or `None` with no `PT_INTERP`.
    pub libc: Option<crate::resolver::Libc>,
    /// Whether `hardening.fortify` was read from the binary. `false` for musl, whose
    /// fortify-headers leave no symbol, so `fortify` is `false` there whatever the build did.
    pub fortify_detectable: bool,
}

impl TextReport for LintReport {
    /// Human-readable rendering (the `--format text` output): one row per check.
    fn to_text(&self) -> String {
        crate::lint::text(&self.hardening, self.fortify_detectable)
    }
}

#[cfg(test)]
mod tests;
