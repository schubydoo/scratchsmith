//! What the `--format text` and `--format json` reports share: the traits, the list of JSON
//! Schemas and the re-exports. Each report is in its own submodule.

mod diff;
mod graph;
mod index;
mod lint;
mod pack;
mod size;
mod unpack;
mod verify;

pub use self::diff::{
    DiffFile, DiffList, DiffMode, DiffReport, DiffSpecial, EscapedPath, SpecialFile, SpecialKind,
};
pub use self::graph::{DepGraphReport, DepNode};
pub use self::index::{IndexManifest, IndexReport};
pub use self::lint::LintReport;
pub use self::pack::{DockerSbom, PackReport, Timings};
pub use self::size::{human_size, parse_size};
pub use self::unpack::{FileCapabilities, PrivilegedPath, UnpackReport};
pub use self::verify::{ProvenanceClaim, VerifyReport};

use serde::Serialize;

/// A report a subcommand prints with `--format text`; `--format json` serializes it.
pub trait TextReport {
    /// The `--format text` rendering. An impl must escape every untrusted name it shows:
    /// the caller prints the result as it is.
    fn to_text(&self) -> String;
}

// An untrusted value for a line of a text report, such as a library name out of the packed
// binary: a line break in one would forge a line of the report.
fn shown(text: &str) -> std::borrow::Cow<'_, str> {
    crate::display::escape_if_line_breaking(text)
}

/// `value` as the JSON of a report, or of the report file of a `post-pack` hook. A character that
/// breaks or reorders a line gets a `\u` escape, which reads back as the same text. JSON has one only
/// inside a string, but for the line breaks of the layout: inside a string, serde escapes those.
pub(crate) fn to_json(value: &impl Serialize) -> serde_json::Result<String> {
    use std::fmt::Write as _;
    let raw = serde_json::to_string_pretty(value)?;
    let mut json = String::with_capacity(raw.len());
    for c in raw.chars() {
        if c != '\n' && crate::display::breaks_a_line(c) {
            // Each is in the basic plane, so one escape of four digits holds it.
            let _ = write!(json, "\\u{:04x}", u32::from(c));
        } else {
            json.push(c);
        }
    }
    Ok(json)
}

/// A report that `cli::emit` may print. Only `json_reports!` implements it, so a report with no
/// schema golden does not compile there.
pub(crate) trait JsonReport: TextReport + Serialize {
    /// The golden of the report's JSON Schema, `tests/<GOLDEN>`. It has no default, so an impl
    /// written by hand without one does not compile either. Only `json_reports!` also registers it
    /// for the comparison.
    #[cfg_attr(not(test), allow(dead_code))]
    const GOLDEN: &'static str;
}

// Each `--format json` report and its `GOLDEN`.
macro_rules! json_reports {
    ($($report:ty => $golden:literal,)+) => {
        $(impl JsonReport for $report {
            const GOLDEN: &'static str = $golden;
        })+

        #[cfg(test)]
        fn report_schemas() -> Vec<(&'static str, serde_json::Value)> {
            vec![$((<$report>::GOLDEN, tests::schema::<$report>()),)+]
        }
    };
}

json_reports! {
    PackReport => "pack_report.schema.json",
    IndexReport => "index_report.schema.json",
    VerifyReport => "verify_report.schema.json",
    LintReport => "lint_report.schema.json",
    DepGraphReport => "graph_report.schema.json",
    DiffReport => "diff_report.schema.json",
    UnpackReport => "unpack_report.schema.json",
}

#[cfg(test)]
mod tests;
