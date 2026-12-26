//! The configuration files of syft and grype in the directory where `pack` runs. A project can hold
//! them, so the tools do not read them. The one value that still counts is `fail-on-severity` of
//! grype, because without it a gate of the user would be lost, and it can only make a pack fail.

use super::{Severity, Tool};
use crate::display::printable;
use anyhow::{bail, Result};
use clap::ValueEnum as _;
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::io::Read as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Component, Path, PathBuf};

const KEY: &str = "fail-on-severity";
// A configuration is small, and this one can come from someone else.
const SIZE_LIMIT: u64 = 1 << 20;

/// The value is in a form that is not read. No detail: an error of a parser quotes the file.
#[derive(Debug, PartialEq, Eq)]
pub struct Unread;

/// Whether the user named a configuration of `tool` in its variable. The tool then searches for no
/// other one. It drops an entry that is empty or holds only whitespace, also of Unicode.
pub(super) fn names_configuration(tool: &str) -> bool {
    let value = std::env::var_os(format!("{}_CONFIG", tool.to_ascii_uppercase()));
    let value = value.unwrap_or_default();
    let mut entries = value.to_string_lossy().into_owned();
    entries.retain(|c| c != ',' && !c.is_whitespace());
    !entries.is_empty()
}

// The configuration files in `dir`, the working directory, that `tool` read when it started there, in
// its order. With the other names that it looks for, it failed.
fn unread_configuration(tool: &str, dir: &Path) -> Vec<String> {
    if names_configuration(tool) {
        return Vec::new();
    }
    let real = |dir: PathBuf| std::fs::canonicalize(dir).ok();
    let home = std::env::home_dir().and_then(real);
    let at_home = home.is_some() && home == real(dir.to_path_buf());
    // In the home directory, the tools still find the first kind.
    let kinds = [
        (!at_home).then(|| format!(".{tool}")),
        Some(format!(".{tool}/config")),
    ];
    let names = kinds.into_iter().flatten().flat_map(|kind| {
        ["json", "toml", "yaml", "yml", "dotenv", "env"].map(|ext| format!("{kind}.{ext}"))
    });
    let there = |name: &String| std::fs::metadata(dir.join(name)).is_ok_and(|m| !m.is_dir());
    names.filter(there).collect()
}

/// Why `tool` must not start in `dir`, the working directory, if there is a reason: an entry there that
/// it could read as its configuration, or open in place of the tree that its argument `tree` names.
/// That takes in more than the warning does, because a wrong guess only moves the start.
pub(super) fn keeps_out(tool: &str, tree: &OsStr, dir: &Path) -> Option<String> {
    // A grype without `--from` also opens `dir:/tree` as a path, so in a directory `dir:`.
    let first = match Path::new(tree).components().next() {
        Some(Component::Normal(first)) => first,
        _ => OsStr::new(""),
    };
    let starts = |name: &OsStr, with: &[u8]| {
        let start = name.as_bytes().get(..with.len());
        start.is_some_and(|start| start.eq_ignore_ascii_case(with))
    };
    let counts = |name: &OsString| {
        let own = starts(name, b".syft") || starts(name, b".grype");
        own || name.eq_ignore_ascii_case(first)
    };
    let names = std::fs::read_dir(dir).and_then(|all| {
        let names = all.map(|entry| Ok(entry?.file_name()));
        names.collect::<std::io::Result<Vec<_>>>()
    });
    let Ok(names) = names else {
        return Some("it cannot be listed".into());
    };
    let found = names.into_iter().filter(counts).min();
    // Some file systems find a file by more spellings than the ones above.
    let found = found.or_else(|| Some(unread_configuration(tool, dir).into_iter().next()?.into()));
    found.map(|name| format!("it holds {}", printable(Path::new(&name))))
}

/// Refuses an entry of `dir`, the directory where grype starts, that has the whole argument `tree`
/// (`dir:/tree`) as its path. A grype without `--from` gets that argument. It opens it as a file before
/// it reads the `dir:`, so it takes a file there for an SBOM and never looks at the tree.
pub(super) fn refuse_in_place_of(tree: &OsStr, dir: &Path) -> Result<()> {
    // Of any type: grype follows a link, and a pipe blocks it.
    if std::fs::symlink_metadata(dir.join(tree)).is_err() {
        return Ok(());
    }
    bail!(
        "{} holds an entry named {}, which grype can read in place of the files of the image. \
         Rename dir: there, set TMPDIR to a writable directory with enough room, or run pack in \
         another directory",
        printable(&super::absolute(dir)),
        printable(Path::new(tree))
    );
}

/// Whether `dir`, the directory where `tool` ran, now holds an entry that it could read as its
/// configuration, or in place of `tree`, the whole argument of an old grype. It held none when the tool
/// started. Narrower than [`keeps_out`], because the tool can make other entries itself.
pub(super) fn came(tool: &str, tree: Option<&OsStr>, dir: &Path) -> bool {
    let replaced = tree.is_some_and(|tree| std::fs::symlink_metadata(dir.join(tree)).is_ok());
    replaced || !unread_configuration(tool, dir).is_empty()
}

/// A warning for each tool that runs and does not read a configuration in the working directory, or
/// does not start there for another reason, and the `fail-on-severity` of grype in it. That is an error
/// when a file names the key in a form that is not read, or cannot be read.
pub(crate) fn project_configuration(
    syft: bool,
    grype: bool,
) -> (Vec<String>, Result<Option<Severity>>) {
    let (mut warnings, mut gate) = (Vec::new(), Ok(None));
    let tools = [(syft, Tool::Syft), (grype, Tool::Grype)];
    for (_, tool) in tools.into_iter().filter(|(runs, _)| *runs) {
        let name = tool.name();
        let unread = unread_configuration(name, Path::new("."));
        let var = format!("{}_CONFIG", name.to_ascii_uppercase());
        let here = printable(&super::absolute(Path::new(".")));
        if unread.is_empty() {
            let named = names_configuration(name);
            let why = (!named).then(|| keeps_out(name, OsStr::new("dir:"), Path::new(".")));
            if let Some(why) = why.flatten() {
                warnings.push(format!(
                    "{name} does not start in {here}, because {why}. A relative path in your own \
                     configuration of {name}, such as one for a log, then does not start \
                     there, and a file written to it can be lost. Write an absolute path there, or \
                     name that configuration in {var}"
                ));
            }
            continue;
        }
        let set = format!("{var}={}", unread.join(","));
        let mut warning = format!(
            "{name} does not read {} in {here} unless you set {set}, and then it reads no other \
             configuration, such as one in your home directory",
            unread.join(",")
        );
        // grype lets the variable win, also an empty one.
        if matches!(tool, Tool::Grype) && std::env::var_os("GRYPE_FAIL_ON_SEVERITY").is_none() {
            gate = first_threshold(&unread, &set);
        }
        // The error names the file.
        if gate.is_err() {
            break;
        }
        if let Ok(Some(severity)) = gate {
            let value = severity.to_possible_value();
            let value = value.as_ref().map_or("", |value| value.get_name());
            let _ = write!(
                warning,
                ". Only its {KEY} still counts, as --scan-fail-on {value}"
            );
        }
        warnings.push(warning);
    }
    (warnings, gate)
}

// The value that grype took from `files`: it read them all, and the first one that sets it won.
fn first_threshold(files: &[String], set: &str) -> Result<Option<Severity>> {
    let mut first = None;
    for name in files {
        let Ok(found) = threshold_in(Path::new(name)) else {
            bail!(
                "cannot read {KEY} in {}, the one value of this file that pack applies. Write it \
                 once, as a key at the top level on a line of its own, with negligible, low, \
                 medium, high or critical. Or let grype read the file: set {set}",
                printable(&super::absolute(Path::new(name)))
            );
        };
        first = first.or(found);
    }
    Ok(first)
}

fn threshold_in(path: &Path) -> Result<Option<Severity>, Unread> {
    let kind = path.extension().and_then(|ext| ext.to_str());
    let Some(kind @ ("json" | "toml" | "yaml" | "yml")) = kind else {
        // The key cannot be set there: a name has no `-`.
        return Ok(None);
    };
    // A pipe at the path must not block the open.
    let flags = libc::O_NONBLOCK | libc::O_NOCTTY;
    let file = std::fs::File::options()
        .read(true)
        .custom_flags(flags)
        .open(path)
        .map_err(|_| Unread)?;
    let meta = file.metadata().map_err(|_| Unread)?;
    // The usual way to hide the file of a project, as with a mount over it.
    if meta.file_type().is_char_device() && meta.rdev() == rustix::fs::makedev(1, 3) {
        return Ok(None);
    }
    if !meta.is_file() {
        return Err(Unread);
    }
    let mut text = String::new();
    let read = file.take(SIZE_LIMIT + 1).read_to_string(&mut text);
    if read.map_err(|_| Unread)? as u64 > SIZE_LIMIT {
        return Err(Unread);
    }
    project_threshold(kind, &text)
}

/// The `fail-on-severity` in `text`, a grype configuration of a project whose name ends in `kind`:
/// `json`, `toml`, or else YAML. The text is untrusted. Public for the `grype_config` fuzz target.
///
/// # Errors
///
/// Fails when `text` has the key in a form that is not read, or is no JSON or TOML of that `kind`.
pub fn project_threshold(kind: &str, text: &str) -> Result<Option<Severity>, Unread> {
    match kind {
        "json" => json_threshold(text),
        "toml" => toml_threshold(text),
        _ => yaml_threshold(text),
    }
}

fn severity(value: &str) -> Result<Option<Severity>, Unread> {
    if value.is_empty() {
        return Ok(None);
    }
    Severity::from_str(value, true)
        .map(Some)
        .map_err(|_| Unread)
}

fn json_threshold(text: &str) -> Result<Option<Severity>, Unread> {
    use serde_json::{Map, Value};
    let top: Map<String, Value> = serde_json::from_str(text).map_err(|_| Unread)?;
    match only_value(top)? {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => severity(&value),
        Some(_) => Err(Unread),
    }
}

fn toml_threshold(text: &str) -> Result<Option<Severity>, Unread> {
    let top: toml::Table = toml::from_str(text).map_err(|_| Unread)?;
    match only_value(top)? {
        None => Ok(None),
        Some(toml::Value::String(value)) => severity(&value),
        Some(_) => Err(Unread),
    }
}

// `text` in lower case, as grype compares a key: a long s is an s too.
fn folded(text: &str) -> String {
    text.replace('\u{17f}', "s").to_ascii_lowercase()
}

// The value of the key, which grype reads in any case.
fn only_value<V>(top: impl IntoIterator<Item = (String, V)>) -> Result<Option<V>, Unread> {
    let mut values = top.into_iter().filter(|(key, _)| folded(key) == KEY);
    let first = values.next();
    if values.next().is_some() {
        return Err(Unread);
    }
    Ok(first.map(|(_, value)| value))
}

// No YAML parser: one plain form of the key is read, and each other form that spells the key out is
// refused. A key written with escapes is not seen. A line of a longer string in quotes that looks like
// the key counts, although grype reads it as text, so that is only stricter.
fn yaml_threshold(text: &str) -> Result<Option<Severity>, Unread> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let holds_more = |line: &&str| !matches!(line.trim_start().chars().next(), None | Some('#'));
    let names = |line: &str| folded(line).matches(KEY).count();
    // Each of these ends a line for grype too, but not for `lines`.
    let breaks = ['\r', '\u{85}', '\u{2028}', '\u{2029}'];
    if names(text) > 0 && text.replace("\r\n", "\n").contains(breaks) {
        return Err(Unread);
    }
    let is_mark = |line: &str, mark: &str| {
        let rest = line.strip_prefix(mark);
        rest.is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '\t']))
    };
    let lines = text.lines().filter(holds_more);
    let mut lines = lines.skip_while(|line| line.starts_with('%')).peekable();
    // The start of the first document, which can hold its content.
    let start = lines.next_if(|line| is_mark(line, "---"));
    if start.is_some_and(|line| names(line) > 0) {
        return Err(Unread);
    }
    // grype reads no other document.
    let first = lines.take_while(|line| !is_mark(line, "---") && !is_mark(line, "..."));
    let lines: Vec<&str> = first.collect();
    let indent = |line: &str| line.len() - line.trim_start_matches(' ').len();
    let top = lines.first().map_or(0, |line| indent(line));
    let Some(at) = lines.iter().position(|line| names(line) > 0) else {
        return Ok(None);
    };
    // More of the value: deeper, or a list.
    let goes_on = |next: &&str| {
        let deep = indent(next) > top || next.starts_with('\t');
        deep || next.trim_start().starts_with('-')
    };
    if lines.iter().map(|line| names(line)).sum::<usize>() > 1
        || indent(lines[at]) != top
        || lines.get(at + 1).is_some_and(goes_on)
    {
        return Err(Unread);
    }
    severity(yaml_value(&lines[at][top..]).ok_or(Unread)?)
}

// The value in the line `key: value`, empty for a null. The key and the value can be in quotes, and
// a comment can follow.
fn yaml_value(line: &str) -> Option<&str> {
    let quote = line.chars().next().filter(|c| ['"', '\''].contains(c));
    let line = quote.map_or(line, |_| &line[1..]);
    let (key, rest) = line.split_at_checked(KEY.len())?;
    let rest = quote.map_or(Some(rest), |quote| rest.strip_prefix(quote))?;
    let rest = rest.trim_start_matches([' ', '\t']).strip_prefix(':')?;
    if !key.eq_ignore_ascii_case(KEY) || !(rest.is_empty() || rest.starts_with([' ', '\t'])) {
        return None;
    }
    let value = rest.trim_matches([' ', '\t']);
    // A `#` starts a comment only after a space.
    let comment = [" #", "\t#"].iter().filter_map(|c| rest.find(c)).min();
    let plain = comment.map_or(rest, |at| &rest[..at]);
    let plain = plain.trim_matches([' ', '\t']);
    if let Some(quote) = value.chars().next().filter(|c| ['"', '\''].contains(c)) {
        let (value, after) = value[1..].split_once(quote)?;
        let comment = after.trim_start_matches([' ', '\t']);
        let ends = after.is_empty() || (comment.starts_with('#') && comment.len() < after.len());
        return ends.then_some(value);
    }
    Some(match plain {
        "~" | "null" | "Null" | "NULL" => "",
        value => value,
    })
}

#[cfg(test)]
// As in the parent module: the fixtures of a test need no owner-only directory.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    const HIGH: Result<Option<Severity>, Unread> = Ok(Some(Severity::High));
    const NOT_SET: Result<Option<Severity>, Unread> = Ok(None);

    // Each value here is what grype 0.122.1 reads, unless a comment says otherwise or pack refuses the
    // form.
    #[test]
    fn a_plain_yaml_value_is_read_and_each_other_form_is_refused() {
        for (text, want) in [
            ("fail-on-severity: high\n", HIGH),
            ("FAIL-ON-Severity: HIGH", HIGH),
            ("\u{feff}fail-on-severity: high\n", HIGH),
            ("only-fixed: true\r\nfail-on-severity: high\r\n", HIGH),
            ("\"fail-on-severity\": \"high\" # why\n", HIGH),
            ("'fail-on-severity' :\t'high'\t# why\n", HIGH),
            (
                "# fail-on-severity: low\nfail-on-severity: high   # why\n",
                HIGH,
            ),
            ("---\n  only-fixed: true\n  fail-on-severity: high\n", HIGH),
            (
                "ignore:\n  - vulnerability: x\nfail-on-severity: high\ndb:\n  a: b\n",
                HIGH,
            ),
            ("fail-on-severity: high\n---\nonly-fixed: true\n", HIGH),
            ("%YAML 1.1\n--- # why\nfail-on-severity: high\n", HIGH),
            (
                "fail-on-severity: high\n...\n---\nfail-on-severity: low\n",
                HIGH,
            ),
            ("...x: 1\nfail-on-severity: high\n", HIGH),
            ("only-fixed: true\n---\nfail-on-severity: high\n", NOT_SET),
            ("only-fixed: true\n...\nfail-on-severity: high\n", NOT_SET),
            ("---\n---\nfail-on-severity: high\n", NOT_SET),
            // Text in quotes for grype, which reads no gate.
            ("x: \"\nfail-on-severity: high\n\"\n", HIGH),
            // grype reads high.
            ("\"fail\\x2don-severity\": high\n", NOT_SET),
            ("\"C:\\\\x\": 1\n", NOT_SET),
            ("--- {fail-on-severity: high}\n", Err(Unread)),
            ("fail-on-\u{17f}everity: high\n", Err(Unread)),
            ("", NOT_SET),
            ("only-fixed: true\nfail-on: high\n", NOT_SET),
            (
                "# fail-on-severity: high\n  # fail-on-severity: low\n",
                NOT_SET,
            ),
            ("fail-on-severity: ''\n", NOT_SET),
            ("fail-on-severity: \"\" # none\n", NOT_SET),
            ("fail-on-severity: ~\nonly-fixed: true\n", NOT_SET),
            ("fail-on-severity: null\n", NOT_SET),
            ("fail-on-severity:\nonly-fixed: true\n", NOT_SET),
            ("fail-on-severity: # none\n", NOT_SET),
            ("{fail-on-severity: high}\n", Err(Unread)),
            ("fail-on-severity:\n  high\n", Err(Unread)),
            ("fail-on-severity:\n\n  # why\n  high\n", Err(Unread)),
            ("fail-on-severity:\n- high\n", Err(Unread)),
            ("fail-on-severity: high\n  low\n", Err(Unread)),
            ("fail-on-severity: |\n  high\n", Err(Unread)),
            ("x: &a\n  fail-on-severity: high\n<<: *a\n", Err(Unread)),
            ("x: &a high\nfail-on-severity: *a\n", Err(Unread)),
            ("fail-on-severity: !!str high\n", Err(Unread)),
            ("? fail-on-severity\n: high\n", Err(Unread)),
            (
                "fail-on-severity: high\nFail-On-Severity: low\n",
                Err(Unread),
            ),
            ("# why\rfail-on-severity: low\r", Err(Unread)),
            ("# why\u{85}fail-on-severity: low\n", Err(Unread)),
            ("# why\u{2028}fail-on-severity: low\n", Err(Unread)),
            ("# why\u{2029}fail-on-severity: low\n", Err(Unread)),
            (
                "# a\r# b\u{85}# c\u{2028}# d\u{2029}only-fixed: true\n",
                NOT_SET,
            ),
            ("fail-on-severity: nope\n", Err(Unread)),
            ("fail-on-severity: ' high '\n", Err(Unread)),
            ("fail-on-severity: 'high'x\n", Err(Unread)),
            ("fail-on-severity: 'high'#x\n", Err(Unread)),
            ("fail-on-severity: 'high\n", Err(Unread)),
            ("fail-on-severity: high#x\n", Err(Unread)),
            ("fail-on-severity:high\n", Err(Unread)),
            ("\"fail-on-severity: high\n", Err(Unread)),
            ("fail-on-severity-x: high\n", Err(Unread)),
        ] {
            assert_eq!(yaml_threshold(text), want, "{text:?}");
        }
    }

    #[test]
    fn only_an_entry_that_a_tool_could_open_keeps_it_out() {
        let tree = OsStr::new("dir:/tmp/rootfs");
        let out = |dir: &Path| keeps_out("syft", tree, dir);
        for (name, counts) in [
            (".syft.yaml", true),
            (".SYFT.Toml", true),
            (".Grype.json", true),
            (".grype-old", true),
            (".syft/", true),
            (".grype/", true),
            ("dir:", true),
            ("DIR:/", true),
            (".tool-versions", false),
            (".config/", false),
            ("syft.yaml", false),
            ("a.grype.yaml", false),
            ("dir", false),
            ("dir:x", false),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let bare = name.trim_end_matches('/');
            let at = tmp.path().join(bare);
            if bare == name {
                // Of any type, so also a link that leads nowhere.
                std::os::unix::fs::symlink("nowhere", at).unwrap();
            } else {
                std::fs::create_dir(at).unwrap();
            }
            let want = counts.then(|| format!("it holds {bare}"));
            assert_eq!(out(tmp.path()), want, "{name}");
        }
        let missing = Path::new("/no/such/directory");
        assert_eq!(out(missing).unwrap(), "it cannot be listed");
    }

    #[test]
    fn json_and_toml_count_only_the_top_level_key() {
        for (text, want) in [
            (r#"{"Fail-On-Severity": "HIGH"}"#, HIGH),
            (
                r#"{"db": {"fail-on-severity": "low"}, "fail-on-severity": "high"}"#,
                HIGH,
            ),
            (r#"{"db": {"fail-on-severity": "low"}}"#, NOT_SET),
            ("{\"fail-on-\u{17f}everity\": \"high\"}", HIGH),
            (r#"{"fail-on-severity": null}"#, NOT_SET),
            (r#"{"fail-on-severity": ""}"#, NOT_SET),
            (
                r#"{"fail-on-severity": "high", "Fail-On-Severity": "low"}"#,
                Err(Unread),
            ),
            (r#"{"fail-on-severity": ["high"]}"#, Err(Unread)),
            (r#"{"fail-on-severity": "nope"}"#, Err(Unread)),
            ("[]", Err(Unread)),
            ("", Err(Unread)),
        ] {
            assert_eq!(json_threshold(text), want, "{text}");
        }
        for (text, want) in [
            (
                "FAIL-on-severity = 'High'\n[db]\nfail-on-severity = 'low'\n",
                HIGH,
            ),
            ("[db]\nfail-on-severity = 'low'\n", NOT_SET),
            ("fail-on-severity = ''\n", NOT_SET),
            ("fail-on-severity = true\n", Err(Unread)),
            ("fail-on-severity\n", Err(Unread)),
        ] {
            assert_eq!(toml_threshold(text), want, "{text}");
        }
    }

    #[test]
    fn only_a_small_regular_file_is_read() {
        let tmp = tempfile::tempdir().unwrap();
        let at = |name: &str| tmp.path().join(name);
        let text = "fail-on-severity: high\n#";
        std::fs::write(at("a.yaml"), text).unwrap();
        std::os::unix::fs::symlink("a.yaml", at("link.yml")).unwrap();
        std::os::unix::fs::symlink("/dev/null", at("null.yaml")).unwrap();
        std::os::unix::fs::symlink("/dev/zero", at("zero.yaml")).unwrap();
        std::fs::write(at("a.env"), "fail-on-severity=high").unwrap();
        let limit = usize::try_from(SIZE_LIMIT).unwrap();
        let padded = |len: usize| text.to_owned() + &"#".repeat(len - text.len());
        std::fs::write(at("full.yaml"), padded(limit)).unwrap();
        std::fs::write(at("large.yaml"), padded(limit + 1)).unwrap();
        std::fs::write(at("latin.yaml"), b"# \xe9\nfail-on-severity: high\n").unwrap();
        let made = std::process::Command::new("mkfifo")
            .arg(at("pipe.yaml"))
            .status();
        assert!(made.unwrap().success());
        for (name, want) in [
            ("a.yaml", HIGH),
            ("link.yml", HIGH),
            ("full.yaml", HIGH),
            ("a.env", NOT_SET),
            ("null.yaml", NOT_SET),
            ("zero.yaml", Err(Unread)),
            ("large.yaml", Err(Unread)),
            ("latin.yaml", Err(Unread)),
            ("pipe.yaml", Err(Unread)),
            ("missing.yaml", Err(Unread)),
        ] {
            assert_eq!(threshold_in(&at(name)), want, "{name}");
        }
    }
}
