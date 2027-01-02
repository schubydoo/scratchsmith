//! Escaping for untrusted names in scratchsmith's output. A security-relevant defense: a file
//! name, soname, interpreter or registry string can hold a newline, a terminal escape or a bidi
//! control, and printed raw it could forge a line of scratchsmith's own output. `clippy.toml` bans
//! `str::escape_debug` and `char::escape_debug` everywhere but `escape_for_display` (test modules,
//! integration tests and fuzz targets are exempt). No enabled lint catches `{:?}` formatting, which
//! has an escape of its own, so quote untrusted text with `quoted` and never with `{:?}`.
//! `unpack`'s `shown` keeps its own bounded, quoted scheme, and `diff::report_path` its own for
//! non-UTF-8 names.

use std::path::Path;

/// A path for a warning or an error, made safe to print as `escape_for_display` makes a
/// string: a file name can hold anything but `/` and NUL, and a raw newline or terminal escape
/// would let it forge a line of scratchsmith's own output. A name that is not UTF-8 shows
/// U+FFFD for each invalid sequence.
///
/// A path in the root of `--sysroot-image` shows as its path in the image, with the image: the
/// temporary directory of the root is gone after the run.
#[must_use]
pub fn printable(path: &Path) -> String {
    let [shown] = printable_all([path]);
    shown
}

/// [`printable`] for the paths of one message, which names the image only once.
pub(crate) fn printable_all<const N: usize>(paths: [&Path; N]) -> [String; N] {
    let mut named = false;
    paths.map(|path| {
        let Some((inside, image)) = crate::resolver::path_in_image(path) else {
            return escape_for_display(&path.to_string_lossy());
        };
        let image = if std::mem::replace(&mut named, true) {
            "that image".to_owned()
        } else {
            image
        };
        if inside == Path::new("/") {
            return image;
        }
        format!(
            "{} in {image}",
            escape_for_display(&inside.to_string_lossy())
        )
    })
}

/// A string from the packed binary, an image's file names, or a registry, made safe to print:
/// control characters are escaped, so it cannot break or forge a line. Most warnings and errors
/// escape this way on every call. A report line, and an error that quotes a value as it was
/// typed, uses `escape_if_line_breaking`, which leaves an honest name as it is.
#[allow(clippy::disallowed_methods)] // the one sanctioned escape_debug call
#[must_use]
pub fn escape_for_display(text: &str) -> String {
    // Each character on its own: `str::escape_debug` of the MSRV (1.96) keeps a combining mark
    // raw after another character, where the pinned toolchain and `{:?}` escape it.
    text.chars().flat_map(char::escape_debug).collect()
}

/// Untrusted text in double quotes, for a message that shows where the text ends. It reads as
/// `{:?}` does, but goes through `escape_for_display`, so a fix there reaches it. A `'` needs
/// no escape inside double quotes.
pub(crate) fn quoted(text: &str) -> String {
    // Each `'` comes out of `escape_for_display` behind a backslash of its own.
    format!("\"{}\"", escape_for_display(text).replace("\\'", "'"))
}

/// `quoted` for one character, in single quotes, where a `"` needs no escape.
pub(crate) fn quoted_char(c: char) -> String {
    let text = escape_for_display(c.encode_utf8(&mut [0; 4]));
    format!("'{}'", text.replace("\\\"", "\""))
}

/// `quoted` for a list, such as an argv: `["sh", "-c"]`.
pub(crate) fn quoted_list<T: AsRef<str>>(items: impl IntoIterator<Item = T>) -> String {
    let items: Vec<String> = items.into_iter().map(|i| quoted(i.as_ref())).collect();
    format!("[{}]", items.join(", "))
}

/// True for a character that breaks or reorders a printed line: the set
/// `escape_if_line_breaking` escapes. Public so the tests and fuzz targets share one copy.
#[must_use]
pub fn breaks_a_line(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{2028}' | '\u{2029}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )
}

/// An untrusted name for a report line, or a typed value for an error: as it is, unless it
/// holds a character that breaks or reorders a line, and then `escape_for_display` whole. So an
/// honest name with a quote, a backslash or a non-ASCII space reads exactly as it is.
///
/// The set: the Cc controls (C0, DEL, C1: newline, CR, ESC, CSI), the line and paragraph
/// separators, and the bidi embeddings, overrides and isolates, which reorder the rest of
/// the line. LRM/RLM are left out: each acts as one invisible strong letter, no more than
/// a Latin or Hebrew letter an honest name prints raw.
pub(crate) fn escape_if_line_breaking(text: &str) -> std::borrow::Cow<'_, str> {
    if text.chars().any(breaks_a_line) {
        escape_for_display(text).into()
    } else {
        text.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_line_breaking_character_gets_a_name_escaped() {
        // Each one alone escapes the whole name, and what comes out holds none of them.
        for c in [
            '\0', '\t', '\n', '\r', '\x1b', '\x7f', '\u{85}', '\u{9b}', '\u{2028}', '\u{2029}',
            '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}', '\u{202e}', '\u{2066}', '\u{2067}',
            '\u{2068}', '\u{2069}',
        ] {
            let name = format!("a'{c}b");
            let shown = escape_if_line_breaking(&name);
            assert_eq!(shown, escape_for_display(&name), "{name:?}");
            assert!(!shown.contains(c), "{shown:?}");
            // The escaped text is printable, so it reads as itself from here on.
            assert_eq!(escape_if_line_breaking(&shown), shown);
        }
        // Anything else is left as it is, even what `escape_debug` would rewrite.
        for name in [
            "O'Reilly",
            "quote\"d",
            "back\\slash",
            "no\u{a0}break",
            "zero\u{200b}width",
            "\u{301}mark",
            "\u{5e9}\u{200f}\u{200e}",
            "na\u{ef}ve",
        ] {
            assert_eq!(escape_if_line_breaking(name), name);
        }
    }

    #[test]
    fn quoted_text_escapes_what_the_quotes_and_the_line_need() {
        for (text, shown) in [
            ("app:1.0", r#""app:1.0""#),
            ("", r#""""#),
            ("it's", r#""it's""#),
            ("a\"b", r#""a\"b""#),
            ("a\\'b", r#""a\\'b""#),
            ("a\nb\x1b[2J\u{202e}", r#""a\nb\u{1b}[2J\u{202e}""#),
            // A combining mark after a base character: only the MSRV's `str::escape_debug`
            // keeps it raw.
            ("e\u{301}", r#""e\u{301}""#),
        ] {
            assert_eq!(quoted(text), shown);
        }
        for (c, shown) in [
            ('$', "'$'"),
            ('"', "'\"'"),
            ('\'', r"'\''"),
            ('\\', r"'\\'"),
            ('\n', r"'\n'"),
        ] {
            assert_eq!(quoted_char(c), shown);
        }
        assert_eq!(quoted_list(["sh", "a\nb"]), r#"["sh", "a\nb"]"#);
        assert_eq!(quoted_list([""; 0]), "[]");
    }
}
