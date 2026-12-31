//! The check that cosign can read an identity pattern, and matches what the pattern says. cosign has
//! Go's `regexp`, and reads the pattern only after the download, which is too late for a usage error.
//!
//! Go before 1.26 can also match something else than a valid pattern says. It takes a common first
//! character out of the branches of an alternation, and does not look if only one of them ignores
//! case. So `(?i:b)c|B` and `[Bb]c|B` match `b`.

use regex_syntax::ast::parse::Parser;
use regex_syntax::ast::{
    AssertionKind, Ast, ClassBracketed, ClassSet, ClassSetItem, Flag, FlagsItemKind, GroupKind,
    HexLiteralKind, Literal, LiteralKind, RepetitionKind, RepetitionRange, Span,
};
use serde::Deserialize;

/// Go allows a repeat of up to 1000, which is also the limit for the product of nested repeats.
const MAX_REPEAT: u32 = 1000;
/// Go refuses a pattern whose compiled form is too large. With the limit on repeats, one of this
/// many bytes stays below that.
const MAX_LENGTH: usize = 1000;

/// Check that Go takes `pattern`, which starts with `^`, and that it splits the pattern into the same
/// parts as the Rust parser here. `Some` is a part that Go before 1.26 can misread by its fault with
/// alternations, and nothing else is wrong then: see [`reads_alternations`]. The classes can still
/// differ from Rust's: Go's `\d`, `\s`, `\w` and `\b` know only ASCII, and its `\s` has no
/// vertical tab. This refuses what it is not sure of, so a few good patterns too, such as one with
/// `\Q`, `\pL`, `(?P<name>a)` or `(?i:a)`. The error is the reason to show, not escaped.
pub(super) fn check(pattern: &str) -> Result<Option<&str>, String> {
    if pattern.len() > MAX_LENGTH {
        return Err(format!("it is longer than {MAX_LENGTH} bytes"));
    }
    let ast = Parser::new()
        .parse(pattern)
        .map_err(|e| e.kind().to_string())?;
    let flags = pattern.strip_prefix("^(?").unwrap_or_default();
    let mut set = flags.chars().take_while(char::is_ascii_alphabetic);
    let ignores_case = set.any(|flag| flag == 'i');
    let walk = |any_case| Walker { pattern, any_case }.walk(&ast, MAX_REPEAT, false);
    let Err(first) = walk(ignores_case) else {
        return Ok(None);
    };
    match walk(true) {
        Ok(()) => Ok(Some(text(pattern, &first))),
        Err(span) => Err(format!(
            "cosign may refuse {} there, or match something else with it",
            text(pattern, &span)
        )),
    }
}

/// The Go version in the output of `cosign version --json`.
pub(super) fn go_version(json: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    struct Version {
        #[serde(rename = "goVersion")]
        go: String,
    }
    let version: Version = serde_json::from_slice(json).ok()?;
    // A real one is short, and a message quotes it.
    Some(version.go).filter(|go| !go.is_empty() && go.len() <= 100)
}

/// Whether `go` is a release of Go without the fault with alternations: 1.26.0 or later. A
/// development version or a release candidate can be older than the fix, and has no third number.
pub(super) fn reads_alternations(go: &str) -> bool {
    // Some builds add to it, as in `go1.26.1 X:nodwarf5`.
    let release = go.split(' ').next().and_then(|go| go.strip_prefix("go"));
    let numbers: Option<Vec<u32>> = release.and_then(|release| {
        let number = |part: &str| {
            let digits = part.bytes().all(|b| b.is_ascii_digit());
            digits.then(|| part.parse().ok()).flatten()
        };
        release.split('.').map(number).collect()
    });
    matches!(numbers.as_deref(), Some([major, minor, _]) if (*major, *minor) >= (1, 26))
}

fn text<'p>(pattern: &'p str, span: &Span) -> &'p str {
    &pattern[span.start.offset..span.end.offset]
}

struct Walker<'p> {
    pattern: &'p str,
    /// Take one letter in both cases in an alternation: the whole pattern ignores case (`^(?i)`), or
    /// Go has no fault with it.
    any_case: bool,
}

impl Walker<'_> {
    // The error is the first part that is refused. `repeats` is what the repeats around `ast` leave
    // of `MAX_REPEAT`, and `in_branch` is whether an alternation is around it. The parser limits the
    // depth.
    fn walk(&self, ast: &Ast, repeats: u32, in_branch: bool) -> Result<(), Span> {
        if in_branch && !self.any_case && is_one_letter_in_both_cases(ast) {
            return Err(*ast.span());
        }
        let known = match ast {
            Ast::Empty(_) | Ast::Dot(_) | Ast::ClassPerl(_) => true,
            // Only directly after the first `^`, so they hold for each character of the pattern,
            // also in the group of `anchor_whole`.
            Ast::Flags(set) => set.span.start.offset == 1 && known_flags(&set.flags.items),
            Ast::Literal(literal) => known_literal(literal),
            // `\<` and `\b{start}` are not in Go: the first is a plain `<` there.
            Ast::Assertion(assertion) => matches!(
                assertion.kind,
                AssertionKind::StartLine
                    | AssertionKind::EndLine
                    | AssertionKind::StartText
                    | AssertionKind::EndText
                    | AssertionKind::WordBoundary
                    | AssertionKind::NotWordBoundary
            ),
            // Go knows fewer names, and which ones depends on its version.
            Ast::ClassUnicode(_) => false,
            Ast::ClassBracketed(class) => return bracketed(self.pattern, class),
            Ast::Repetition(repeat) => {
                // Go refuses `a**`.
                let twice = matches!(*repeat.ast, Ast::Repetition(_));
                let op = text(self.pattern, &repeat.op.span);
                match repeats_left(&repeat.op.kind, op, repeats) {
                    Some(left) if !twice => return self.walk(&repeat.ast, left, in_branch),
                    _ => return Err(repeat.op.span),
                }
            }
            Ast::Group(group) => {
                let known = match &group.kind {
                    GroupKind::CaptureIndex(_) => true,
                    // Go takes fewer names, and `(?<` only from Go 1.22 on.
                    GroupKind::CaptureName { .. } => false,
                    GroupKind::NonCapturing(flags) => flags.items.is_empty(),
                };
                if known {
                    return self.walk(&group.ast, repeats, in_branch);
                }
                false
            }
            Ast::Alternation(any) => return self.walk_all(&any.asts, repeats, true),
            Ast::Concat(all) => return self.walk_all(&all.asts, repeats, in_branch),
        };
        known.then_some(()).ok_or(*ast.span())
    }

    fn walk_all(&self, asts: &[Ast], repeats: u32, in_branch: bool) -> Result<(), Span> {
        asts.iter()
            .try_for_each(|ast| self.walk(ast, repeats, in_branch))
    }
}

// Go turns `[Bb]` and `(?:B|b)` into a `B` that ignores case. This is also true for some classes that
// only might come to that.
fn is_one_letter_in_both_cases(ast: &Ast) -> bool {
    if let Ast::ClassBracketed(class) = ast {
        if class.negated {
            return leaves_little(&class.kind);
        }
    }
    let Some(mut chars) = few_chars(ast) else {
        return false;
    };
    chars.sort_unstable();
    chars.dedup();
    matches!(chars[..], [a, b] if a.eq_ignore_ascii_case(&b) || !b.is_ascii())
}

// The characters of `ast`, if it is one character out of a few.
fn few_chars(ast: &Ast) -> Option<Vec<char>> {
    match ast {
        Ast::Literal(literal) => Some(vec![literal.c]),
        Ast::Group(group) => few_chars(&group.ast),
        Ast::Alternation(any) => any
            .asts
            .iter()
            .map(few_chars)
            .collect::<Option<Vec<_>>>()
            .map(|chars| chars.concat()),
        Ast::ClassBracketed(class) if !class.negated => items(&class.kind)?
            .iter()
            .map(|item| match item {
                ClassSetItem::Literal(literal) => Some(vec![literal.c]),
                ClassSetItem::Range(range) => {
                    let (start, end) = (range.start.c, range.end.c);
                    (u32::from(end) - u32::from(start) < 2).then(|| vec![start, end])
                }
                _ => None,
            })
            .collect::<Option<Vec<_>>>()
            .map(|chars| chars.concat()),
        _ => None,
    }
}

// Whether a negated class of these can match only a few characters: not `[^/]` or `[^\s]`.
fn leaves_little(class: &ClassSet) -> bool {
    items(class).is_none_or(|items| {
        items.iter().any(|item| match item {
            ClassSetItem::Range(range) => range.end.c == char::MAX,
            ClassSetItem::Perl(perl) => perl.negated,
            ClassSetItem::Ascii(ascii) => ascii.negated,
            _ => false,
        })
    })
}

fn items(class: &ClassSet) -> Option<&[ClassSetItem]> {
    match class {
        ClassSet::Item(ClassSetItem::Union(union)) => Some(&union.items),
        ClassSet::Item(item) => Some(std::slice::from_ref(item)),
        ClassSet::BinaryOp(_) => None,
    }
}

// What `op` leaves of `repeats`, or `None` if Go does not take it.
fn repeats_left(kind: &RepetitionKind, op: &str, repeats: u32) -> Option<u32> {
    let RepetitionKind::Range(range) = kind else {
        return Some(repeats);
    };
    let (written, most) = match range {
        RepetitionRange::Exactly(n) => (format!("{{{n}}}"), *n),
        RepetitionRange::AtLeast(n) => (format!("{{{n},}}"), *n),
        RepetitionRange::Bounded(n, m) => (format!("{{{n},{m}}}"), *m),
    };
    // Go reads `{ 2}` and `{02}` as plain text.
    let same = op.strip_suffix('?').unwrap_or(op) == written;
    (same && most <= repeats).then(|| repeats / most.max(1))
}

fn known_flags(items: &[regex_syntax::ast::FlagsItem]) -> bool {
    items.iter().all(|item| {
        matches!(
            item.kind,
            FlagsItemKind::Negation
                | FlagsItemKind::Flag(
                    Flag::CaseInsensitive
                        | Flag::MultiLine
                        | Flag::DotMatchesNewLine
                        | Flag::SwapGreed
                )
        )
    })
}

// All but `\u` and `\U`.
fn known_literal(literal: &Literal) -> bool {
    match &literal.kind {
        LiteralKind::HexFixed(kind) | LiteralKind::HexBrace(kind) => *kind == HexLiteralKind::X,
        LiteralKind::Verbatim
        | LiteralKind::Meta
        | LiteralKind::Superfluous
        | LiteralKind::Special(_) => true,
        LiteralKind::Octal => false,
    }
}

fn bracketed(pattern: &str, class: &ClassBracketed) -> Result<(), Span> {
    // Go reads a range at the start of `[--a]` and `[]-a]`, and Rust reads single characters.
    let inside = &text(pattern, &class.span)[1..];
    let inside = inside.strip_prefix('^').unwrap_or(inside);
    if inside.starts_with("--") || inside.starts_with("]-") {
        return Err(class.span);
    }
    match &class.kind {
        ClassSet::Item(item) => class_item(item),
        ClassSet::BinaryOp(_) => Err(class.span),
    }
}

fn class_item(item: &ClassSetItem) -> Result<(), Span> {
    let known = match item {
        ClassSetItem::Empty(_) | ClassSetItem::Ascii(_) | ClassSetItem::Perl(_) => true,
        ClassSetItem::Literal(literal) => known_literal(literal),
        ClassSetItem::Range(range) => known_literal(&range.start) && known_literal(&range.end),
        // A class in a class: the inner `[` is a plain character in Go.
        ClassSetItem::Unicode(_) | ClassSetItem::Bracketed(_) => false,
        ClassSetItem::Union(union) => return union.items.iter().try_for_each(class_item),
    };
    known.then_some(()).ok_or(*item.span())
}
