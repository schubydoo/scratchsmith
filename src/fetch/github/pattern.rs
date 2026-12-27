//! The check that cosign will be able to read an identity pattern. cosign has Go's `regexp`, and
//! reads the pattern only after the download, which is too late for a usage error.

use regex_syntax::ast::parse::Parser;
use regex_syntax::ast::{
    AssertionKind, Ast, ClassBracketed, ClassSet, ClassSetItem, Flag, FlagsItemKind, GroupKind,
    HexLiteralKind, Literal, LiteralKind, RepetitionKind, RepetitionRange, Span,
};

/// Go allows a repeat of up to 1000, which is also the limit for the product of nested repeats.
const MAX_REPEAT: u32 = 1000;
/// Go refuses a pattern whose compiled form is too large. With the limit on repeats, one of this
/// many bytes stays below that.
const MAX_LENGTH: usize = 1000;

/// Check that Go reads `pattern`, and in the same way as the Rust parser that this uses. It refuses
/// what it is not sure of, so a few patterns that Go takes too: `\Q`, `\pL` and `(?P<name>a)`. The
/// error is the reason to show, not escaped.
pub(super) fn check(pattern: &str) -> Result<(), String> {
    if pattern.len() > MAX_LENGTH {
        return Err(format!("it is longer than {MAX_LENGTH} bytes"));
    }
    let ast = Parser::new()
        .parse(pattern)
        .map_err(|e| e.kind().to_string())?;
    walk(pattern, &ast, MAX_REPEAT).map_err(|span| {
        format!(
            "cosign may not read {} there, or may read it in another way",
            text(pattern, &span)
        )
    })
}

fn text<'p>(pattern: &'p str, span: &Span) -> &'p str {
    &pattern[span.start.offset..span.end.offset]
}

// The error is the first part that Go may not take. `repeats` is what the repeats around `ast`
// leave of `MAX_REPEAT`. The parser limits the depth.
fn walk(pattern: &str, ast: &Ast, repeats: u32) -> Result<(), Span> {
    let known = match ast {
        Ast::Empty(_) | Ast::Dot(_) | Ast::ClassPerl(_) => true,
        Ast::Flags(set) => known_flags(&set.flags.items),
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
        Ast::ClassBracketed(class) => return bracketed(pattern, class),
        Ast::Repetition(repeat) => {
            // Go refuses `a**`.
            let twice = matches!(*repeat.ast, Ast::Repetition(_));
            let op = text(pattern, &repeat.op.span);
            match repeats_left(&repeat.op.kind, op, repeats) {
                Some(left) if !twice => return walk(pattern, &repeat.ast, left),
                _ => return Err(repeat.op.span),
            }
        }
        Ast::Group(group) => {
            let known = match &group.kind {
                GroupKind::CaptureIndex(_) => true,
                // Go takes fewer names, and `(?<` only from Go 1.22 on.
                GroupKind::CaptureName { .. } => false,
                GroupKind::NonCapturing(flags) => known_flags(&flags.items),
            };
            if known {
                return walk(pattern, &group.ast, repeats);
            }
            false
        }
        Ast::Alternation(any) => return walk_all(pattern, &any.asts, repeats),
        Ast::Concat(all) => return walk_all(pattern, &all.asts, repeats),
    };
    known.then_some(()).ok_or(*ast.span())
}

fn walk_all(pattern: &str, asts: &[Ast], repeats: u32) -> Result<(), Span> {
    asts.iter().try_for_each(|ast| walk(pattern, ast, repeats))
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
