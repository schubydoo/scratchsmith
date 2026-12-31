//! `verify`: check the keyless cosign signature on a registry image, and with `--sbom` its
//! SBOM attestation, against the identity and issuer the user names.

use crate::error::UsageError;
use crate::registry::ManifestKind;
use crate::report::VerifyReport;
use crate::supplychain::{CertificateIdentity, SbomFormat};
use anyhow::{bail, Context, Result};

/// What `verify` checks.
#[derive(Debug)]
pub struct Request {
    /// The image reference as given, a tag or a digest.
    pub image: String,
    pub identity: CertificateIdentity,
    pub issuer: String,
    /// With `--sbom`: the attestation format to check.
    pub sbom: Option<SbomFormat>,
}

/// Run the checks in order and stop at the first that fails. Usage refusals come before
/// cosign or the registry is touched, except `--sbom` on an index, which needs the read. Without
/// `--sbom`, so does the refusal of an empty identity or issuer, and of a pattern with an unmatched
/// `)`. With it, that waits for the read. cosign refuses any other invalid pattern.
///
/// # Errors
///
/// Fails with a [`UsageError`] when the request itself is wrong: the image reference, a pattern
/// with no leading `^`, or an SBOM check of an image index. Any other error means that a check
/// failed or could not run, that the identity or the issuer is empty, or that the pattern is not a
/// valid regular expression.
pub fn run(req: &Request) -> Result<VerifyReport> {
    check_anchored(&req.identity, "--certificate-identity-regexp")?;
    let reference = crate::registry::parse_image_reference(&req.image)?;
    // With `--sbom`, the refusal of an index (exit 2) comes before an empty value or a bad pattern
    // (exit 1).
    if req.sbom.is_none() {
        signer_to_match(req)?;
    }
    crate::supplychain::check_cosign_to_verify()?;
    let resolved = crate::registry::resolve(&reference)?;
    if req.sbom.is_some() && resolved.kind == ManifestKind::Index {
        bail!(UsageError(format!(
            "{} is an image index. index --sign attaches no SBOM attestation, so --sbom does \
             not apply. Drop --sbom.",
            req.image
        )));
    }
    // cosign gets the digest read above, never the tag, so a tag that moves mid-run cannot
    // make the checked digest differ from the reported one.
    let image = &resolved.digest_ref;
    // cosign's messages quote the anchored pattern, so a failure names the user's own too.
    let given = match &req.identity {
        CertificateIdentity::Exact(_) => String::new(),
        CertificateIdentity::Regexp(pattern) => format!(
            " with the pattern {}",
            crate::display::escape_if_line_breaking(pattern)
        ),
    };
    let identity = signer_to_match(req)?;
    crate::supplychain::cosign_verify(image, &identity, &req.issuer)
        .with_context(|| format!("signature check failed for {image}{given}"))?;
    let attestation = match req.sbom {
        Some(format) => {
            let kind = format.cosign_predicate_type();
            crate::supplychain::cosign_verify_attestation(image, kind, &identity, &req.issuer)
                .with_context(|| format!("attestation check failed for {image}{given}"))?;
            Some(kind.to_string())
        }
        None => None,
    };
    Ok(VerifyReport {
        requested: req.image.clone(),
        image: resolved.digest_ref.clone(),
        kind: resolved.kind,
        identity: req.identity.value().to_string(),
        identity_is_regexp: matches!(req.identity, CertificateIdentity::Regexp(_)),
        issuer: req.issuer.clone(),
        signature: true,
        attestation,
        tag_digest: resolved.by_tag.then(|| resolved.digest.clone()),
    })
}

// The identity as cosign gets it. An empty value is refused here, whatever cosign does with it. That is
// exit 1 and not a `UsageError`, because 1 is what cosign's own refusal gives, and the code is contract.
// 3.0 exits 2 for each refusal here (decision-296), but not for a pattern that only cosign refuses.
fn signer_to_match(req: &Request) -> Result<CertificateIdentity> {
    if req.identity.value().is_empty() {
        announce_exit_2(format_args!("an empty {}", req.identity.flag()));
        bail!(
            "{} is empty. Set it to the identity that the signer must have, such as an email or \
             the URL of a workflow",
            req.identity.flag()
        );
    }
    if req.issuer.is_empty() {
        announce_exit_2(format_args!("an empty --certificate-oidc-issuer"));
        bail!(
            "--certificate-oidc-issuer is empty. Set it to the issuer that the signer's \
             certificate must name, such as https://token.actions.githubusercontent.com"
        );
    }
    // Its only error is the unmatched `)`.
    anchor_whole(&req.identity)
        .inspect_err(|_| announce_exit_2(format_args!("a pattern with an unmatched )")))
}

fn announce_exit_2(input: std::fmt::Arguments) {
    crate::stderr::line(format_args!(
        "warning: exit code 1 for {input} is deprecated, and 3.0 will exit with code 2"
    ));
}

// cosign matches a pattern anywhere in the identity, so one with no leading `^` passes for a
// longer identity that contains it. Refused now, because a later release can relax the rule
// but not add it. `flag` is the one that takes the pattern.
pub(crate) fn check_anchored(identity: &CertificateIdentity, flag: &str) -> Result<()> {
    match identity {
        // No example here: `^` alone matches every identity.
        CertificateIdentity::Regexp(pattern) if pattern.is_empty() => bail!(UsageError(format!(
            "{flag} is empty. Give a pattern for the identity that the signer must have"
        ))),
        CertificateIdentity::Regexp(pattern) if !pattern.starts_with('^') => {
            // Not `escape_for_display`: it would double each backslash of an honest pattern.
            let pattern = crate::display::escape_if_line_breaking(pattern);
            bail!(UsageError(format!(
                "the pattern {pattern} does not start with ^, so cosign matches it anywhere in \
                 the identity, and a longer identity that contains it passes too. Anchor it, \
                 for example: {flag} '^{pattern}'"
            )))
        }
        _ => Ok(()),
    }
}

// The `^` of `^a|b` holds only for the first alternative, so the whole pattern goes in a group
// behind an anchor of its own.
pub(crate) fn anchor_whole(identity: &CertificateIdentity) -> Result<CertificateIdentity> {
    let CertificateIdentity::Regexp(pattern) = identity else {
        return Ok(identity.clone());
    };
    let Some(open_quote) = scan_groups(pattern) else {
        let pattern = crate::display::escape_if_line_breaking(pattern);
        bail!(
            "the pattern {pattern} is not a valid regular expression. Check its groups and escapes. \
             To match the character ), write \\)."
        );
    };
    // A `\Q` with no `\E` quotes to the end, and would quote the new `)` too.
    let end = if open_quote { r"\E" } else { "" };
    Ok(CertificateIdentity::Regexp(format!("^(?:{pattern}{end})")))
}

// Read the groups of a pattern as Go's regexp/syntax does, which cosign uses. `None` means a `)`
// that closes no group: invalid on its own, but `^a)|(b` would close the group of `anchor_whole`
// and leave `b` with no anchor. Else, whether a `\Q` is still open at the end. Any other invalid
// pattern stays invalid in the group, so cosign refuses it.
fn scan_groups(pattern: &str) -> Option<bool> {
    let mut depth = 0usize;
    let mut rest = pattern;
    while let Some(c) = rest.chars().next() {
        rest = &rest[c.len_utf8()..];
        match c {
            '(' => depth += 1,
            ')' => depth = depth.checked_sub(1)?,
            '[' => rest = after_class(rest),
            '\\' => {
                if let Some(quoted) = rest.strip_prefix('Q') {
                    let Some((_, after)) = quoted.split_once(r"\E") else {
                        return Some(true);
                    };
                    rest = after;
                } else {
                    rest = after_char(rest);
                }
            }
            _ => {}
        }
    }
    Some(false)
}

// What follows a character class, given the text after its `[`. Empty if the class has no end.
fn after_class(class: &str) -> &str {
    let mut rest = class.strip_prefix('^').unwrap_or(class);
    let mut first = true;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix(']') {
            // In the first place it is a member.
            if !first {
                return after;
            }
        }
        first = false;
        if let Some(after) = after_named_class(rest) {
            rest = after;
            continue;
        }
        rest = after_class_char(rest);
        // The end of a range, so that the `[:` in `[+-[:]` starts no named class.
        if let Some(high) = rest.strip_prefix('-') {
            if !high.starts_with(']') {
                rest = after_class_char(high);
            }
        }
    }
    rest
}

// What follows `[:alpha:]`, `\d`, `\pL` or `\p{Greek}` in a character class. None starts a range.
fn after_named_class(text: &str) -> Option<&str> {
    if let Some(name) = text.strip_prefix("[:") {
        return name.split_once(":]").map(|(_, after)| after);
    }
    let escape = text.strip_prefix('\\')?;
    if let Some(name) = escape.strip_prefix(['p', 'P']) {
        return match name.strip_prefix('{') {
            Some(name) => name.split_once('}').map(|(_, after)| after),
            None => Some(after_char(name)),
        };
    }
    escape.strip_prefix(['d', 'D', 's', 'S', 'w', 'W'])
}

// What follows one member of a character class: a character, or an escape such as `\]`, `\x5D`,
// `\x{5D}` or `\135`.
fn after_class_char(text: &str) -> &str {
    let Some(escape) = text.strip_prefix('\\') else {
        return after_char(text);
    };
    if let Some(hex) = escape.strip_prefix("x{") {
        return hex.split_once('}').map_or("", |(_, after)| after);
    }
    if let Some(hex) = escape.strip_prefix('x') {
        return after_char(after_char(hex));
    }
    let octal = escape
        .bytes()
        .take(3)
        .take_while(|b| (b'0'..=b'7').contains(b))
        .count();
    if octal > 0 {
        return &escape[octal..];
    }
    after_char(escape)
}

fn after_char(text: &str) -> &str {
    let mut chars = text.chars();
    chars.next();
    chars.as_str()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn anchored(pattern: &str) -> Result<String> {
        anchor_whole(&CertificateIdentity::Regexp(pattern.into())).map(|id| {
            assert_eq!(id.flag(), "--certificate-identity-regexp");
            id.value().to_string()
        })
    }

    fn checked(identity: &CertificateIdentity) -> Result<()> {
        check_anchored(identity, "--certificate-identity-regexp")
    }

    #[test]
    fn the_whole_pattern_is_anchored() {
        for pattern in [
            "^a|b",
            "^(a|b)$",
            "^(?i)a|b",
            r"^github\.com/you/.+@",
            r"^a\)|b",
            r"^\Qa)\E|b",
            r"^\\Q(a)",
            "^[)]|b",
            "^[])]|b",
            "^[^])]|b",
            r"^[\])]|b",
            "^[[:alpha:])]|b",
            r"^[\d-[:alpha:])]|b",
            r"^[\p{Greek}-[:alpha:])]|b",
            r"^[\pL-[:alpha:])]|b",
            r"^[+-\x5D-[:alpha:])]|b",
            r"^[+-\x{5D}-[:alpha:])]|b",
            r"^[+-\135-[:alpha:])]|b",
            "^[[:)]|b",
            "^\u{e9}|(\u{e9})",
            // Not valid, and still not valid in the group. cosign refuses them.
            "^(a",
            "^[a)",
            "^[[:)|b",
            "^a\\",
        ] {
            assert_eq!(anchored(pattern).unwrap(), format!("^(?:{pattern})"));
        }
        // An open quote is closed first, so that it does not take in the `)`.
        for pattern in [r"^\Qa)b", r"^\Qa\"] {
            assert_eq!(anchored(pattern).unwrap(), format!(r"^(?:{pattern}\E)"));
        }
    }

    #[test]
    fn a_parenthesis_that_closes_no_group_is_refused() {
        for pattern in [
            "^a)|(b",
            "^(a))|(b",
            r"^\Qa\E)|(b",
            r"^\\)|(b",
            "^[a])|(b",
            "^[]a])|(b",
            "^[[:alpha:]])|(b",
            "^[[:])|(b",
            "^[+-[:])|(b:]",
            "^[]-a])|(b",
            r"^\\Qa)|(b",
            // Go stops at the `\p`, and `scan_groups` at the `)`.
            r"^\p)",
        ] {
            let err = anchored(pattern).unwrap_err();
            // Exit 1, as when cosign refused it.
            assert!(!crate::error::is_usage(&err), "{pattern}");
            assert!(
                err.to_string().contains(&format!(
                    "the pattern {pattern} is not a valid regular expression"
                )),
                "{err}"
            );
        }
        let err = anchored("^a)\nerror: forged").unwrap_err().to_string();
        assert!(!err.contains('\n'), "{err}");
    }

    #[test]
    fn an_exact_identity_is_passed_on_as_it_is() {
        let exact = CertificateIdentity::Exact("a)|(b".into());
        assert_eq!(anchor_whole(&exact).unwrap(), exact);
    }

    #[test]
    fn an_unanchored_pattern_is_a_usage_refusal() {
        let err = checked(&CertificateIdentity::Regexp("github\\.com/you/".into())).unwrap_err();
        assert!(crate::error::is_usage(&err));
        assert!(
            err.to_string().contains("'^github\\.com/you/'"),
            "the message shows the anchored pattern: {err}"
        );
    }

    // `'^'` would match every identity.
    #[test]
    fn an_empty_pattern_gets_no_example() {
        let err = checked(&CertificateIdentity::Regexp(String::new())).unwrap_err();
        assert!(crate::error::is_usage(&err));
        assert_eq!(
            err.to_string(),
            "--certificate-identity-regexp is empty. Give a pattern for the identity that the \
             signer must have"
        );
    }

    #[test]
    fn an_unanchored_pattern_cannot_forge_a_line() {
        // TASK-683. The backslash of an honest pattern stays single: see the test above.
        let pattern = "a\nerror: forged";
        let err = checked(&CertificateIdentity::Regexp(pattern.into())).unwrap_err();
        let err = err.to_string();
        assert!(!err.contains('\n'), "{err}");
        assert!(err.contains("the pattern a\\nerror: forged does"), "{err}");
        assert!(err.contains("'^a\\nerror: forged'"), "{err}");
    }

    #[test]
    fn an_anchored_pattern_passes() {
        checked(&CertificateIdentity::Regexp("^github\\.com/you/".into())).unwrap();
    }

    // An exact identity is not a pattern, so it needs no anchor.
    #[test]
    fn an_exact_identity_passes_unanchored() {
        checked(&CertificateIdentity::Exact("me@example.com".into())).unwrap();
    }
}
