//! `verify`: check the keyless cosign signature on a registry image, with `--sbom` its SBOM
//! attestation, and with `--provenance` the record of its source, against the identity, issuer and GitHub repository the user names.

use crate::error::UsageError;
use crate::registry::ManifestKind;
use crate::report::{ProvenanceClaim, VerifyReport};
use crate::supplychain::{CertificateIdentity, SbomFormat, GITHUB_ISSUER, WORKFLOW_REPOSITORY};
use anyhow::{bail, Context, Result};
use std::fmt::Write as _; // a write to a String cannot fail, so its result is dropped

/// What `verify` checks.
#[derive(Debug)]
pub struct Request {
    /// The image reference as given, a tag or a digest.
    pub image: String,
    pub identity: CertificateIdentity,
    pub issuer: String,
    /// The GitHub repository whose workflow run must have signed the image, as `OWNER/REPO`.
    pub repository: Option<String>,
    /// With `--sbom`: the attestation format to check.
    pub sbom: Option<SbomFormat>,
    /// Also check and read the records of `pack --provenance`.
    pub provenance: bool,
}

/// Run the checks in order and stop at the first that fails. Usage refusals come before
/// cosign or the registry is touched, except `--sbom` or `--provenance` on an index, which needs the
/// read. Without these two, so does the refusal of an empty identity or issuer, and of a pattern with
/// an unmatched `)`. With one, that waits for the read. cosign refuses any other invalid pattern.
///
/// # Errors
///
/// Fails with a [`UsageError`] when the request itself is wrong: the image reference, a pattern
/// with no leading `^`, a repository that is not `OWNER/REPO`, or an SBOM or provenance check of an
/// image index that `pack --push-docker-sbom` did not push.
/// Any other error means that a check failed or could not run, that the identity or the issuer is
/// empty, or that the pattern is not a valid regular expression.
pub fn run(req: &Request) -> Result<VerifyReport> {
    check_anchored(&req.identity, "--certificate-identity-regexp")?;
    let named = req.repository.as_deref();
    if let Some(repository) = named {
        // cosign takes an empty value as no check.
        crate::fetch::github::check_repository(repository, WORKFLOW_REPOSITORY)
            .map_err(UsageError)?;
    }
    let reference = crate::registry::parse_image_reference(&req.image)?;
    // With `--sbom` or `--provenance`, the refusal of an index (exit 2) comes before an empty value or a
    // bad pattern (exit 1).
    if req.sbom.is_none() && !req.provenance {
        signer_to_match(req)?;
    }
    crate::supplychain::check_cosign_to_verify()?;
    let resolved = crate::registry::resolve(&reference)?;
    check_kind(req, &resolved)?;
    // cosign gets the digest read above, never the tag, so a tag that moves mid-run cannot
    // make the checked digest differ from the reported one.
    let image = &resolved.digest_ref;
    // cosign's messages quote the anchored pattern, so a failure names the user's own too.
    let mut given = match &req.identity {
        CertificateIdentity::Exact(_) => String::new(),
        CertificateIdentity::Regexp(pattern) => format!(
            " with the pattern {}",
            crate::display::escape_if_line_breaking(pattern)
        ),
    };
    if let Some(repository) = named {
        let _ = write!(given, ", from a workflow run of {repository}");
    }
    let identity = signer_to_match(req)?;
    let issuer = &req.issuer;
    // The identity of a reusable workflow is the same for each repository that calls it. 2.x only
    // warns if the signature is not from the repository that the identity names.
    let mut expected = if named.is_none()
        && issuer == GITHUB_ISSUER
        && !crate::supplychain::environment_names_a_repository()
    {
        repository_of(&req.identity)
    } else {
        None
    };
    let mut warning = None;
    let mut check = |what: &str, cosign: &dyn Fn(Option<&str>) -> Result<()>| {
        let Some(repository) = &expected else {
            return cosign(named);
        };
        let limit = crate::supplychain::cosign_limit();
        if !crate::supplychain::confirms_repository(what, repository, limit, cosign)? {
            warning = Some(format!(
                "cosign did not confirm that the {what} of {image} is from a workflow run of \
                 {repository}, the repository that the identity names. This is deprecated, and 3.0 \
                 will refuse the image. If another repository signs it, name that one with \
                 {WORKFLOW_REPOSITORY}"
            ));
            // One warning is enough, so the attestations need no run for it.
            expected = None;
        }
        Ok(())
    };
    check("signature", &|repository| {
        crate::supplychain::cosign_verify(image, &identity, issuer, repository)
    })
    .with_context(|| format!("signature check failed for {image}{given}"))?;
    let attestation = match req.sbom {
        Some(format) => {
            let kind = format.cosign_predicate_type();
            check("attestation", &|repository| {
                crate::supplychain::cosign_verify_attestation(
                    image, kind, &identity, issuer, repository,
                )
            })
            .with_context(|| format!("attestation check failed for {image}{given}"))?;
            Some(kind.to_string())
        }
        None => None,
    };
    let provenance = if req.provenance {
        let printed = std::cell::RefCell::default();
        let claims = check("provenance record", &|repository| {
            let kind = crate::provenance::COSIGN_TYPE;
            *printed.borrow_mut() = crate::supplychain::cosign_attestations(
                image, kind, &identity, issuer, repository,
            )?;
            Ok(())
        })
        .and_then(|()| claims(&printed.take()))
        .with_context(|| format!("provenance check failed for {image}{given}"))?;
        Some(claims)
    } else {
        None
    };
    if let Some(warning) = warning {
        crate::stderr::line(format_args!("warning: {warning}"));
    }
    Ok(VerifyReport {
        requested: req.image.clone(),
        image: resolved.digest_ref.clone(),
        kind: resolved.kind,
        identity: req.identity.value().to_string(),
        identity_is_regexp: matches!(req.identity, CertificateIdentity::Regexp(_)),
        issuer: req.issuer.clone(),
        github_workflow_repository: req.repository.clone().or(expected),
        signature: true,
        attestation,
        provenance,
        tag_digest: resolved.by_tag.then(|| resolved.digest.clone()),
    })
}

// Refuse what only an image has if the reference names an index. The one place that decides it.
// `pack --push-docker-sbom` attaches to its index what it attaches to an image. The mark of that index
// only leads to the checks, which must still pass. Without it, the exit code 2 is contract, also for an
// index of the same shape.
fn check_kind(req: &Request, resolved: &crate::registry::Resolved) -> Result<()> {
    if resolved.kind != ManifestKind::Index || resolved.docker_sbom {
        return Ok(());
    }
    let needs_image = [
        (req.sbom.is_some(), "SBOM attestation", "--sbom"),
        (req.provenance, "provenance record", "--provenance"),
    ];
    if let Some((_, what, flag)) = needs_image.into_iter().find(|(asked, ..)| *asked) {
        bail!(UsageError(format!(
            "{} is an image index. index --sign attaches no {what}, so {flag} does not apply. \
             Drop {flag}.",
            req.image
        )));
    }
    Ok(())
}

// What the records in cosign's output say. At least one must be of `pack --provenance`.
fn claims(printed: &[u8]) -> Result<Vec<ProvenanceClaim>> {
    let records = crate::provenance::read(printed)?;
    let (foreign, unreadable) = (records.foreign, records.unreadable);
    if records.claims.is_empty() {
        bail!(
            "cosign confirmed no record of pack --provenance that scratchsmith can read, only \
             {foreign} of another kind and {unreadable} that cannot be read"
        );
    }
    if unreadable > 0 {
        crate::stderr::line(format_args!(
            "warning: {unreadable} of the provenance records cannot be read, so the report leaves \
             them out"
        ));
    }
    Ok(records.claims.into_iter().collect())
}

// The repository in `https://github.com/OWNER/REPO/...`, the identity of a GitHub workflow. For a
// pattern, only if each identity that it matches starts with that one repository.
fn repository_of(identity: &CertificateIdentity) -> Option<String> {
    let start = match identity {
        CertificateIdentity::Exact(identity) => identity.clone(),
        CertificateIdentity::Regexp(pattern) => literal_start(pattern)?,
    };
    let mut parts = start.strip_prefix("https://github.com/")?.splitn(3, '/');
    let (owner, repo, _workflow) = (parts.next()?, parts.next()?, parts.next()?);
    let repository = format!("{owner}/{repo}");
    crate::fetch::github::repository_parts(&repository)?;
    Some(repository)
}

// The plain text that each match of a pattern starts with, or less of it.
fn literal_start(pattern: &str) -> Option<String> {
    const HOST: &str = "https://github";
    if scan_groups(pattern)?.alternatives {
        return None;
    }
    let mut rest = pattern.strip_prefix('^')?.chars();
    let mut text = String::new();
    while let Some(c) = rest.next() {
        match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '/' | ':' | '-' | '_' => text.push(c),
            // Often not escaped in the name of the host, and GitHub's issuer knows no other host.
            '.' if text == HOST => text.push(c),
            '\\' => match rest.next() {
                Some(c) if c.is_ascii_punctuation() => text.push(c),
                _ => break,
            },
            // The character before it can be missing in a match.
            '?' | '*' | '+' | '{' => {
                text.pop();
                break;
            }
            _ => break,
        }
    }
    Some(text)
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
    let Some(Groups { open_quote, .. }) = scan_groups(pattern) else {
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

struct Groups {
    /// A `\Q` is still open at the end.
    open_quote: bool,
    /// A `|` stands outside every group.
    alternatives: bool,
}

// Read the groups of a pattern as Go's regexp/syntax does, which cosign uses. `None` means a `)`
// that closes no group: invalid on its own, but `^a)|(b` would close the group of `anchor_whole`
// and leave `b` with no anchor. Any other invalid pattern stays invalid in the group, so cosign
// refuses it.
fn scan_groups(pattern: &str) -> Option<Groups> {
    let mut depth = 0usize;
    let mut alternatives = false;
    let mut rest = pattern;
    while let Some(c) = rest.chars().next() {
        rest = &rest[c.len_utf8()..];
        match c {
            '(' => depth += 1,
            ')' => depth = depth.checked_sub(1)?,
            '|' if depth == 0 => alternatives = true,
            '[' => rest = after_class(rest),
            '\\' => {
                if let Some(quoted) = rest.strip_prefix('Q') {
                    let Some((_, after)) = quoted.split_once(r"\E") else {
                        return Some(Groups {
                            open_quote: true,
                            alternatives,
                        });
                    };
                    rest = after;
                } else {
                    rest = after_char(rest);
                }
            }
            _ => {}
        }
    }
    Some(Groups {
        open_quote: false,
        alternatives,
    })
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
    fn only_an_identity_in_one_repository_names_it() {
        let of = repository_of;
        let workflow = ".github/workflows/w.yml@refs/heads/main";
        for (identity, want) in [
            (
                format!("https://github.com/o/r.x/{workflow}"),
                Some("o/r.x"),
            ),
            ("https://github.com/o/r".into(), None),
            (format!("https://github.com//r/{workflow}"), None),
            (format!("https://gitlab.com/o/r/{workflow}"), None),
            ("me@example.com".into(), None),
        ] {
            let got = of(&CertificateIdentity::Exact(identity.clone()));
            assert_eq!(got.as_deref(), want, "{identity}");
        }
        for pattern in [
            r"^https://github\.com/o/r/\.github/workflows/w\.yml@",
            "^https://github.com/o/r/",
            r"^https:\/\/github\.com\/o\/r\/.*",
            r"^https://github\.com/o/r/(a|b)[|]\|\Q|\E$",
        ] {
            let got = of(&CertificateIdentity::Regexp(pattern.into()));
            assert_eq!(got.as_deref(), Some("o/r"), "{pattern}");
        }
        let escaped = CertificateIdentity::Regexp(r"^https://github\.com/o\-o/r\.x/".into());
        assert_eq!(of(&escaped).as_deref(), Some("o-o/r.x"));
        for pattern in [
            // Another repository can match too.
            r"^https://github\.com/o/r",
            r"^https://github\.com/o/r/?",
            r"^https://github\.com/o/r/*x",
            r"^https://github\.com/o/r/{0,1}x",
            r"^https://github\.com/o/rs?/",
            r"^https://github\.com/o/r.x/",
            r"^https://github\.com/o/[rs]/",
            r"^https://github\.com/o/.+/",
            r"^https://github\.com/(o|p)/r/",
            r"^https://github\.com/o/r/a|^https://github\.com/p/r/",
            r"^https://github\.com/o/r/|",
            r"^https://github\.com/o/\w/",
            r"^(?i)https://github\.com/o/r/",
            "^.*",
        ] {
            let got = of(&CertificateIdentity::Regexp(pattern.into()));
            assert_eq!(got, None, "{pattern}");
        }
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
