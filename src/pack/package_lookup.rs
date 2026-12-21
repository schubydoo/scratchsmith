//! The `--packages` lookup: which root's database is asked, what a host that cannot answer
//! means for each selection, and the errors and warnings that say so.

use super::PackOptions;
use crate::display;
use crate::packages::{self, Owners, Package, PackagesSelection};
use crate::resolver;
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};

// On an Alpine host the database is apk's, which `--packages` cannot read yet. Saying so
// beats "this host has neither", which reads as a host with no package manager.
fn no_records_error(asked: &str, apk: bool, whose: &str) -> String {
    let needs = needs_database(asked);
    if apk {
        format!(
            "{needs} {whose} uses apk, which `--packages` does not read yet. Remove {asked} from \
             --packages to pack without it"
        )
    } else {
        format!("{needs} {whose} has neither. Remove {asked} from --packages to pack without it")
    }
}

// The opening clause of every error for a selection that needs records it cannot get.
fn needs_database(asked: &str) -> String {
    format!("--packages {asked} needs a dpkg or rpm database to name the packages, and")
}

// The database is there, but the tool that reads it is not.
fn missing_tool_error(asked: &str, why: &str, tool: &str) -> String {
    format!(
        "{} {why}. Install {tool} on this host, or remove {asked} from --packages to pack \
         without it",
        needs_database(asked)
    )
}

// The root whose package database names the owners: `--sysroot` in the canonical form the
// resolver's host paths start with, or the host's `/`.
pub(super) fn database_root(opts: &PackOptions) -> Result<PathBuf> {
    match opts.sysroot.is_host() {
        true => Ok(PathBuf::from("/")),
        false => std::fs::canonicalize(opts.sysroot.path()).with_context(|| {
            format!(
                "reading --sysroot {}",
                display::printable(opts.sysroot.path())
            )
        }),
    }
}

// Who the database belongs to, in the messages: this host, or the `--sysroot` root.
fn database_owner(root: &Path) -> String {
    if resolver::is_host(root) {
        "this host".to_string()
    } else {
        format!("--sysroot {}", display::printable(root))
    }
}

fn no_database_warning(apk: bool, whose: &str) -> String {
    if apk {
        format!(
            "--packages: {whose} uses apk, which `--packages` does not read yet, so the report \
             names no packages"
        )
    } else {
        format!("--packages: {whose} has no dpkg or rpm database, so the report names no packages")
    }
}

// Ask the host which package owns each bundled file. `None` means "not known": the lookup
// is off, the host has no package database, or the lookup failed.
//
// How a host that cannot answer is treated depends on what was asked:
// - the default selection stays quiet. It is on for every pack with a JSON report, `--sbom` or
//   `--scan`, so it must not turn a pack that worked into one that fails, or nag on a host with
//   neither dpkg nor rpm;
// - an explicit `report` gets a warning, and the report says `null`;
// - an explicit `sbom` or `image` FAILS. The user asked for an SBOM or an image that
//   carries the package data, and shipping one without it would look the same from outside;
// - a default `sbom` whose records fail (rpm 4.11 has no `rpmdb --exportdb`) is turned off,
//   and the owners that lookup found are kept, so the report still names them. Only
//   rpm 4.11 goes quietly; any other cause warns, since the SBOM and the scan see no packages.
//   Records that then cannot be made (an `--add-file` on their path, no host os-release, an
//   rpm database rpm cannot build) are left out with a warning in `finish_staging`, for the
//   same reason. A write error in the output tree still fails the pack.
//
// `root` is where the database is read: the host's `/`, or the `--sysroot` root.
//
// `manager` is a parameter so each of those is testable on any host. It is a function, so
// `--packages none` probes nothing: "looks nothing up" includes the probe.
//
// Returns the selection the rest of the pack goes by, beside the owners: a failed lookup of the
// default `sbom` above can turn it off, and the records staged later must follow that.
pub(super) fn lookup_owners(
    files: &[(PathBuf, PathBuf)],
    conventions: &[(&str, PathBuf)],
    selection: PackagesSelection,
    root: &Path,
    manager: impl FnOnce() -> Option<packages::Manager>,
    // (--sbom, --scan): whether each reader of the records is on.
    readers: (bool, bool),
    warnings: &mut Vec<String>,
) -> Result<(PackagesSelection, Option<Owners>)> {
    if !selection.any() {
        return Ok((selection, None));
    }
    let asked = selection.records_label();
    let Some(manager) = manager() else {
        let apk = resolver::canonical_in(root, &root.join("lib/apk/db/installed"))
            .is_some_and(|db| db.exists());
        let whose = database_owner(root);
        let unread = (!apk).then(|| packages::unread_database_in(root)).flatten();
        if let Some((db, tool)) = unread {
            let why =
                format!("{whose} has a {db} database, but this host has no `{tool}` to read it");
            if selection.requires_records() {
                bail!("{}", missing_tool_error(asked, &why, tool));
            }
            if selection.explicit {
                warnings.push(format!(
                    "--packages: {why}, so the report names no packages. Install {tool} on this \
                     host"
                ));
            }
            return Ok((selection, None));
        }
        if selection.requires_records() {
            bail!("{}", no_records_error(asked, apk, &whose));
        }
        if selection.explicit {
            warnings.push(no_database_warning(apk, &whose));
        }
        return Ok((selection, None));
    };
    let owners = |records| packages::owners_in(manager, root, files, conventions, records);
    let found = owners(selection.needs_records());
    // Only an explicit selection has `image`, so this is the default `sbom`. Any failure drops
    // the records, also when the text report has no `report`. When only the records failed
    // (rpm 4.11), the owners are kept and the pack stays quiet. Records that failed for another
    // cause keep the owners too, with a warning. Any other failure retries once
    // without the records (dpkg's failed `-s` then succeeds quietly). A failure that repeats
    // warns below.
    let (selection, found) = match found {
        Err(err) if selection.sbom && !selection.explicit => {
            let without = PackagesSelection {
                sbom: false,
                ..selection
            };
            // Only the records failed: the owners are known, so the database is not asked again.
            let found = match err.downcast::<packages::RecordsFailed>() {
                Ok(failed) => {
                    let cause = failed.cause();
                    if cause.downcast_ref::<crate::rpm::NoExportdb>().is_none() {
                        let missed = match readers {
                            (true, true) => {
                                "the SBOM has no package records, and the scan did not see the \
                                 packages"
                            }
                            (false, true) => "the scan did not see the packages",
                            _ => "the SBOM has no package records",
                        };
                        // One line: the text report escapes a whole warning that holds a break.
                        warnings.push(format!(
                            "--packages: the package records failed, so {missed}: {}",
                            lookup_cause(cause, " | ")
                        ));
                    }
                    Ok(failed.owners)
                }
                Err(_) => owners(false),
            };
            (without, found)
        }
        found => (selection, found),
    };
    let owners = match found {
        Ok(owners) => {
            // Not asked is not the same as not owned, and the two look alike in the list.
            if !owners.unasked.is_empty() {
                warnings.push(format!(
                    "--packages: dpkg reads `*`, `?`, `[` and `\\` in a path as a pattern, so \
                     these files were not looked up and name no package: {}",
                    // A path can hold a newline or a terminal escape, and the text
                    // report prints warnings as they are.
                    owners
                        .unasked
                        .iter()
                        .map(|p| display::escape_for_display(p))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            Some(owners)
        }
        Err(err) if selection.requires_records() => {
            bail!(
                "--packages {asked}: the package lookup failed: {}",
                lookup_cause(&err, "\n  | ")
            );
        }
        Err(err) => {
            // One line: the text report escapes a whole warning that holds a line break.
            warnings.push(format!(
                "package lookup failed: {}",
                lookup_cause(&err, " | ")
            ));
            None
        }
    };
    Ok((selection, owners))
}

/// A failed package lookup's cause, with `sep` in place of the `\n  | ` that starts each
/// line of a tool quote. The package manager's words can quote a path or a database string
/// back. A tool quote is escaped already, so each piece is escaped only when it still breaks a
/// line: a `\u{1b}` does not become `\\u{1b}`, and a raw line break anywhere else is escaped.
fn lookup_cause(err: &anyhow::Error, sep: &str) -> String {
    let text = format!("{err:#}");
    let pieces: Vec<_> = text
        .split("\n  | ")
        .map(display::escape_if_line_breaking)
        .collect();
    pieces.join(sep)
}

// `--packages sbom` has two readers, syft (`--sbom`) and grype (`--scan`). With neither on,
// nothing reads the records, so the output is turned off. An explicit `sbom` says so: asking
// for something and getting nothing must not be quiet. The default `sbom` was not asked for,
// so it goes quietly. With `sbom` alone that also skips the lookup, whose answer would go
// nowhere. Not an error: a configuration file can set the output once, for packs that pass
// `--sbom` only some of the time.
//
// Only `sbom` is ever cleared here. The report reads `report` alone, so `report_packages`
// gives the same answer for this selection and for `opts.packages`.
pub(super) fn drop_unread_sbom(
    selection: PackagesSelection,
    reads_tree: bool,
    warnings: &mut Vec<String>,
) -> PackagesSelection {
    if !selection.sbom || reads_tree {
        return selection;
    }
    if selection.explicit {
        warnings.push(
            "--packages sbom: neither --sbom nor --scan is on, so nothing reads the package \
             records and this output does nothing. Add --sbom or --scan, or remove sbom from \
             --packages"
                .to_string(),
        );
    }
    PackagesSelection {
        sbom: false,
        ..selection
    }
}

// The report's `packages` field. `None` (JSON `null`) is "not reported": the output is off,
// or the host could not answer. An empty list is a real answer: dpkg was asked, and no
// package owns any bundled file. A gate must be able to tell the two apart.
pub(super) fn report_packages(
    selection: &PackagesSelection,
    owners: Option<Owners>,
) -> Option<Vec<Package>> {
    owners.filter(|_| selection.report).map(|o| o.packages)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lookup_cause_escapes_a_raw_line_once_and_keeps_a_quoted_one() {
        // A tool quote is escaped already; a raw cause above it is not.
        let quoted = crate::proc::quote_output(b"locked \x1b[2J\nagain", 20);
        let err = anyhow::anyhow!("dpkg-query -S failed:{quoted}").context("owner of /x\ny");
        let one = lookup_cause(&err, " | ");
        assert!(!one.chars().any(display::breaks_a_line), "{one}");
        assert!(one.contains("owner of /x\\ny"), "{one}");
        assert!(one.contains("failed: | locked \\u{1b}[2J | again"), "{one}");
        assert!(!one.contains("\\\\u{1b}"), "{one}");
        let many = lookup_cause(&err, "\n  | ");
        assert!(
            many.contains("failed:\n  | locked \\u{1b}[2J\n  | again"),
            "{many}"
        );
        assert_eq!(many.lines().count(), 3, "{many}");
    }

    // Under `--sysroot` the database is the root's: a root with none is named as the one
    // that has none, never this host.
    #[test]
    fn a_sysroot_with_no_database_is_named_in_the_warning_and_the_error() {
        use crate::packages::PackagesOutput::{Image, Report};
        let root = Path::new("/srv/root");
        let mut warnings = Vec::new();
        let report = PackagesSelection::from_outputs(&[Report]).unwrap();
        lookup_owners(
            &[],
            &[],
            report,
            root,
            || None,
            (false, false),
            &mut warnings,
        )
        .unwrap();
        assert_eq!(
            warnings,
            [
                "--packages: --sysroot /srv/root has no dpkg or rpm database, so the report names \
              no packages"
            ]
        );
        let image = PackagesSelection::from_outputs(&[Image]).unwrap();
        let err = lookup_owners(
            &[],
            &[],
            image,
            root,
            || None,
            (false, false),
            &mut warnings,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("and --sysroot /srv/root has neither"),
            "{err}"
        );
    }

    #[test]
    fn an_apk_host_is_named_when_packages_cannot_be_read() {
        let apk = no_records_error("sbom", true, "this host");
        assert!(
            apk.contains("this host uses apk, which `--packages` does not read yet"),
            "{apk}"
        );
        assert!(
            apk.ends_with("Remove sbom from --packages to pack without it"),
            "{apk}"
        );
        assert!(no_records_error("sbom", false, "this host").contains("this host has neither"));
        assert!(no_database_warning(true, "this host").contains("uses apk"));
        assert!(no_database_warning(false, "this host").contains("no dpkg or rpm database"));
        assert_eq!(database_owner(Path::new("/")), "this host");
        assert_eq!(database_owner(Path::new("/srv/r")), "--sysroot /srv/r");
    }

    #[test]
    fn the_no_database_errors_keep_their_full_text() {
        assert_eq!(
            no_records_error("sbom", true, "this host"),
            "--packages sbom needs a dpkg or rpm database to name the packages, and this host \
             uses apk, which `--packages` does not read yet. Remove sbom from --packages to pack \
             without it"
        );
        assert_eq!(
            no_records_error("image", false, "--sysroot /srv/r"),
            "--packages image needs a dpkg or rpm database to name the packages, and --sysroot \
             /srv/r has neither. Remove image from --packages to pack without it"
        );
        assert_eq!(
            missing_tool_error(
                "sbom",
                "this host has a rpm database, but this host has no `rpm` to read it",
                "rpm"
            ),
            "--packages sbom needs a dpkg or rpm database to name the packages, and this host has \
             a rpm database, but this host has no `rpm` to read it. Install rpm on this host, or \
             remove sbom from --packages to pack without it"
        );
    }

    #[test]
    fn a_host_that_cannot_name_packages_fails_only_what_asked_for_records() {
        use crate::packages::PackagesOutput::{Image, None as Off, Report, Sbom};
        let select = |outputs: &[_]| PackagesSelection::from_outputs(outputs).unwrap();
        // No dpkg and no rpm on this "host", whatever the real one has.
        let lookup = |selection: &PackagesSelection| {
            let mut warnings = Vec::new();
            let result = lookup_owners(
                &[],
                &[],
                *selection,
                Path::new("/"),
                || None,
                (false, false),
                &mut warnings,
            );
            (result.map(|(_, owners)| owners), warnings)
        };

        // The default is on for every pack with a JSON report, `--sbom` or `--scan`: it must
        // not fail one, or say anything. Its `sbom` output included, on either report.
        let default = PackagesSelection::default();
        assert!(default.sbom, "the default must include sbom");
        for selection in [default, default.for_text_report()] {
            let (result, warnings) = lookup(&selection);
            assert!(
                matches!(result, Ok(None)) && warnings.is_empty(),
                "{warnings:?}"
            );
        }
        // Off is off, down to the probe: `none` must not even ask whether dpkg is there.
        let mut warnings = Vec::new();
        let probe = || -> Option<packages::Manager> { panic!("--packages none probed the host") };
        let result = lookup_owners(
            &[],
            &[],
            select(&[Off]),
            Path::new("/"),
            probe,
            (false, false),
            &mut warnings,
        );
        assert!(matches!(result, Ok((_, None))) && warnings.is_empty());
        // An explicit report cannot be filled, and says so, and the pack goes on.
        let (result, warnings) = lookup(&select(&[Report]));
        assert!(matches!(result, Ok(None)));
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        // An SBOM or an image that was asked to carry the data must not ship without it.
        for (outputs, named) in [
            (&[Sbom][..], "--packages sbom "),
            (&[Image][..], "--packages image "),
            (&[Report, Sbom, Image][..], "--packages sbom,image "),
        ] {
            let (result, _) = lookup(&select(outputs));
            let err = format!("{:#}", result.expect_err("records were asked for"));
            assert!(err.contains(named) && err.contains("dpkg or rpm"), "{err}");
        }

        // "Not known" and "known to be none" must stay apart in the report.
        let on = PackagesSelection::default();
        assert_eq!(report_packages(&on, None), None);
        assert_eq!(report_packages(&on, Some(Owners::default())), Some(vec![]));
        assert_eq!(
            report_packages(&select(&[Image]), Some(Owners::default())),
            None
        );
    }

    #[test]
    fn an_sbom_output_with_no_reader_is_dropped_with_a_warning() {
        use crate::packages::PackagesOutput::{Image, Report, Sbom};
        let select = |outputs: &[_]| PackagesSelection::from_outputs(outputs).unwrap();
        let drop = |selection, reads_tree| {
            let mut warnings = Vec::new();
            (
                drop_unread_sbom(selection, reads_tree, &mut warnings),
                warnings,
            )
        };

        // Neither syft nor grype runs: `sbom` goes, and with it the only reason to look up.
        let (kept, warnings) = drop(select(&[Sbom]), false);
        assert!(!kept.any() && !kept.needs_records());
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("--packages sbom") && warnings[0].contains("--scan"));
        // The other outputs are kept as they were.
        let (kept, warnings) = drop(select(&[Report, Sbom, Image]), false);
        assert!(kept.report && kept.image && !kept.sbom);
        assert_eq!(warnings.len(), 1);

        // A reader is on, or `sbom` was not asked for: nothing changes and nothing is said.
        for (selection, reads_tree) in [
            (select(&[Report, Sbom]), true),
            (select(&[Report, Image]), false),
            (PackagesSelection::default(), true),
        ] {
            let (kept, warnings) = drop(selection, reads_tree);
            assert_eq!(kept, selection);
            assert!(warnings.is_empty(), "{warnings:?}");
        }

        // The default `sbom` with no reader goes too, but quietly: the user did not ask for it.
        let default = PackagesSelection::default();
        assert!(default.sbom, "the default must include sbom");
        let (kept, warnings) = drop(default, false);
        assert!(kept.report && !kept.sbom && !kept.explicit);
        assert!(warnings.is_empty(), "{warnings:?}");
        // With the text report too, so a default text pack looks nothing up.
        let (kept, warnings) = drop(default.for_text_report(), false);
        assert!(!kept.any() && warnings.is_empty(), "{warnings:?}");
    }

    // TASK-563. An apk database is looked for inside the root.
    #[test]
    fn the_apk_database_is_looked_for_in_the_root() {
        use crate::packages::PackagesOutput::Report;
        let (_tmp, root, host) = crate::resolver::tests::climbing_root();
        let db = host.join("apk/db/installed");
        std::fs::create_dir_all(db.parent().unwrap()).unwrap();
        std::fs::write(&db, b"").unwrap();
        std::fs::create_dir_all(root.join("lib")).unwrap();
        std::os::unix::fs::symlink("../d/apk", root.join("lib/apk")).unwrap();
        let mut warnings = Vec::new();
        let report = PackagesSelection::from_outputs(&[Report]).unwrap();
        lookup_owners(
            &[],
            &[],
            report,
            &root,
            || None,
            (false, false),
            &mut warnings,
        )
        .unwrap();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("no dpkg or rpm database"),
            "{warnings:?}"
        );
        // The control: the same database really in the root is found.
        std::fs::remove_file(root.join("lib/apk")).unwrap();
        std::fs::create_dir_all(root.join("lib/apk/db")).unwrap();
        std::fs::write(root.join("lib/apk/db/installed"), b"").unwrap();
        let mut warnings = Vec::new();
        lookup_owners(
            &[],
            &[],
            report,
            &root,
            || None,
            (false, false),
            &mut warnings,
        )
        .unwrap();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("uses apk"), "{warnings:?}");
    }
}
