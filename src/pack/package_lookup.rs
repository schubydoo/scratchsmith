//! The `--packages` lookup: which root's database is asked, what a host that cannot answer
//! means for each selection, and the errors and warnings that say so.

use super::{PackOptions, WILL_FAIL};
use crate::display;
use crate::packages::{self, Owners, Package, PackagesConfine, PackagesSelection};
use crate::resolver;
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};

fn no_records_error(asked: &str, whose: &str) -> String {
    let needs = needs_database(asked);
    format!("{needs} {whose} has none. Remove {asked} from --packages to pack without it")
}

// The opening clause of every error for a selection that needs records it cannot get.
fn needs_database(asked: &str) -> String {
    format!("--packages {asked} needs a dpkg, rpm or apk database to name the packages, and")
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
    if opts.sysroot.is_host() {
        Ok(PathBuf::from("/"))
    } else {
        std::fs::canonicalize(opts.sysroot.path())
            .with_context(|| format!("reading {}", resolver::root_option(opts.sysroot.path())))
    }
}

// Who the database belongs to, in the messages: this host, the `--sysroot` root or the image.
fn database_owner(root: &Path) -> String {
    if resolver::is_host(root) {
        "this host".to_string()
    } else {
        resolver::root_option(root)
    }
}

/// What reads the package records of a pack.
pub(super) struct Readers {
    /// `--sbom`.
    pub(super) sbom: bool,
    /// `--scan`.
    pub(super) scan: bool,
    /// A severity that fails the pack, of `--scan-fail-on` or of a project's grype file.
    pub(super) gate: bool,
    /// Why the package records have no place in the image, if no `gate` failed the pack for that.
    pub(super) blocked: Option<String>,
    // The deprecations to print if grype turns out to have a limit of its own, which only its report tells.
    blind: Vec<String>,
}

impl Readers {
    pub(super) fn of(opts: &PackOptions) -> Self {
        Self {
            sbom: opts.sbom.is_some(),
            scan: opts.scan.is_some(),
            gate: opts.scan.is_some_and(|scan| scan.gate().is_some()),
            blocked: None,
            blind: Vec::new(),
        }
    }

    /// The deprecation of a scan gate that goes on when the default selection has no records
    /// (decision-184), where an explicit `sbom` or `image` fails already. Also for each of these
    /// selections that gets no package from a damaged rpm database (decision-242). Without a gate, it
    /// waits for [`Self::warn_of_own_limit`].
    pub(super) fn warn_of_blind_gate(&mut self, why: &str) {
        self.warn_of_gate("does not see the packages", why);
    }

    // `sees` is what the scan gate does.
    fn warn_of_gate(&mut self, sees: &str, why: &str) {
        let line = format!(
            "warning: the scan gate {sees}: {}. {WILL_FAIL}. Fix the cause, or set --packages report \
             to scan without them",
            why.trim_end_matches('.')
        );
        if self.gate {
            crate::stderr::once(format_args!("{line}"));
        } else {
            self.blind.push(line);
        }
    }

    /// Say what waited, for a scan whose grype has a limit of its own (decision-256).
    pub(super) fn warn_of_own_limit(self) {
        for line in self.blind {
            crate::stderr::once(format_args!("{line}"));
        }
    }

    // The same for a damaged rpm database. rpm can still name the owner of a file there, and then the
    // scan sees that package. It can miss an owner without a name.
    fn warn_of_damage(
        &mut self,
        damaged: Option<&str>,
        selection: PackagesSelection,
        owners: &Owners,
    ) {
        if let Some(why) = damaged.filter(|_| names_none(selection, owners)) {
            self.warn_of_blind_gate(why);
        }
    }

    // The same for what the lookup did not read beside an rpm database that names no package, although it
    // was asked about the C library (decision-293). A leftover database beside one that works does not count.
    fn warn_of_beside<'a>(&mut self, whys: impl Iterator<Item = &'a String>) {
        for why in whys {
            self.warn_of_blind_gate(&format!(
                "{why}, and rpm names no package, not even for the C library"
            ));
        }
    }

    // The same for a database in `root` that no `tool` here reads.
    fn warn_of_no_tool(&mut self, db: &str, tool: &str, root: &Path) {
        let of = if resolver::is_host(root) {
            String::new()
        } else {
            format!(" of {}", database_owner(root))
        };
        self.warn_of_blind_gate(&format!(
            "this host has no working `{tool}` to read the {db} database{of}"
        ));
    }
}

// Whether the scan needs the packages and gets none with a name.
fn names_none(selection: PackagesSelection, owners: &Owners) -> bool {
    let mut names = owners.packages.iter().map(|package| &package.name);
    selection.needs_records() && names.all(|name| crate::rpm::is_nameless(name))
}

fn a_database(kind: &str) -> String {
    let article = if kind == "rpm" { "an" } else { "a" };
    format!("{article} {kind} database")
}

// Why a lookup in `root` leaves out a database path that only this host has, from
// `packages::link_to_host` or `packages::apk_link_to_host`.
fn only_here((path, host): (PathBuf, PathBuf), root: &Path) -> String {
    // A link can spell a place in the root by its path on this host.
    let why = if host.starts_with(root) {
        "names nothing when it is read inside the root"
    } else {
        "is on this host and not in the root"
    };
    let [path, host] = display::printable_all([&path, &host]);
    format!("{path} leads through a link to {host}, which {why}")
}

// The warning, or the error of an explicit `sbom` or `image`, when the root has no database.
// `link` says why, if the one database of a root is behind a link.
fn nothing_to_read(
    selection: PackagesSelection,
    root: &Path,
    link: Option<String>,
    readers: &mut Readers,
) -> Result<Option<String>> {
    let asked = selection.records_label();
    let whose = &database_owner(root);
    let has_link = link.is_some();
    // No failure of an apk lookup is a deprecation (decision-243).
    let link = link.or_else(|| Some(only_here(packages::apk_link_to_host(root)?, root)));
    match link {
        Some(why) if selection.requires_records() => {
            let text = format!(
                "{} {why}. Put the real file or directory in its place, or remove {asked} from \
                 --packages to pack without it",
                needs_database(asked)
            );
            bail!(resolver::advice_on(root, text))
        }
        Some(why) => {
            // decision-293
            if selection.needs_records() && has_link {
                readers.warn_of_blind_gate(&why);
            }
            let text = format!(
                "--packages: {why}, so the report, the SBOM and the scan see no packages. Put the \
                 real file or directory in its place, or pack with --packages none"
            );
            Ok(Some(resolver::advice_on(root, text)))
        }
        None if selection.requires_records() => {
            bail!("{}", no_records_error(asked, whose))
        }
        None => Ok(selection.explicit.then(|| no_database_warning(whose))),
    }
}

// A database that this host has no tool for, with the tool.
type NoTool = Option<(&'static str, &'static str)>;

// What a lookup finds in a root.
struct Probed {
    database: Option<packages::Database>,
    // Without a database: whether there is an apk one, and the one that this host has no tool for.
    apk: bool,
    no_tool: NoTool,
    // A path that an I/O error hides, and if that is no deprecation.
    unread: Option<(resolver::Unread, bool)>,
}

fn probe(database: impl FnOnce() -> Option<packages::Database>, root: &Path) -> Probed {
    let (database, unread) = resolver::note_unread(database);
    let none = database.is_none();
    let (apk, unread_apk) = resolver::note_unread(|| none && packages::apk::has_database(root));
    let (no_tool, unread_other) =
        resolver::note_unread(|| none.then(|| packages::unread_database_in(root)).flatten());
    let unread = unread.map(|unread| (unread, false));
    let unread = unread.or(unread_other.map(|unread| (unread, apk)));
    Probed {
        database,
        apk,
        no_tool,
        unread: unread.or(unread_apk.map(|unread| (unread, true))),
    }
}

// The warning, or the error of an explicit `sbom` or `image`, for a path that an I/O error hides. It is
// no deprecation (`plain`) for an apk database, or beside one for an rpm database with no tool here
// (decision-243). A hidden dpkg `status` is one in each case, because it is read before the tool is
// looked for.
fn hidden(
    selection: PackagesSelection,
    (unread, plain): &(resolver::Unread, bool),
    readers: &mut Readers,
) -> Result<String> {
    let why = format!("{unread}, so the package lookup can miss packages");
    if selection.requires_records() {
        let asked = selection.records_label();
        bail!(
            "--packages {asked}: {why}. Fix the cause, or remove {asked} from --packages to pack \
             without it"
        );
    }
    if selection.needs_records() && !plain {
        readers.warn_of_gate("can miss packages", &unread.to_string());
    }
    Ok(format!("--packages: {why}"))
}

// The warning, or the error of an explicit `sbom` or `image`, when there is no database to read: the
// database that this host has no tool for, and `link` say why. `unread` got its own warning.
fn no_database(
    selection: PackagesSelection,
    root: &Path,
    (no_tool, link): (NoTool, Option<String>),
    unread: bool,
    readers: &mut Readers,
) -> Result<Option<String>> {
    let whose = database_owner(root);
    let Some((db, tool)) = no_tool else {
        // With one that cannot be read, "no database" can be wrong.
        if unread && link.is_none() && packages::apk_link_to_host(root).is_none() {
            return Ok(None);
        }
        return nothing_to_read(selection, root, link, readers);
    };
    let why = format!(
        "{whose} has {}, but this host has no `{tool}` to read it",
        a_database(db)
    );
    if selection.requires_records() {
        let asked = selection.records_label();
        bail!("{}", missing_tool_error(asked, &why, tool));
    }
    if selection.needs_records() {
        // The empty directory of an rpm database hides no package, but a link beside it can.
        if packages::holds_database(root) {
            readers.warn_of_no_tool(db, tool, root);
        } else if let Some(why) = link {
            readers.warn_of_blind_gate(&why);
        }
    }
    Ok(selection.explicit.then(|| {
        format!("--packages: {why}, so the report names no packages. Install {tool} on this host")
    }))
}

// Why a lookup in `database` does not see a dpkg database beside it.
fn dpkg_beside(database: &packages::Database, root: &Path) -> Option<String> {
    packages::misses_dpkg(database, root).then(|| {
        format!(
            "{} has a dpkg database beside the rpm one, but no `dpkg-query` here reads it",
            database_owner(root)
        )
    })
}

// What a lookup does not see, each a warning: the dpkg database that `dpkg` names, and what is behind the
// link that `link` names.
fn left_out(dpkg: Option<&str>, link: Option<&str>, root: &Path) -> Vec<String> {
    let dpkg = dpkg.map(|why| {
        format!(
            "--packages: {why}, so the report, the SBOM and the scan can miss its packages. With \
             dpkg-query, scratchsmith reads the dpkg database in place of the rpm one"
        )
    });
    let link = link.map(|why| {
        let text = format!(
            "--packages: {why}, so the report, the SBOM and the scan can miss packages. Put the real \
             file or directory in its place, or pack with --packages none"
        );
        resolver::advice_on(root, text)
    });
    dpkg.into_iter().chain(link).collect()
}

fn no_database_warning(whose: &str) -> String {
    format!("--packages: {whose} has no dpkg, rpm or apk database, so the report names no packages")
}

// What the lookup in an apk database does not see: one that this host has no tool for, and what is behind
// `link`. Each is a warning, and an error for an explicit `sbom` or `image`, as through 2.11.
fn beside_apk(
    selection: PackagesSelection,
    root: &Path,
    (no_tool, link): (NoTool, Option<String>),
) -> Result<Vec<String>> {
    // The empty directory of an rpm database hides no package.
    let no_tool = no_tool.filter(|_| packages::holds_database(root));
    let no_tool = no_tool.map(|(db, tool)| {
        let why = format!(
            "{} has {} beside the apk one, but no `{tool}` here reads it",
            database_owner(root),
            a_database(db)
        );
        (why, db, tool)
    });
    if selection.requires_records() {
        let asked = selection.records_label();
        let without = format!("or remove {asked} from --packages to pack without it");
        if let Some((why, _, tool)) = no_tool {
            bail!("--packages {asked}: {why}. Install {tool} on this host, {without}");
        }
        if let Some(why) = link {
            let text = format!(
                "--packages {asked}: {why}. Put the real file or directory in its place, {without}"
            );
            bail!(resolver::advice_on(root, text));
        }
        return Ok(Vec::new());
    }
    let mut warnings = left_out(None, link.as_deref(), root);
    warnings.extend(no_tool.map(|(why, db, tool)| {
        format!(
            "--packages: {why}, so the report, the SBOM and the scan can miss its packages. With \
             {tool}, scratchsmith reads the {db} database in place of the apk one"
        )
    }));
    Ok(warnings)
}

// The owners from an apk database. A failure only warns unless the user asked for records: through 2.11,
// each of these packs went on without the packages, and whether 3.0 fails one is open (decision-243).
fn lookup_apk(
    files: &[(PathBuf, PathBuf)],
    conventions: &[(&str, PathBuf)],
    selection: PackagesSelection,
    root: &Path,
    readers: &Readers,
    warnings: &mut Vec<String>,
) -> Result<Option<Owners>> {
    match packages::apk::owners(root, files, conventions) {
        Ok(owners) => Ok(Some(owners)),
        Err(err) if selection.requires_records() => Err(lookup_failed(selection, &err)),
        Err(err) => {
            let missed = selection.sbom.then(|| without_records(readers));
            warnings.push(failed_lookup(&err, missed));
            Ok(None)
        }
    }
}

// Ask the host which package owns each bundled file. `None` means "not known": the lookup
// is off, the host has no package database, or the lookup failed.
//
// How a host that cannot answer is treated depends on what was asked:
// - the default selection stays quiet. It is on for every pack with a JSON report, `--sbom` or
//   `--scan`, so it must not turn a pack that worked into one that fails, or nag on a host with
//   no package database. With a scan gate, or after the scan if grype has a limit of its own, a
//   missing tool, a failed lookup, failed records, a file at their path or, for some `--sysroot`
//   roots, on the way to it, no package from a damaged rpm database, and a database that an I/O error
//   hides print a deprecation. A failure of an apk lookup, or of its records, gives a plain warning
//   (decision-243), and so do the two hidden databases that `hidden` names. A dpkg database that is
//   not read beside an rpm one gives a plain warning for each selection, and so does a database path
//   that a link leads out of the root. A gate gets the deprecation too if no database is read, or if rpm names no package, not even for the
//   C library (decision-293). With no database to read, an explicit `sbom` or `image` fails as below,
//   and the error names the link;
// - an explicit `report` gets a warning, and the report says `null`;
// - an explicit `sbom` or `image` FAILS. The user asked for an SBOM or an image that
//   carries the package data, and shipping one without it would look the same from outside. That
//   includes a database that an I/O error hides, also a dpkg one beside an rpm one that is read
//   (decision-285), and any dpkg or rpm one that is not read beside an apk one. Beside a dpkg one that
//   is read, a hidden rpm one changes nothing. A damaged rpm database that names no package only
//   warns, with the same deprecation under a gate;
// - a default `sbom` whose records fail (rpm 4.11 has no `rpmdb --exportdb`) is turned off,
//   and the report still names the owners: rpm's are kept, dpkg's are looked up again. Only
//   rpm 4.11 goes quietly, if there is no scan gate and no limit of grype's own; any other cause
//   warns, since the SBOM and the scan see no packages.
//   Records that then cannot be made (an `--add-file` on their path, no host os-release, an
//   rpm database rpm cannot build) are left out with a warning in `finish_staging`, for the
//   same reason. So are records that need a directory where the image has a link or a file, but a
//   scan gate then fails the pack, and so does a limit of grype's own or a grype that does not
//   report its limit, except for the `--sysroot` roots where `stage_records_in` gives
//   `RecordsSkipped`. A write error in the output tree still fails the pack.
//
// `root` is where the database is read: the host's `/`, or the `--sysroot` root.
//
// `database` is a parameter so each of those is testable on any host. It is a function, so
// `--packages none` probes nothing: "looks nothing up" includes the probe.
//
// Returns the selection the rest of the pack goes by, beside the owners: a failed lookup of the
// default `sbom` above can turn it off, and the records staged later must follow that.
pub(super) fn lookup_owners(
    files: &[(PathBuf, PathBuf)],
    conventions: &[(&str, PathBuf)],
    selection: PackagesSelection,
    root: &Path,
    database: impl FnOnce() -> Option<packages::Database>,
    readers: &mut Readers,
    warnings: &mut Vec<String>,
) -> Result<(PackagesSelection, Option<Owners>)> {
    if !selection.any() {
        return Ok((selection, None));
    }
    let Probed {
        database,
        apk,
        no_tool,
        unread,
    } = probe(database, root);
    if let Some(unread) = &unread {
        warnings.push(hidden(selection, unread, readers)?);
    }
    let link = packages::link_to_host(database.as_ref(), root).map(|link| only_here(link, root));
    let Some(database) = database else {
        if apk {
            warnings.extend(beside_apk(selection, root, (no_tool, link))?);
            let owners = lookup_apk(files, conventions, selection, root, readers, warnings)?;
            return Ok((selection, owners));
        }
        let why_none = (no_tool, link);
        warnings.extend(no_database(
            selection,
            root,
            why_none,
            unread.is_some(),
            readers,
        )?);
        return Ok((selection, None));
    };
    let damaged = database.damaged.as_deref();
    warnings.extend(damaged.map(|why| format!("--packages: {why}")));
    let dpkg = dpkg_beside(&database, root);
    warnings.extend(left_out(dpkg.as_deref(), link.as_deref(), root));
    let owners = |records| packages::owners_in(&database, root, files, conventions, records);
    let found = owners(selection.needs_records());
    let missed = without_records(readers);
    let wanted_records = selection.sbom;
    // Only an explicit selection has `image`, so this is the default `sbom`. Any failure drops
    // the records, also when the text report has no `report`. When only the rpm records failed,
    // the owners are kept. Any other failure, dpkg's failed `-s` included, retries once without
    // the records. Both warn, also for a `-S` that fails only the first time, and only rpm 4.11
    // stays out of the report. A failure that repeats warns below.
    let (selection, found) = match found {
        Err(err) if selection.sbom && !selection.explicit => {
            let without = PackagesSelection {
                sbom: false,
                ..selection
            };
            let cause = lookup_cause(&err, " | ");
            let mut old_rpm = false;
            let found = match err.downcast::<packages::RecordsFailed>() {
                // Only the records failed: the owners are known, so the database is not asked again.
                Ok(failed) => {
                    old_rpm = failed.cause().is::<crate::rpm::NoExportdb>();
                    Ok(failed.owners)
                }
                Err(_) => owners(false),
            };
            if found.is_ok() {
                readers.warn_of_blind_gate(&format!("the package records failed: {cause}"));
                if !old_rpm {
                    // One line: the text report escapes a whole warning that holds a break.
                    warnings.push(format!(
                        "--packages: the package records failed, so {missed}: {cause}"
                    ));
                }
            }
            (without, found)
        }
        found => (selection, found),
    };
    let owners = match found {
        Ok(mut owners) => {
            warnings.append(&mut owners.missed);
            readers.warn_of_damage(damaged, selection, &owners);
            if names_none(selection, &owners) && packages::asks_rpm_for_libc(&database, root, files)
            {
                readers.warn_of_beside(dpkg.iter().chain(&link));
            }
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
            return Err(lookup_failed(selection, &err));
        }
        Err(err) => {
            if wanted_records {
                readers.warn_of_blind_gate(&failed_lookup(&err, None));
            }
            warnings.push(failed_lookup(&err, wanted_records.then_some(missed)));
            None
        }
    };
    Ok((selection, owners))
}

// The error of an explicit `sbom` or `image`.
fn lookup_failed(selection: PackagesSelection, err: &anyhow::Error) -> anyhow::Error {
    anyhow::anyhow!(
        "--packages {}: the package lookup failed: {}",
        selection.records_label(),
        lookup_cause(err, "\n  | ")
    )
}

// What a pack misses without the package records.
fn without_records(readers: &Readers) -> &'static str {
    match (readers.sbom, readers.scan) {
        (true, true) => "the SBOM has no package records, and the scan did not see the packages",
        (false, true) => "the scan did not see the packages",
        _ => "the SBOM has no package records",
    }
}

// One line: the text report escapes a whole warning that holds a line break.
fn failed_lookup(err: &anyhow::Error, missed: Option<&str>) -> String {
    let so = missed.map_or_else(String::new, |missed| format!(", so {missed}"));
    format!("package lookup failed{so}: {}", lookup_cause(err, " | "))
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

/// Fail if this pack will look packages up with `--packages-confine on` and this host cannot give
/// the limit. For a caller with slow work before the pack. The pack checks it too.
pub(crate) fn check_packages_confine(opts: &PackOptions) -> Result<()> {
    if opts.packages_confine == PackagesConfine::On {
        let reads_tree = opts.sbom.is_some() || opts.scan.is_some();
        let selection = drop_unread_sbom(opts.packages, reads_tree, &mut Vec::new());
        limits_tool_writes(opts, selection)?;
    }
    Ok(())
}

// Whether the tools of this lookup can write only in their private directory. Only a lookup in a
// `--sysroot` root has one, or the root of an image, also before it is pulled.
pub(super) fn limits_tool_writes(opts: &PackOptions, selection: PackagesSelection) -> Result<bool> {
    if !opts.names_root() || !selection.any() {
        return Ok(false);
    }
    packages::tool::limits_writes(opts.packages_confine)
}

/// The report's `packages` and `apk_packages` fields. At most one is set.
#[derive(Debug, Default)]
pub(super) struct Reported {
    pub(super) packages: Option<Vec<Package>>,
    pub(super) apk: Option<Vec<Package>>,
}

// `None` (JSON `null`) is "not reported": the output is off, or the host could not answer. An empty
// list is a real answer: the database was asked, and no package owns any bundled file. A gate must be
// able to tell the two apart. `type` in `packages` has a fixed set of words (COMPATIBILITY.md), so apk
// packages have a field of their own.
pub(super) fn report_packages(selection: PackagesSelection, owners: Option<Owners>) -> Reported {
    let Some(owners) = owners.filter(|_| selection.report) else {
        return Reported::default();
    };
    let apk = owners.is_apk();
    let list = Some(owners.packages);
    if apk {
        Reported {
            packages: None,
            apk: list,
        }
    } else {
        Reported {
            packages: list,
            apk: None,
        }
    }
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    fn readers(sbom: bool, scan: bool) -> Readers {
        Readers {
            sbom,
            scan,
            gate: false,
            blocked: None,
            blind: Vec::new(),
        }
    }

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

    #[test]
    fn a_failed_lookup_says_what_the_scan_and_the_sbom_miss() {
        let err = anyhow::anyhow!("no answer");
        for (readers, so) in [
            (
                readers(true, true),
                ", so the SBOM has no package records, and the scan did not see the packages",
            ),
            (
                readers(false, true),
                ", so the scan did not see the packages",
            ),
            (readers(true, false), ", so the SBOM has no package records"),
        ] {
            let said = failed_lookup(&err, Some(without_records(&readers)));
            assert_eq!(said, format!("package lookup failed{so}: no answer"));
        }
        // An explicit `report` asks for no records.
        assert_eq!(
            failed_lookup(&err, None),
            "package lookup failed: no answer"
        );
    }

    const SLOW_TOOL: &str = "SCRATCHSMITH_TEST_SLOW_TOOL";

    // The child half of the test below, which sets PATH, TMPDIR and the time limit.
    #[test]
    fn asks_a_slow_tool() {
        use crate::packages::PackagesOutput::{Image, Sbom};
        let Some(dir) = std::env::var_os(SLOW_TOOL).map(PathBuf::from) else {
            return;
        };
        let root = dir.join("root");
        let files = [(root.join("usr/lib/libc.so.6"), PathBuf::from("/x"))];
        let ask = |selection, warnings: &mut Vec<String>| {
            let database = || packages::database_in(&root, &[], false);
            let readers = &mut readers(true, true);
            lookup_owners(&files, &[], selection, &root, database, readers, warnings)
        };
        let mut warnings = Vec::new();
        let default = PackagesSelection::default();
        let (selection, owners) = ask(default, &mut warnings).unwrap();
        // Only the records come from rpmdb, so the owners are kept.
        let slow_records = dir.join("tools/rpmdb").exists();
        assert_eq!(owners.is_some(), slow_records);
        assert!(!selection.sbom);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        let failed = if slow_records {
            "--packages: the package records failed"
        } else {
            "package lookup failed"
        };
        let said = format!(
            "{failed}, so the SBOM has no package records, and the scan did not see the packages: "
        );
        assert!(warnings[0].starts_with(&said), "{warnings:?}");
        assert!(
            warnings[0].contains("did not finish within"),
            "{warnings:?}"
        );
        let way_out = ". To pack without the lookup, use --packages none";
        assert_eq!(warnings[0].matches(way_out).count(), 1, "{warnings:?}");
        for output in [Sbom, Image] {
            let explicit = PackagesSelection::from_outputs(&[output]).unwrap();
            let err = ask(explicit, &mut Vec::new()).unwrap_err().to_string();
            assert!(err.contains("did not finish within"), "{err}");
            assert_eq!(err.matches(way_out).count(), 1, "{err}");
        }
        assert_eq!(std::fs::read_dir(dir.join("tmp")).unwrap().count(), 0);

        // The same tool on the host's own database takes its time.
        let host = std::time::Instant::now();
        if dir.join("tools/rpm").exists() && !slow_records {
            let owners = packages::owners(packages::Manager::Rpm, &files, &[], false).unwrap();
            assert_eq!(owners.packages[0].name, "a");
            assert!(host.elapsed() > std::time::Duration::from_secs(2));
        }
    }

    // A tool that takes longer than the limit on the private copy of a root's database, for rpm,
    // rpmdb and dpkg-query.
    #[test]
    fn a_lookup_in_a_root_ends_at_its_time_limit() {
        let rpm = r#"case "$*" in
  "--eval "*) echo /var/lib/rpm ;;
  *"--whatprovides rpm") echo rpm ;;
  *) SLOW; printf 'a\t0\t1\t1\tx\ta-1-1.src.rpm\n' ;;
esac"#;
        let dpkg = r#"case "$*" in --version) ;; *) /bin/sleep 3 ;; esac"#;
        let slow = rpm.replace("SLOW", "/bin/sleep 3");
        let fast = rpm.replace("SLOW", ":");
        let sqlite = "var/lib/rpm/rpmdb.sqlite";
        for (tools, database) in [
            (&[("rpm", &*slow)][..], sqlite),
            (&[("rpm", &*fast), ("rpmdb", "/bin/sleep 3")], sqlite),
            (&[("dpkg-query", dpkg)], "var/lib/dpkg/status"),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let dir = std::fs::canonicalize(tmp.path()).unwrap();
            let database = dir.join("root").join(database);
            for made in [dir.join("tools"), dir.join("tmp")] {
                std::fs::create_dir(made).unwrap();
            }
            std::fs::create_dir_all(database.parent().unwrap()).unwrap();
            std::fs::write(&database, "x").unwrap();
            for (tool, script) in tools {
                let script = format!("#!/bin/sh\n{script}\n");
                crate::test_support::write_program(&dir.join("tools").join(tool), script);
            }
            let envs = [
                (SLOW_TOOL, dir.clone()),
                ("PATH", dir.join("tools")),
                ("TMPDIR", dir.join("tmp")),
                ("SCRATCHSMITH_TEST_LOOKUP_MS", PathBuf::from("1000")),
            ];
            let test = "pack::package_lookup::tests::asks_a_slow_tool";
            crate::test_support::rerun(test, envs).unwrap_or_else(|out| {
                panic!("{tools:?}: {}", String::from_utf8_lossy(&out.stderr))
            });
        }
    }

    const UNREAD: &str = "SCRATCHSMITH_TEST_UNREAD_DATABASE";

    // The child half of the test below, which sets PATH.
    #[test]
    fn looks_where_a_database_cannot_be_read() {
        use crate::packages::PackagesOutput::{Image, Report, Sbom};
        use crate::resolver::WALK_FAILS_AT;
        let Some(dir) = std::env::var_os(UNREAD).map(PathBuf::from) else {
            return;
        };
        let (root, host) = (dir.join("root"), Path::new("/"));
        let rpm = dir.join("rpm");
        let in_root = root.join(rpm.strip_prefix("/").unwrap());
        let tools = dir.join("tools");
        for db in [&rpm, &in_root] {
            std::fs::create_dir_all(db).unwrap();
            std::fs::write(db.join("rpmdb.sqlite"), "x").unwrap();
        }
        let status = "var/lib/dpkg/status";
        for in_root in ["var/lib/dpkg", "lib/apk/db"] {
            std::fs::create_dir_all(root.join(in_root)).unwrap();
        }
        let ask = |root: &Path, at: Option<PathBuf>, outputs: Option<&[_]>| {
            let selection = outputs.map_or_else(PackagesSelection::default, |outputs| {
                PackagesSelection::from_outputs(outputs).unwrap()
            });
            let mut warnings = Vec::new();
            let mut readers = readers(true, true);
            WALK_FAILS_AT.set(at);
            let database = || packages::database_in(root, &[], false);
            let all = &mut warnings;
            let found = lookup_owners(&[], &[], selection, root, database, &mut readers, all);
            WALK_FAILS_AT.set(None);
            let found = found.map(|(_, owners)| owners.is_some());
            let hidden = readers.blind.into_iter();
            let hidden = hidden
                .filter(|line| line.contains("can miss packages"))
                .collect();
            (found.map_err(|e| e.to_string()), warnings, hidden)
        };
        let told = |root: &Path, at: PathBuf, finds: bool, plain: bool| {
            let why = format!("{} cannot be read (", at.display());
            for (outputs, asked) in [(Sbom, "sbom"), (Image, "image")] {
                let (found, ..) = ask(root, Some(at.clone()), Some(&[Report, outputs]));
                let err = found.unwrap_err();
                assert!(
                    err.starts_with(&format!("--packages {asked}: {why}")),
                    "{err}"
                );
                assert!(
                    err.contains(&format!("remove {asked} from --packages")),
                    "{err}"
                );
            }
            for outputs in [None, Some(&[Report][..])] {
                let (found, warnings, hidden): (_, _, Vec<String>) =
                    ask(root, Some(at.clone()), outputs);
                assert_eq!(found, Ok(finds), "{at:?}");
                // decision-293. An apk database is no deprecation, and `report` asks for no records.
                let start = format!("warning: the scan gate can miss packages: {why}");
                let announced = usize::from(outputs.is_none() && !plain);
                assert_eq!(hidden.len(), announced, "{at:?}: {hidden:?}");
                let notice = |l: &String| l.starts_with(&start) && l.contains(WILL_FAIL);
                assert!(hidden.iter().all(notice), "{hidden:?}");
                // This host can have a dpkg database too, which nothing reads here.
                let why = format!("--packages: {why}");
                assert!(warnings.iter().any(|w| w.starts_with(&why)), "{warnings:?}");
                // TASK-1165
                let link = warnings.iter().any(|w| w.contains("leads through a link"));
                assert!(!link, "{warnings:?}");
            }
        };
        // No tool, so no database.
        told(&root, root.join(status), false, false);
        let installed = root.join("lib/apk/db/installed");
        told(&root, installed.clone(), false, true);
        // Beside an apk one that is read.
        std::fs::write(&installed, "P:a\nV:1\n\n").unwrap();
        told(&root, root.join(status), true, false);
        // Without rpm, only the search for a database with no tool looks there.
        told(&root, root.join("var/lib/rpm"), true, true);
        std::fs::remove_file(&installed).unwrap();
        // A database of rpm, beside a dpkg one that cannot be read.
        std::fs::rename(dir.join("rpm.sh"), tools.join("rpm")).unwrap();
        for root in [&*root, host] {
            assert_eq!(ask(root, None, Some(&[Sbom])).0, Ok(true), "{root:?}");
            told(root, root.join(status), true, false);
        }
        // The one of rpm.
        told(host, rpm.clone(), false, false);
        told(&root, in_root.clone(), false, false);
        // This rpm finds a package in each database.
        told(&root, in_root.join("rpmdb.sqlite"), true, false);
        // dpkg's comes first, so nothing is missing beside it.
        std::fs::rename(dir.join("dpkg.sh"), tools.join("dpkg-query")).unwrap();
        std::fs::write(root.join(status), "x").unwrap();
        for outputs in [None, Some(&[Sbom][..])] {
            let (found, warnings, hidden) = ask(&root, Some(in_root.clone()), outputs);
            assert_eq!((found, warnings, hidden), (Ok(true), vec![], vec![]));
        }
    }

    #[test]
    fn an_apk_database_that_cannot_be_read_is_told() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let installed = root.join("lib/apk/db/installed");
        std::fs::create_dir_all(installed.parent().unwrap()).unwrap();
        std::fs::write(&installed, "x").unwrap();
        assert_eq!(
            resolver::note_unread(|| packages::apk::has_database(&root)),
            (true, None)
        );
        resolver::META_FAILS_AT.set(Some(installed));
        let (_, unread) = resolver::note_unread(|| packages::apk::has_database(&root));
        resolver::META_FAILS_AT.set(None);
        let told = unread.unwrap().to_string();
        assert!(told.contains("installed cannot be read ("), "{told}");
    }

    // decision-285
    #[test]
    fn a_package_database_that_an_io_error_hides_fails_what_asked_for_records() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir(dir.join("tools")).unwrap();
        // The child has no `cat`, which `write_program` needs.
        let rpm = format!(
            "#!/bin/sh\ncase \"$1\" in --eval) echo '{}/rpm' ;; *) echo rpm ;; esac\n",
            dir.display()
        );
        for (tool, script) in [("rpm.sh", &*rpm), ("dpkg.sh", "#!/bin/sh\n")] {
            crate::test_support::write_program(&dir.join(tool), script);
        }
        let envs = [(UNREAD, dir.clone()), ("PATH", dir.join("tools"))];
        let test = "pack::package_lookup::tests::looks_where_a_database_cannot_be_read";
        crate::test_support::rerun(test, envs)
            .unwrap_or_else(|out| panic!("{}", String::from_utf8_lossy(&out.stderr)));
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
            &mut readers(false, false),
            &mut warnings,
        )
        .unwrap();
        assert_eq!(
            warnings,
            [
                "--packages: --sysroot /srv/root has no dpkg, rpm or apk database, so the \
                 report names no packages"
            ]
        );
        let image = PackagesSelection::from_outputs(&[Image]).unwrap();
        let err = lookup_owners(
            &[],
            &[],
            image,
            root,
            || None,
            &mut readers(false, false),
            &mut warnings,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("and --sysroot /srv/root has none"),
            "{err}"
        );
    }

    #[test]
    fn the_owner_of_a_database_is_named() {
        assert_eq!(database_owner(Path::new("/")), "this host");
        assert_eq!(database_owner(Path::new("/srv/r")), "--sysroot /srv/r");
    }

    #[test]
    fn the_no_database_errors_keep_their_full_text() {
        assert_eq!(
            no_records_error("sbom", "this host"),
            "--packages sbom needs a dpkg, rpm or apk database to name the packages, and this host \
             has none. Remove sbom from --packages to pack without it"
        );
        assert_eq!(
            no_records_error("image", "--sysroot /srv/r"),
            "--packages image needs a dpkg, rpm or apk database to name the packages, and --sysroot \
             /srv/r has none. Remove image from --packages to pack without it"
        );
        assert_eq!(
            missing_tool_error(
                "sbom",
                "this host has an rpm database, but this host has no `rpm` to read it",
                "rpm"
            ),
            "--packages sbom needs a dpkg, rpm or apk database to name the packages, and this host has \
             an rpm database, but this host has no `rpm` to read it. Install rpm on this host, or \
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
                &mut readers(false, false),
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
        let probe = || -> Option<packages::Database> { panic!("--packages none probed the host") };
        let result = lookup_owners(
            &[],
            &[],
            select(&[Off]),
            Path::new("/"),
            probe,
            &mut readers(false, false),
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
            assert!(
                err.contains(named) && err.contains("dpkg, rpm or apk"),
                "{err}"
            );
        }

        // "Not known" and "known to be none" must stay apart in the report.
        let on = PackagesSelection::default();
        let reported = |selection, owners| report_packages(selection, owners).packages;
        assert_eq!(reported(on, None), None);
        assert_eq!(reported(on, Some(Owners::default())), Some(vec![]));
        assert_eq!(reported(select(&[Image]), Some(Owners::default())), None);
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
        use crate::packages::PackagesOutput::{Report, Sbom};
        let (_tmp, root, host) = crate::resolver::tests::climbing_root();
        let db = host.join("apk/db/installed");
        std::fs::create_dir_all(db.parent().unwrap()).unwrap();
        std::fs::write(&db, b"").unwrap();
        std::fs::create_dir_all(root.join("lib")).unwrap();
        std::os::unix::fs::symlink("../d/apk", root.join("lib/apk")).unwrap();
        let report = PackagesSelection::from_outputs(&[Report]).unwrap();
        // TASK-1235. The link is named, and a gate gets no deprecation (decision-243).
        let why = format!(
            "{} leads through a link to {}, which is on this host and not in the root",
            root.join("lib/apk/db/installed").display(),
            db.display()
        );
        let warning = format!(
            "--packages: {why}, so the report, the SBOM and the scan see no packages. Put the real \
             file or directory in its place, or pack with --packages none"
        );
        for selection in [report, PackagesSelection::default()] {
            let mut warnings = Vec::new();
            let mut gate = readers(false, true);
            lookup_owners(
                &[],
                &[],
                selection,
                &root,
                || None,
                &mut gate,
                &mut warnings,
            )
            .unwrap();
            assert_eq!(warnings, [&*warning]);
            assert!(gate.blind.is_empty(), "{:?}", gate.blind);
        }
        let sbom = PackagesSelection::from_outputs(&[Sbom]).unwrap();
        let mut gate = readers(false, true);
        let err = lookup_owners(&[], &[], sbom, &root, || None, &mut gate, &mut Vec::new());
        let err = err.unwrap_err().to_string();
        assert!(err.contains(&why), "{err}");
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
            &mut readers(false, false),
            &mut warnings,
        )
        .unwrap();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("holds no package"), "{warnings:?}");
    }
}
