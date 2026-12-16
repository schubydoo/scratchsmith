#!/usr/bin/env python3
"""Lockfile-only fix for RustSec advisories and yanked crates, for rustsec-autofix.yml.

Usage: rustsec_autofix.py <out_dir>

For the workspace lockfile (Cargo.lock, which fuzz/ shares) it runs `cargo audit`, then
`cargo update -p <crate>@<locked version> --recursive` for every vulnerable, unsound or
yanked crate, then audits again. Renovate cannot do this: its OSV alerts cover direct deps only,
and a crate pinned only in a lockfile waits for the weekly lockFileMaintenance. A yank
matters because deny.toml sets `yanked = "deny"`, so one turns every PR red.

`--recursive` is required: without it, a fixed version that needs a newer locked dependency
is silently not selected, and cargo still exits 0 (url 2.5.9 and form_urlencoded 1.2.3).
An update can also move a later crate on the list, so a spec that is no longer locked is
skipped rather than updated.

`cargo update -p` stays inside the semver ranges that Cargo.toml allows, so it never
edits a manifest. Every advisory in the second audit is reported as remaining, never
forced: one whose fix needs a manifest change, and one that the update itself brought in.
A lockfile in which the update fixed nothing is restored, so it never makes a PR.

Writes into <out_dir>: `body.md` (PR body) and `summary.json` ({"fixed": [...], "remaining":
[...], "held": [...], "min_age_days": int, "aged": [...], "auto_merge": bool}; a yank shows as
`yanked:<crate>@<version>`). `aged` lists each version a yank-only update that passed the age
check moves to, with its publish time and age in days. `auto_merge` is false when the update
fixes only yanks, or moves a yanked crate in a lockfile where it fixes no advisory: a crate's
publisher can yank a version at will and so pick when this job moves the lockfile, onto a
release no person has looked at (TASK-320, decision-076). That PR waits for a person. A
lockfile that the update moves only for yanks is also held back, unchanged, while any version
the update added is younger than MIN_AGE_DAYS on crates.io, so a release that was published to
go with a yank has time to be looked at first (TASK-398, decision-082). A held yank is listed
in `held` with the day it clears. An advisory fix skips the age check and still auto-merges, so
a vulnerability fix is not held back. If an advisory in a crate that the shipped binary uses
was fixed, also writes `.changeset/<first advisory id>.md` in the repo. A crate that only the
fuzz harness uses (libfuzzer-sys) gets no fragment: fuzz/ never ships. The name is per advisory, so a later
run never overwrites an unreleased fragment from an earlier one. A yank alone writes no
fragment: it is no security fix.
"""

import datetime
import http.client
import json
import pathlib
import subprocess
import sys
import time
import tomllib
import urllib.parse
import urllib.request
from typing import NoReturn

WORKSPACES = (pathlib.Path("."),)
CHANGESETS = pathlib.Path(".changeset")
MIN_AGE_DAYS = 3
CRATES_IO = "https://crates.io/api/v1/crates"
# crates.io refuses API calls without a User-Agent that names the client.
USER_AGENT = "scratchsmith-rustsec-autofix (https://github.com/schubydoo/scratchsmith)"


def die(msg: str) -> NoReturn:
    sys.exit(f"rustsec_autofix: {msg}")


def audit(ws: pathlib.Path) -> list[dict]:
    """The vulnerable, unsound and yanked crates of one lockfile. Unmaintained is ignored."""
    # cargo audit exits 1 when it finds something, so the exit code is no error signal.
    # A run that produced no JSON is one. The advisory-db fetch flakes now and then
    # (AGENTS.md), so retry once before failing a scheduled run over it.
    for attempt in (1, 2):
        proc = subprocess.run(
            ["cargo", "audit", "--json", "--file", str(ws / "Cargo.lock")],
            capture_output=True,
            text=True,
            check=False,
        )
        try:
            report = json.loads(proc.stdout)
            # A yanked entry has the same `package` shape, with `advisory: null`. An
            # unsound entry has an advisory (deny.toml fails on it: `unsound = "all"`).
            warnings = report["warnings"]
            return (
                report["vulnerabilities"]["list"]
                + warnings.get("unsound", [])
                + warnings.get("yanked", [])
            )
        except json.JSONDecodeError:
            if attempt == 1:
                time.sleep(30)
    die(f"cargo audit on {ws / 'Cargo.lock'} gave no JSON:\n{proc.stderr}")


def locked(ws: pathlib.Path) -> set[tuple[str, str]]:
    """The (name, version) pairs that a workspace's lockfile holds now."""
    lock = tomllib.loads((ws / "Cargo.lock").read_text())
    return {(p["name"], p["version"]) for p in lock.get("package", [])}


def new_versions(
    before: set[tuple[str, str]], after: set[tuple[str, str]], name: str
) -> str:
    """The versions of `name` that the update added, or "removed" if it added none."""
    # Another locked major of the same crate (base64 0.22 and 0.23) is not what it moved to.
    added = sorted(v for n, v in after - before if n == name)
    return ", ".join(added) or "removed"


def published(name: str, version: str) -> datetime.datetime | None:
    """When crates.io says `name` `version` was published, or None if the lookup failed."""
    url = f"{CRATES_IO}/{urllib.parse.quote(name)}/{urllib.parse.quote(version)}"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            created = json.load(resp)["version"]["created_at"]
        return datetime.datetime.fromisoformat(created.replace("Z", "+00:00"))
    # URLError and TimeoutError are OSErrors; a body read can also raise HTTPException.
    except (OSError, http.client.HTTPException, KeyError, TypeError, ValueError) as e:
        print(f"::warning::could not read the publish time of {name} {version}: {e}")
        return None
    finally:
        # crates.io's crawler policy asks for at most one request a second.
        time.sleep(1)


def too_new(
    added: set[tuple[str, str]], now: datetime.datetime
) -> tuple[list[str], datetime.datetime, list[dict]]:
    """The added versions younger than MIN_AGE_DAYS, the time the newest one clears, and
    each added version with its publish time and age, for the PR body and summary.json.

    A version whose publish time cannot be read counts as too new: the check fails closed,
    and the next run tries again.
    """
    age = datetime.timedelta(days=MIN_AGE_DAYS)
    young: list[str] = []
    clears = now
    checked: list[dict] = []
    for name, version in sorted(added):
        when = published(name, version)
        checked.append(
            {
                "crate": name,
                "version": version,
                "published": when.strftime("%Y-%m-%d %H:%M UTC") if when else None,
                "age_days": round((now - when) / datetime.timedelta(days=1), 1)
                if when
                else None,
            }
        )
        if when is None:
            young.append(f"{name} {version} (publish time unknown)")
            clears = max(clears, now + age)
        elif now - when < age:
            young.append(f"{name} {version}")
            clears = max(clears, when + age)
    return young, clears, checked


def ident(v: dict) -> str:
    """The advisory ID, or for a yank (no advisory) the crate and version it covers."""
    if v.get("advisory"):
        return v["advisory"]["id"]
    return f"yanked:{v['package']['name']}@{v['package']['version']}"


def is_yank(r: dict) -> bool:
    return r["id"].startswith("yanked:")


def shipped() -> set[tuple[str, str]]:
    """The (name, version) pairs that the scratchsmith binary builds from, on any target."""
    proc = subprocess.run(
        [
            "cargo",
            "tree",
            "-p",
            "scratchsmith",
            "-e",
            "normal,build",
            "--target",
            "all",
            "--prefix",
            "none",
            "--format",
            "{p}",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        die(f"cargo tree failed:\n{proc.stderr}")
    pairs = set()
    for line in proc.stdout.splitlines():
        name, version = line.split()[:2]
        pairs.add((name, version.removeprefix("v")))
    return pairs


def row(ws: pathlib.Path, v: dict) -> dict:
    return {
        "workspace": str(ws),
        "id": ident(v),
        "crate": v["package"]["name"],
        "from": v["package"]["version"],
    }


def main() -> None:
    if len(sys.argv) != 2:
        die("usage: rustsec_autofix.py <out_dir>")
    out = pathlib.Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)

    fixed: list[dict] = []
    remaining: list[dict] = []
    held: list[dict] = []
    # Every version a yank-only update added, with its age, for an update that passed the
    # age check and so opens a PR (TASK-399). A held update is listed in `held` instead.
    aged: list[dict] = []
    now = datetime.datetime.now(datetime.timezone.utc)
    # Before any update, so a fixed crate is matched at the version that it had.
    ships = shipped()
    for ws in WORKSPACES:
        original = (ws / "Cargo.lock").read_text()
        before = audit(ws)
        locked_before = locked(ws)
        for pkg in sorted(
            {(v["package"]["name"], v["package"]["version"]) for v in before}
        ):
            spec = f"{pkg[0]}@{pkg[1]}"
            # A recursive update of an earlier crate can move this one too. cargo then finds
            # no package to match the spec and fails, though nothing is wrong, so skip it.
            if pkg not in locked(ws):
                print(f"{spec} in {ws} already moved with an earlier update")
                continue
            upd = subprocess.run(
                [
                    "cargo",
                    "update",
                    "--manifest-path",
                    str(ws / "Cargo.toml"),
                    "-p",
                    spec,
                    "--recursive",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if upd.returncode != 0:
                print(
                    f"::warning::cargo update -p {spec} --recursive in {ws} failed:\n{upd.stderr}"
                )
        # Everything the second audit finds is remaining, including an advisory that the
        # update brought in. Subtracting it from the first audit would drop that one.
        after = audit(ws)
        remaining += [row(ws, v) for v in after]
        after_ids = {ident(v) for v in after}
        locked_after = locked(ws)
        ws_rows = []
        for v in before:
            if ident(v) not in after_ids:
                r = row(ws, v)
                r["to"] = new_versions(locked_before, locked_after, r["crate"])
                ws_rows.append(r)
        # A lockfile moved only for yanks waits until every version the update added,
        # the yanked crate's and any dependency --recursive moved, is old enough. An
        # advisory fix in the same lockfile skips the age check, and so do its yanks.
        if ws_rows and all(is_yank(r) for r in ws_rows):
            young, clears, checked = too_new(locked_after - locked_before, now)
            if not young:
                aged += [{"workspace": str(ws), **c} for c in checked]
            else:
                until = clears.strftime("%Y-%m-%d %H:%M UTC")
                print(
                    f"::notice::holding the yank fix in {ws / 'Cargo.lock'} until {until}: "
                    f"younger than {MIN_AGE_DAYS} days: {', '.join(young)}"
                )
                for r in ws_rows:
                    r["until"] = until
                    r["young"] = young
                held += ws_rows
                ws_rows = []
        fixed += ws_rows
        # An update can move a crate and still fix nothing (the newer version is affected
        # too), or be held for age. Keep such a lockfile unchanged, so the workflow opens no
        # PR for it.
        if not ws_rows:
            (ws / "Cargo.lock").write_text(original)

    lines = [
        (
            "Automated by `rustsec-autofix.yml`. It ran `cargo update -p <crate>@<version> "
            "--recursive` for each RustSec advisory and yanked crate in the lockfiles, so the crate's own "
            "dependencies can move too. Only lockfiles changed: no `Cargo.toml` edits, and "
            "every update stays within the semver ranges that the manifests allow."
        ),
        "",
        "| Lockfile | Advisory | Crate | From | To |",
        "|---|---|---|---|---|",
    ]
    for r in sorted(fixed, key=lambda r: (r["workspace"], r["id"])):
        lock = "Cargo.lock" if r["workspace"] == "." else f"{r['workspace']}/Cargo.lock"
        if is_yank(r):
            what = "yanked"
        else:
            what = f"[{r['id']}](https://rustsec.org/advisories/{r['id']})"
        lines.append(f"| `{lock}` | {what} | {r['crate']} | {r['from']} | {r['to']} |")
    # A yank moves a lockfile only alongside an advisory fix in that same lockfile.
    advisory_locks = {r["workspace"] for r in fixed if not is_yank(r)}
    auto_merge = bool(advisory_locks) and all(
        r["workspace"] in advisory_locks for r in fixed if is_yank(r)
    )
    if fixed and not auto_merge:
        what = (
            "fixes only yanked crates"
            if not advisory_locks
            else "moves a yanked crate in a lockfile where it fixes no advisory"
        )
        lines += [
            "",
            (
                f"This update {what}, so it does not merge by itself: a crate's publisher can "
                "yank a version to make this job move the lockfile. Check the new versions "
                "before you merge it."
            ),
        ]
    if aged:
        lines += [
            "",
            (
                f"Each version this yank fix moves to is at least {MIN_AGE_DAYS} days old on "
                "crates.io:"
            ),
            "",
            "| Lockfile | Crate | Version | Published | Age when checked (days) |",
            "|---|---|---|---|---|",
        ]
        for a in sorted(aged, key=lambda a: (a["workspace"], a["crate"], a["version"])):
            lock = (
                "Cargo.lock"
                if a["workspace"] == "."
                else f"{a['workspace']}/Cargo.lock"
            )
            lines.append(
                f"| `{lock}` | {a['crate']} | {a['version']} | {a['published']} "
                f"| {a['age_days']} |"
            )
    if held:
        lines += [
            "",
            (
                f"Held back, unchanged, until every new version is {MIN_AGE_DAYS} days old "
                "on crates.io (a yank fix waits so that a release made to go with a yank "
                "can be looked at first):"
            ),
            "",
        ]
        lines += [
            f"- {r['id']} in `{r['workspace']}`: until {r['until']} ({'; '.join(r['young'])})"
            for r in sorted(held, key=lambda r: (r["workspace"], r["id"]))
        ]
    if remaining:
        lines += [
            "",
            (
                "Still in the lockfiles after the update (needs a manifest change, no "
                "newer release is in range, or the update brought it in):"
            ),
            "",
        ]
        lines += [
            f"- {r['id']}: {r['crate']} {r['from']} in `{r['workspace']}`"
            for r in sorted(remaining, key=lambda r: (r["workspace"], r["id"]))
        ]
    (out / "body.md").write_text("\n".join(lines) + "\n")

    main_fixed = [
        r for r in fixed if (r["crate"], r["from"]) in ships and not is_yank(r)
    ]
    if main_fixed:
        ids = sorted({r["id"] for r in main_fixed})
        crates = sorted({f"{r['crate']} {r['to']}" for r in main_fixed})
        # knope consumes every fragment at release, so the directory can be absent.
        CHANGESETS.mkdir(exist_ok=True)
        (CHANGESETS / f"{ids[0].lower()}.md").write_text(
            "---\ndefault: security\n---\n\n"
            f"#### Dependency update for {', '.join(ids)}\n\n"
            f"A lockfile update ({', '.join(crates)}) fixes {', '.join(ids)}.\n"
        )

    summary = {
        "fixed": sorted({r["id"] for r in fixed}),
        "remaining": sorted({r["id"] for r in remaining}),
        "held": sorted({f"{r['id']} until {r['until']}" for r in held}),
        "min_age_days": MIN_AGE_DAYS,
        "aged": sorted(aged, key=lambda a: (a["workspace"], a["crate"], a["version"])),
        "auto_merge": auto_merge,
    }
    (out / "summary.json").write_text(json.dumps(summary))
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
