#!/usr/bin/env python3
"""Verify, or with ``--fix`` refresh, the release-asset sha256 pinned next to a version.

``.github/workflows/security.yml`` pins arbitre by ``ARBITRE_VERSION`` and by the
sha256 of the downloaded tarball (``sha256sum -c`` fails the job on a mismatch). The
``pack real tools`` job in ``.github/workflows/ci.yml`` pins ruff, uv and duckdb the same way,
and its ``usage diff`` job pins usage. ``.github/actions/install-knope/action.yml`` pins knope,
``.github/actions/install-syft/action.yml`` pins syft, and
``.github/actions/install-grype/action.yml`` pins grype.
``.github/actions/install-zig/action.yml`` pins zig, once for each architecture.
Renovate bumps the version through the ``# renovate:`` annotation, but it cannot rewrite the sha256:
the ``github-releases`` datasource exposes the git-tag commit, not the asset's file hash.
GitHub publishes a per-asset SHA-256 (the ``digest`` field of a release asset), so this
script reads that digest and compares it with the pin. For zig it reads ``ZIG_INDEX``, because
the zig tarballs are not GitHub release assets.

The comment after a hash (``# for 1.2.3``) names the version that the hash was taken for. It tells
a version bump from a hash that is wrong for its own version: if the pinned version is still that
one and the digest differs, upstream replaced the asset of a published release, or someone mistyped
the pin. Then both modes fail, and ``--fix`` writes nothing, so the old hash stays and the job that
downloads the asset fails too.

* verify (default): a stale hash or comment fails and the script prints the correct value. The
  ``binary-dep-pins`` workflow runs this mode.
* ``--fix``: the hash and the comment of a bumped version are rewritten in place. The self-hosted Renovate CE runs this as a
  ``postUpgradeTask`` (see ``schubydoo/renovate-config``), so the new hash lands in the
  same commit as the version bump.

Every pin must be verified against a published digest. A fetch error, a missing asset, or
an asset with no published digest fails in both modes, so a bump that cannot be verified
never passes. Stdlib only: the postUpgradeTask runs a bare ``python3`` with no virtualenv.
Ported from clauster's ``scripts/check_binary_dep_pins.py`` (the workflow-pin half only).

Exit codes: ``0`` every pin matches (or, with ``--fix``, now matches); ``1`` a pin is stale
(verify mode), its hash is wrong for its own version, or it could not be fetched, located, parsed,
or verified.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import sys
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

ZIG_INDEX = "https://ziglang.org/download/index.json"


@dataclass(frozen=True)
class WorkflowPin:
    """One ``*_VERSION`` + ``*_SHA256`` release-asset pin in a workflow or composite action."""

    path: str  # workflow or action file, relative to the repo root
    owner: str
    repo: str
    version_re: re.Pattern[str]  # one group: the pinned version
    sha_re: re.Pattern[str]  # two groups: the pinned 64-hex sha256, the version it is for
    tag: Callable[[str], str]  # version -> release tag
    asset: Callable[[str], str]  # version -> downloaded asset name


PINS: tuple[WorkflowPin, ...] = (
    # The version is bare ("3.1.0"), so the tag is "v" + version. The asset name matches
    # the archive that the workflow's run-script downloads.
    WorkflowPin(
        path=".github/workflows/security.yml",
        owner="jdx",
        repo="arbitre",
        version_re=re.compile(r'ARBITRE_VERSION:\s*"([^"]+)"'),
        sha_re=re.compile(r'ARBITRE_SHA256:\s*"([0-9a-f]{64})" # for (\S+)'),
        tag=lambda v: f"v{v}",
        asset=lambda v: f"arbitre_{v}_linux_amd64.tar.gz",
    ),
    # The three tools the `pack real tools` job in ci.yml packs and runs.
    WorkflowPin(
        path=".github/workflows/ci.yml",
        owner="astral-sh",
        repo="ruff",
        version_re=re.compile(r'RUFF_VERSION:\s*"([^"]+)"'),
        sha_re=re.compile(r'RUFF_SHA256:\s*"([0-9a-f]{64})" # for (\S+)'),
        tag=lambda v: v,
        asset=lambda v: "ruff-x86_64-unknown-linux-gnu.tar.gz",
    ),
    WorkflowPin(
        path=".github/workflows/ci.yml",
        owner="astral-sh",
        repo="uv",
        version_re=re.compile(r'UV_VERSION:\s*"([^"]+)"'),
        sha_re=re.compile(r'UV_SHA256:\s*"([0-9a-f]{64})" # for (\S+)'),
        tag=lambda v: v,
        asset=lambda v: "uv-x86_64-unknown-linux-gnu.tar.gz",
    ),
    WorkflowPin(
        path=".github/workflows/ci.yml",
        owner="duckdb",
        repo="duckdb",
        version_re=re.compile(r'DUCKDB_VERSION:\s*"([^"]+)"'),
        sha_re=re.compile(r'DUCKDB_SHA256:\s*"([0-9a-f]{64})" # for (\S+)'),
        tag=lambda v: f"v{v}",
        asset=lambda v: "duckdb-cli-linux-amd64.tar.gz",
    ),
    # The CLI of the `usage diff` job in ci.yml. Its version follows the usage-lib pin in
    # Cargo.toml.
    WorkflowPin(
        path=".github/workflows/ci.yml",
        owner="jdx",
        repo="usage",
        version_re=re.compile(r'USAGE_VERSION:\s*"([^"]+)"'),
        sha_re=re.compile(r'USAGE_SHA256:\s*"([0-9a-f]{64})" # for (\S+)'),
        tag=lambda v: f"v{v}",
        asset=lambda v: "usage-x86_64-unknown-linux-musl.tar.gz",
    ),
    # The release tool, which runs with the release App token. Its tags are "knope/v" + version.
    WorkflowPin(
        path=".github/actions/install-knope/action.yml",
        owner="knope-dev",
        repo="knope",
        version_re=re.compile(r'KNOPE_VERSION:\s*"([^"]+)"'),
        sha_re=re.compile(r'KNOPE_SHA256:\s*"([0-9a-f]{64})" # for (\S+)'),
        tag=lambda v: f"knope/v{v}",
        asset=lambda v: "knope-x86_64-unknown-linux-musl.tgz",
    ),
    # The scanner, which runs in the `pack real tools` job and in the action's self-test.
    WorkflowPin(
        path=".github/actions/install-grype/action.yml",
        owner="anchore",
        repo="grype",
        version_re=re.compile(r'GRYPE_VERSION:\s*"([^"]+)"'),
        sha_re=re.compile(r'GRYPE_SHA256:\s*"([0-9a-f]{64})" # for (\S+)'),
        tag=lambda v: f"v{v}",
        asset=lambda v: f"grype_{v}_linux_amd64.tar.gz",
    ),
    # The SBOM tool, which runs in the release's assemble job and in the tests.
    WorkflowPin(
        path=".github/actions/install-syft/action.yml",
        owner="anchore",
        repo="syft",
        version_re=re.compile(r'SYFT_VERSION:\s*"([^"]+)"'),
        sha_re=re.compile(r'SYFT_SHA256:\s*"([0-9a-f]{64})" # for (\S+)'),
        tag=lambda v: f"v{v}",
        asset=lambda v: f"syft_{v}_linux_amd64.tar.gz",
    ),
    # The linker of the release binaries, which are built for both architectures.
    WorkflowPin(
        path=".github/actions/install-zig/action.yml",
        owner="ziglang",
        repo="zig",
        version_re=re.compile(r'ZIG_VERSION:\s*"([^"]+)"'),
        sha_re=re.compile(r'ZIG_SHA256_X86_64:\s*"([0-9a-f]{64})" # for (\S+)'),
        tag=lambda v: v,
        asset=lambda v: f"zig-x86_64-linux-{v}.tar.xz",
    ),
    WorkflowPin(
        path=".github/actions/install-zig/action.yml",
        owner="ziglang",
        repo="zig",
        version_re=re.compile(r'ZIG_VERSION:\s*"([^"]+)"'),
        sha_re=re.compile(r'ZIG_SHA256_AARCH64:\s*"([0-9a-f]{64})" # for (\S+)'),
        tag=lambda v: v,
        asset=lambda v: f"zig-aarch64-linux-{v}.tar.xz",
    ),
)


def ending(sha: str, version: str) -> str:
    """Return the end of a ``*_SHA256`` line: the hash and the version it is for."""
    return f'"{sha}" # for {version}'


def fetch_release(owner: str, repo: str, tag: str) -> dict:
    """Return the GitHub release JSON for ``owner/repo`` at ``tag`` (raises on failure).

    For zig, return the entry of ``ZIG_INDEX`` in the same shape.
    """
    if owner == "ziglang":
        with urllib.request.urlopen(ZIG_INDEX, timeout=30) as resp:  # noqa: S310 - fixed https host
            return zig_release(json.load(resp), tag)
    api = f"https://api.github.com/repos/{owner}/{repo}/releases/tags/{tag}"
    req = urllib.request.Request(api, headers={"Accept": "application/vnd.github+json"})  # noqa: S310
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 - fixed https api host
        return json.load(resp)


def zig_release(index: dict, version: str) -> dict:
    """Return ``version`` of zig's download index in the shape of a GitHub release."""
    if version not in index:
        raise ValueError(f"{ZIG_INDEX} has no version {version}")
    entry = index[version]
    files = [f for f in entry.values() if isinstance(f, dict) and "tarball" in f]
    assets = [
        {
            "name": f["tarball"].rsplit("/", 1)[-1],
            "digest": f"sha256:{f['shasum']}" if f.get("shasum") else None,
            "updated_at": entry.get("date"),
        }
        for f in files
    ]
    return {"assets": assets}


def resolve(pin: WorkflowPin, root: Path) -> tuple[str, str, str]:
    """Return ``(status, detail, current)`` for one pin.

    ``status`` is ``ok`` (``detail`` is empty), ``mismatch`` (``detail`` is the new end of the
    hash line), or ``error`` (``detail`` says why the pin could not be verified; this includes a
    wrong hash and an asset with no published digest). ``current`` is the end of the hash line now.
    It is empty when the pin could not be read.
    """
    try:
        text = (root / pin.path).read_text(encoding="utf-8")
    except OSError as exc:
        return "error", f"could not read {pin.path}: {exc}", ""
    vmatch, smatch = pin.version_re.search(text), pin.sha_re.search(text)
    if vmatch is None or smatch is None:
        return "error", f"could not find the VERSION/SHA256 pin and its '# for' in {pin.path}", ""
    version, (pinned, pinned_for) = vmatch.group(1), smatch.groups()
    current = ending(pinned, pinned_for)
    tag, asset_name = pin.tag(version), pin.asset(version)
    try:
        release = fetch_release(pin.owner, pin.repo, tag)
    except (OSError, http.client.HTTPException, ValueError) as exc:
        # OSError covers urllib.error.URLError/HTTPError and timeouts, HTTPException covers a
        # truncated or dropped response, and ValueError covers malformed JSON.
        return "error", f"could not fetch {pin.owner}/{pin.repo}@{tag}: {exc}", current
    assets = [a for a in release.get("assets", []) if isinstance(a, dict)]
    asset = next((a for a in assets if a.get("name") == asset_name), None)
    if asset is None:
        return "error", f"release {tag} has no asset named {asset_name}", current
    digest = asset.get("digest")
    if not (isinstance(digest, str) and digest.startswith("sha256:")):
        return (
            "error",
            f"no sha256 is published for {asset_name}; set the *_SHA256 by hand "
            "from the project's own checksums",
            current,
        )
    published = digest.removeprefix("sha256:")
    if re.fullmatch(r"[0-9a-f]{64}", published) is None:
        return "error", f"the sha256 published for {asset_name} is malformed: {digest!r}", current
    if published != pinned and version == pinned_for:
        return (
            "error",
            f"the hash is not the one published for {asset_name} of {tag}, and its "
            "comment says that it was taken for this version. It is not rewritten\n"
            f"       pinned:    {pinned}\n"
            f"       published: {published} (asset last changed {asset.get('updated_at')})\n"
            "       either the pin was mistyped (see its git history), or upstream replaced the "
            "asset: find out which before you change the pin by hand",
            current,
        )
    if (published, version) == (pinned, pinned_for):
        return "ok", "", current
    return "mismatch", ending(published, version), current


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--fix",
        action="store_true",
        help="rewrite the sha256 of a bumped version in place; a hash that is wrong for the version "
        "it was taken for is refused, never rewritten",
    )
    args = parser.parse_args(argv)
    root = Path(__file__).resolve().parent.parent

    failures = 0
    fixes: list[tuple[WorkflowPin, str]] = []
    for pin in PINS:
        status, detail, current = resolve(pin, root)
        where = f"{pin.path} ({pin.owner}/{pin.repo}, {pin.sha_re.pattern.split(':')[0]})"
        if status == "ok":
            print(f"OK   {where}: sha256 matches the published digest")
        elif status == "error":
            print(f"FAIL {where}: {detail}")
            failures += 1
        elif args.fix:
            fixes.append((pin, detail))
            print(f"FIX  {where}: sha256\n       was:  {current}\n       now:  {detail}")
        else:
            # The hash is a stale one, or only its comment is.
            same_hash = current.split(" # for ")[0] == detail.split(" # for ")[0]
            what = "the hash is right, but not its '# for' comment" if same_hash else "stale sha256"
            print(
                f"FAIL {where}: {what}\n"
                f"       pinned:    {current}\n"
                f"       published: {detail}   <- end the *_SHA256 line in this file with this"
            )
            failures += 1

    if fixes and failures:
        # All or nothing: never write a subset while another pin failed to verify.
        print(f"SKIP not rewriting {len(fixes)} pin(s): {failures} pin(s) failed")
    elif fixes:
        # Rewrite each hash through the regex that located it, so only the *_SHA256 value
        # and its comment change. Build every new file text before writing any file.
        updated: dict[Path, str] = {}
        for pin, new in fixes:
            path = root / pin.path
            text = updated.get(path) or path.read_text(encoding="utf-8")
            match = pin.sha_re.search(text)
            if match is None:
                print(f"FAIL could not locate the SHA256 pin in {pin.path} to rewrite")
                return 1
            updated[path] = text[: match.start(1) - 1] + new + text[match.end(2) :]
        for path, text in updated.items():
            path.write_text(text, encoding="utf-8")
        print(f"wrote {len(fixes)} refreshed sha256 pin(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
