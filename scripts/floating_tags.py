#!/usr/bin/env python3
"""Tell release.yml which floating image tags a release may move (TASK-931).

``latest`` is true for the newest vX.Y.Z release: it may move :latest and :toolbox. ``minor`` is
true for the newest release of its own X.Y line: it may move :X.Y and :X.Y-toolbox. Without this
check, a re-run for an older release would move them back to it. A pre-release moves neither.

The answer is only as good as the list of releases, so the list must hold the release itself. GitHub
can be late with a release that it has just published, so ask a few times. With no good list this
fails, and the job stops before it pushes an image.

Usage: ``floating_tags.py vX.Y.Z >> "$GITHUB_OUTPUT"``, with ``gh`` logged in and ``GH_REPO`` set.

Exit codes: ``0`` done; ``1`` a tag that is no release tag, or no good list of releases.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import time

VERSION = re.compile(r"v([0-9]+)\.([0-9]+)\.([0-9]+)(-[0-9A-Za-z.-]+)?")
DELAYS = (5, 10, 20, 40)


def version(tag: str) -> tuple[int, ...] | None:
    """The numbers of a vX.Y.Z tag, or None for any other tag, a pre-release included."""
    found = VERSION.fullmatch(tag)
    return tuple(int(n) for n in found.groups()[:3]) if found and not found[4] else None


def floating(tag: str, releases: list[str]) -> tuple[bool, bool]:
    """Whether `tag` is the newest release of all, and the newest one of its X.Y line."""
    own = version(tag)
    if own is None:
        if VERSION.fullmatch(tag):
            return False, False
        raise ValueError(f"{tag!r} is not a release tag")
    known = [v for v in map(version, releases) if v is not None]
    if own not in known:
        raise LookupError(f"the list of {len(releases)} releases does not hold {tag}")
    return own == max(known), own == max(v for v in known if v[:2] == own[:2])


def published() -> list[str]:
    """The tag of each published release."""
    path = f"repos/{os.environ['GH_REPO']}/releases?per_page=100"
    command = ["gh", "api", "--paginate", path, "--jq", ".[] | select(.draft | not) | .tag_name"]
    return subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True).stdout.split()


def main(tag: str) -> int:
    for delay in (*DELAYS, None):
        try:
            latest, minor = floating(tag, published())
            break
        except (LookupError, subprocess.CalledProcessError) as error:
            print(f"No good list of releases: {error}", file=sys.stderr)
            if delay is None:
                print(f"::error::Cannot tell which release is newest, so {tag} moves no tag.", file=sys.stderr)
                return 1
            time.sleep(delay)
        except ValueError as error:
            print(f"::error::{error}", file=sys.stderr)
            return 1
    print(f"latest={str(latest).lower()}\nminor={str(minor).lower()}")
    print(f"{tag} may move :latest and :toolbox: {latest}; the tags of its X.Y line: {minor}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
