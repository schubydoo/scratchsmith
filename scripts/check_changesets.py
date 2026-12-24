#!/usr/bin/env python3
"""Check the changeset fragments, ``.changeset/*.md``, that knope turns into the changelog.

Each needs the front matter ``default: <type>``, with a type of knope or ``knope.toml``, and then a
heading. ``.changeset/README.md`` must not exist, because it aborts prepare-release. A ``security``
fragment that seems to announce a refusal, with no link to its Deprecations entry, gets a note.
Exit codes: ``0`` no fault; ``1`` a fault, and each one is printed.
"""

from __future__ import annotations

import os
import re
import sys
import tomllib
from pathlib import Path

ENTRY = re.compile(r"/(?:deprecations|security-changes)/#[\w-]+")
REFUSAL = re.compile(r"\A[^\n]*\brefuses?\b|security\s+exception|deprecation\s+cycle", re.I)
NOTE = "::warning::" if os.environ.get("GITHUB_ACTIONS") == "true" else "NOTE "


def faults(name: str, text: str, types: set[str]) -> list[str]:
    fragment = re.match(r"---\s*\ndefault: (\S+)\s*\n---\s*\n(.*)", text, re.S)
    if not fragment:
        return ["does not start with `---`, `default: <type>`, `---`"]
    kind, body = fragment[1], fragment[2]
    found = []
    if kind not in types:
        found.append(f"has the type `{kind}`; knope knows {', '.join(sorted(types))}")
    if not re.match(r"#{1,6} +\S", body):
        found.append("has no heading right after the front matter: write `#### <summary>`")
    if kind == "security" and REFUSAL.search(body) and not ENTRY.search(body):
        print(f"{NOTE}{name} seems to announce a refusal, but links to no Deprecations entry")
    return found


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    config = tomllib.loads((root / "knope.toml").read_text("utf-8"))
    extra = config["package"]["extra_changelog_sections"]
    types = {"major", "minor", "patch"}.union(*(section["types"] for section in extra))
    # The release branch has no fragments, so an empty or missing folder is no fault.
    fragments = sorted((root / ".changeset").glob("*.md"))
    failed = False
    for path in fragments:
        name = path.relative_to(root).as_posix()
        if path.name == "README.md":
            found = ["aborts knope's prepare-release; remove it"]
        else:
            found = faults(name, path.read_text("utf-8"), types)
        for fault in found:
            print(f"FAIL {name} {fault}")
        failed = failed or bool(found)
    if failed:
        return 1
    print(f"OK   {len(fragments)} changeset fragments")
    return 0


if __name__ == "__main__":
    sys.exit(main())
