#!/usr/bin/env python3
"""Check the changeset fragments, ``.changeset/*.md``, that knope turns into the changelog.

Each one needs the front matter ``default: <type>`` with a type that knope knows (``major``,
``minor``, ``patch`` and the extra sections of ``knope.toml``), because knope leaves another one out
of the changelog without an error. Then comes a heading, of any level. A
``.changeset/README.md`` aborts prepare-release. A ``security`` fragment whose heading says
"refuses", or that names the security exception or the missing deprecation cycle, must link to its
entry in ``docs/deprecations.md`` (COMPATIBILITY.md asks for the entry).
``check_markdown_links.py`` checks that the links in a fragment lead somewhere.

It cannot see a wrong type, such as a refusal filed as ``patch``, or a wrong statement.

Exit codes: ``0`` no fault; ``1`` a fault, and each one is printed.
"""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path

ENTRY = re.compile(r"/deprecations/#[\w-]+")
EXCEPTION = re.compile(
    r"\A[^\n]*(?<!no longer )\brefuses?\b|security\s+exception|deprecation\s+cycle", re.I
)


def faults(text: str, types: set[str]) -> list[str]:
    fragment = re.match(r"---\s*\ndefault: (\S+)\s*\n---\s*\n(.*)", text, re.S)
    if not fragment:
        return ["does not start with `---`, `default: <type>`, `---`"]
    kind, body = fragment[1], fragment[2]
    found = []
    if kind not in types:
        found.append(f"has the type `{kind}`; knope knows {', '.join(sorted(types))}")
    if not re.match(r"#{1,6} +\S", body):
        found.append("has no heading right after the front matter: write `#### <summary>`")
    if kind == "security" and EXCEPTION.search(body) and not ENTRY.search(body):
        found.append(
            "announces a security refusal, but links to no entry of the Deprecations page: add "
            "https://schubydoo.github.io/scratchsmith/latest/deprecations/#<entry>"
        )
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
        name = path.relative_to(root)
        if path.name == "README.md":
            found = ["aborts knope's prepare-release; remove it"]
        else:
            found = faults(path.read_text("utf-8"), types)
        for fault in found:
            print(f"FAIL {name} {fault}")
        failed = failed or bool(found)
    if failed:
        return 1
    print(f"OK   {len(fragments)} changeset fragments")
    return 0


if __name__ == "__main__":
    sys.exit(main())
