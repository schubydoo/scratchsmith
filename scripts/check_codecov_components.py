#!/usr/bin/env python3
"""Check that every source file under ``src/`` is in a component of ``codecov.yml``.

Codecov says nothing about a file that no component names: its coverage is only missing from
the per-module table. A file counts as covered when ``component_management:`` or ``ignore:``
lists it, or lists a folder above it with a trailing slash. A glob counts as nothing, because
Codecov's component matcher ignores ``**``. Stdlib only, so it reads YAML line by line, in the
block style that the file uses.

Exit codes: ``0`` every file is in the map; ``1`` one is not, and each is printed.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

CONFIG = "codecov.yml"
SECTIONS = ("component_management", "ignore")


def listed(text: str) -> set[str]:
    """Return the ``src/`` paths that the two sections list."""
    paths: set[str] = set()
    section = ""
    for line in text.splitlines():
        if key := re.match(r"([\w-]+):", line):
            section = key.group(1)
        item = re.match(r"""\s*- ["']?(src/[^"'\s]*)["']?\s*(?:#.*)?$""", line)
        if item and section in SECTIONS:
            paths.add(item.group(1))
    return paths


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    paths = listed((root / CONFIG).read_text("utf-8"))
    files = sorted(p.relative_to(root).as_posix() for p in (root / "src").rglob("*.rs"))
    folders = tuple(p for p in paths if p.endswith("/"))
    missing = [f for f in files if f not in paths and not f.startswith(folders)]
    for name in missing:
        print(f"FAIL {name} is in no component of {CONFIG}")
    if not files:
        print("FAIL no source files under src/")
    if missing or not files:
        return 1
    print(f"OK   {len(files)} source files are in the component map of {CONFIG}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
