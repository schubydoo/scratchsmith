#!/usr/bin/env python3
"""Check that no write to $GITHUB_OUTPUT or $GITHUB_ENV can set a second name.

The runner reads these files line by line, so a line break in the value of ``name=value`` starts a
new entry. Each write in a workflow, an action or a shell script must therefore be one of these:

* ``echo`` or ``printf`` with fixed text: ``echo "run=true"``.
* A value between two lines of a random marker, in one ``{ ... } >> "$GITHUB_OUTPUT"`` group, with
  the marker set in the same step::

      marker="$(cat /proc/sys/kernel/random/uuid)"
      {
        echo "name<<$marker"
        printf '%s\\n' "$value"
        echo "$marker"
      } >> "$GITHUB_OUTPUT"

* Any other line with the comment ``# safe-output: <why it has no line break>`` right above it. The
  script does not judge the reason. A reviewer must.

A write in another form fails, because the script cannot read it. It does not see a write inside a
Python script or in the code of an action from another repository.

Exit codes: ``0`` every write is right; ``1`` one is not, and each is printed.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

FILES = (
    "action.y*ml",
    ".github/workflows/*.y*ml",
    ".github/actions/**/action.y*ml",
    "scripts/*.sh",
    "install.sh",
)

MENTION = re.compile(r"GITHUB_(?:OUTPUT|ENV)\b|\bgithub\.(?:output|env)\b")
WRITE = re.compile(r"""^(.*?)\s*(?:>>|\|\s*tee\s+-a)\s*"?\$\{?GITHUB_(?:OUTPUT|ENV)\b\}?"?(?=\s*(?:;|$)|\s+#)""")
REASON = re.compile(r"^#\s*safe-output:\s*\S")
# Only the last command of a line goes to the file, so other commands may stand before it.
BEFORE = r"^(?:.*(?:[;&|)]|\b(?:then|else|do))\s+)?"
# GitHub replaces ${{ }} before the shell runs, so quotes do not make it fixed text.
FIXED = r"""(?:echo|printf)\s+(?:"[^"$`]*"|'(?:(?!\$\{\{)[^'])*'|[\w=.:/-]+)$"""
OPEN = re.compile(r"""^echo\s+"[\w-]+<<\$\{?(\w+)\}?"$""")
RANDOM = r"""="?[\w-]*\$\(.*(?:/random/uuid|/dev/urandom|\buuidgen\b|\bopenssl rand\b)"""
RUN = re.compile(r"^\s*(?:- )?run:\s")


def reasoned(lines: list[str], at: int) -> bool:
    """Whether the comment right above line `at` gives the reason."""
    while at > 0 and lines[at - 1].startswith("#"):
        at -= 1
        if REASON.match(lines[at]):
            return True
    return False


def check(name: str, text: str) -> tuple[list[str], int]:
    """Return the errors of one file and the number of its writes."""
    raw = text.splitlines()
    lines = [re.sub(r"^(?:- )?run:\s+", "", line.strip()) for line in raw]
    errors: list[str] = []
    writes = 0

    def fault(at: int, why: str) -> None:
        errors.append(f"{name}:{at + 1}: {why}: {lines[at]}")

    def random(marker: str, at: int) -> bool:
        """Whether the last line of this step above `at` that names the marker sets it at random."""
        for n in range(at - 1, -1, -1):
            if not lines[n].startswith("#") and re.search(rf"(?<![\w${{]){marker}\b", lines[n]):
                return re.match(marker + RANDOM, lines[n]) is not None
            if RUN.match(raw[n]):
                break
        return False

    def group(first: int, last: int) -> None:
        marker, opened = "", 0
        for at in range(first, last):
            line = lines[at]
            if marker:
                if re.fullmatch(rf'echo\s+"\$\{{?{marker}\}}?"', line):
                    marker = ""
                elif not line.startswith("#") and re.search(rf"(?<![\w${{]){marker}\b", line):
                    fault(at, "this line changes the marker")
            elif found := OPEN.match(line):
                marker, opened = found[1], at
                if not random(marker, at):
                    fault(at, "the marker is not random")
            elif line and not line.startswith("#") and not re.match(FIXED, line) and not reasoned(lines, at):
                fault(at, "the value can hold a line break")
        if marker:
            fault(opened, "no line ends this value")

    for at, line in enumerate(lines):
        if line.startswith("#") or not MENTION.search(line):
            continue
        writes += 1
        write = WRITE.match(line)
        if write is None or len(MENTION.findall(line)) != 1:
            fault(at, "the check cannot read this use")
        elif write[1] == "}":
            indent = raw[at][: raw[at].index("}")]
            first = next((n for n in range(at - 1, -1, -1) if raw[n] == indent + "{"), None)
            if first is None:
                fault(at, "the check cannot find the start of this group")
            else:
                group(first + 1, at)
        elif not re.match(BEFORE + FIXED, write[1]) and not reasoned(lines, at):
            fault(at, "the value can hold a line break")
    return errors, writes


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    errors: list[str] = []
    total = 0
    for pattern in FILES:
        for path in sorted(root.glob(pattern)):
            found, writes = check(path.relative_to(root).as_posix(), path.read_text("utf-8"))
            errors += found
            total += writes
    for error in errors:
        print(f"FAIL {error}")
    if errors:
        print("The docstring of scripts/check_output_writes.py shows the forms that pass.")
    elif not total:
        print("FAIL found no write at all, so the check reads the wrong files")
    else:
        print(f"OK   {total} writes to GITHUB_OUTPUT or GITHUB_ENV")
    return 0 if total and not errors else 1


if __name__ == "__main__":
    sys.exit(main())
