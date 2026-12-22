#!/usr/bin/env python3
"""List the names that a diff removes or renames, and the places that still name one.

Usage: removed_names.py [BASE [HEAD]]   (default: origin/main HEAD; the diff is BASE...HEAD)

It reads the definitions of functions, types and constants in Rust and Python files, and of Rust
modules. It searches the tracked files of HEAD, except CHANGELOG.md, Cargo.lock and the released
specs. It only prints, and a place that it prints can be right.
Exit codes: ``0`` it ran; ``2`` git failed or the arguments are wrong.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUST = re.compile(
    r"\s*(?:pub(?:\([^)]*\))?\s+)?"
    r'(?:async\s+|unsafe\s+|const\s+(?=unsafe\b|extern\b|fn\b)|extern\s+"[^"]*"\s+)*'
    r"(?:fn|struct|enum|union|trait|type|const|static(?:\s+mut)?|mod|macro_rules!)\s+([A-Za-z_]\w*)"
)
PYTHON = re.compile(
    r"\s*(?:async\s+)?(?:def|class)\s+([A-Za-z_]\w*)|([A-Z][A-Z0-9_]+)\s*(?::[^=]+)?="
)
KEYWORDS = [
    arg
    for word in "fn struct enum union trait type const static mod macro_rules def class".split()
    for arg in ("-e", word)
] + ["-e", "="]
# The user's git configuration can add colors or a column number to `git grep`.
PLAIN = ("--no-color", "--no-column")
SKIP = ("CHANGELOG.md", "Cargo.lock", "tests/*.released.*")


def git(*args: str) -> str:
    run = subprocess.run(["git", *args], cwd=ROOT, stdout=subprocess.PIPE)
    # `git grep` exits 1 when it finds nothing.
    if run.returncode and not (args[0] == "grep" and run.returncode == 1):
        sys.exit(2)
    return run.stdout.decode("utf-8", "replace")


def name_in(path: str, line: str) -> str | None:
    pattern = {"rs": RUST, "py": PYTHON}.get(path.rpartition(".")[2])
    found = pattern and pattern.match(line)
    return next((name for name in found.groups() if name), None) if found else None


def removed(diff: str) -> dict[str, str]:
    """Return each name that a removed line defines, with its file."""
    names: dict[str, str] = {}
    path, in_hunk = "", False
    for line in diff.splitlines():
        if line.startswith("diff --git "):
            in_hunk = False
        elif line.startswith("--- a/") and not in_hunk:
            path = line[6:]
        elif line.startswith("@@"):
            in_hunk = True
        elif in_hunk and line.startswith("-") and (name := name_in(path, line[1:])):
            names.setdefault(name, path)
    return names


def pattern(name: str) -> re.Pattern[str]:
    """Return what counts as a use of a name. A plain word, such as `apply`, must look like code."""
    if not re.fullmatch(r"[A-Z]?[a-z]+", name):
        return re.compile(rf"\b{name}\b")
    in_fn_name = rf"\b(?:fn|def) (?:\w+_)?{name.lower()}(?:_\w+)?\b"
    return re.compile(rf"`{name}`|(?:::|\.){name}\b|\b{name}\(|{in_fn_name}")


def main() -> int:
    args = sys.argv[1:]
    if len(args) > 2 or any(arg.startswith("-") for arg in args):
        print(__doc__)
        return 2
    base, head = args + ["origin/main", "HEAD"][len(args) :]
    # The user's git configuration can change the prefix or add colors.
    plain = ("--no-ext-diff", "--no-color", "--src-prefix=a/")
    names = removed(git("diff", "-U0", *plain, f"{base}...{head}", "--", "*.rs", "*.py"))
    if not names:
        print("the diff removes no name")
        return 0
    # `path:line` of each line that holds a keyword of a definition.
    lines = git("grep", "-IF", *PLAIN, "--no-line-number", *KEYWORDS, head, "--", "*.rs", "*.py")
    split = (line[len(head) + 1 :].partition(":") for line in lines.splitlines())
    kept = names.keys() & {name_in(path, text) for path, _, text in split}
    gone = {name: pattern(name) for name in sorted(names.keys() - kept)}
    places: dict[str, list[str]] = {name: [] for name in gone}
    if gone:
        # Fixed strings, because one large pattern takes git minutes.
        words = [arg for name in gone for arg in ("-e", name)]
        skip = [f":(exclude){path}" for path in SKIP]
        found = git("grep", "-nIiF", *PLAIN, *words, head, "--", ".", *skip)
        for hit in found.splitlines():
            path, number, line = hit[len(head) + 1 :].split(":", 2)
            for name in gone:
                if name.lower() in line.lower() and (use := gone[name].search(line)):
                    text = line[max(use.start() - 60, 0) : use.end() + 80].strip()
                    places[name].append(f"  {path}:{number}: {text}")
    for name, uses in places.items():
        print("\n".join([f"{name} (was in {names[name]}): {len(uses)} places", *uses]))
    if kept:
        print(f"not searched, because {head} still defines them: {', '.join(sorted(kept))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
