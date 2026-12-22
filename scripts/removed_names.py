#!/usr/bin/env python3
"""List the names that a diff removes or renames, and each place that still names one.

Usage: removed_names.py [BASE [HEAD]]   (default: origin/main HEAD)

The diff is ``BASE...HEAD``, so it starts at the merge base. A name is a function, test, type,
trait, constant, static, module or macro of a Rust file, or a function, class or constant of a
Python file. It counts as removed when the diff takes a line that defines it away and HEAD defines
the name nowhere. When HEAD still defines it, in another place or in the same one with a changed
signature, the name stands only in the last line of the output.

It searches the tracked files of HEAD for the whole word, without CHANGELOG.md, the lock file and
the released goldens. For a plain word, such as ``apply``, it prints only the places that look like
code: `apply`, ``x::apply``, ``.apply``, ``apply(``, and the names of functions, tests included,
that hold the word.

It only prints. A place can be right, so a person or an agent judges each one. It cannot see text
that describes moved code without its name, or that names a function whose work moved.

Exit codes: ``0`` it ran, with or without a hit; ``2`` git failed or the arguments are wrong.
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


def is_word(name: str) -> bool:
    return re.fullmatch(r"[A-Z]?[a-z]+", name) is not None


def place(name: str, line: str) -> str | None:
    """Return the text around the name, or None when the line does not mean the removed name."""
    pattern = rf"\b{name}\b"
    if is_word(name):
        in_fn_name = rf"\bfn (?:\w+_)?{name.lower()}(?:_\w+)?\("
        pattern = rf"`{name}`|(?:::|\.){name}\b|\b{name}\(|{in_fn_name}"
    found = re.search(pattern, line)
    return line[max(found.start() - 60, 0) : found.end() + 80].strip() if found else None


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
    # An underscore ends a word here, so a function name that holds the word is found too.
    pattern = f"(^|[^A-Za-z0-9])({'|'.join(names)})([^A-Za-z0-9]|$)"
    skip = [f":(exclude){path}" for path in SKIP]
    found = git("grep", "-nIiE", "--no-color", pattern, head, "--", ".", *skip)
    places: dict[str, list[str]] = {name: [] for name in names}
    kept = set()
    for hit in found.splitlines():
        path, number, line = hit[len(head) + 1 :].split(":", 2)
        if (defined := name_in(path, line)) in names:
            kept.add(defined)
        for name in names:
            if name != defined and (text := place(name, line)):
                places[name].append(f"  {path}:{number}: {text}")
    for name in sorted(names.keys() - kept):
        print(f"{name} (was in {names[name]}): {len(places[name])} places")
        for text in places[name]:
            print(text)
    if kept:
        print(f"not searched, because {head} still defines them: {', '.join(sorted(kept))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
