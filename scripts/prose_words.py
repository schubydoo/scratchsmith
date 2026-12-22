#!/usr/bin/env python3
"""Print the net words that a diff adds to the prose files.

Usage: prose_words.py [BASE [HEAD]]   (default: origin/main HEAD)

The prose files are the tracked Markdown files, without the changesets and CHANGELOG.md. A word is
what `wc -w` counts, so code blocks and tables count too. The diff is ``BASE...HEAD``, so it starts
at the merge base and leaves out uncommitted changes. It prints one line for each file, then the
sum. Above 300 net words, the limit for a pull request in decision-135, it prints a note. The note
fails nothing: the person or agent that writes the pull request judges the number.

Exit codes: ``0`` it ran, above the limit too; ``2`` git failed or the arguments are wrong.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIMIT = 300
PROSE = ("*.md", ":(exclude).changeset", ":(exclude)CHANGELOG.md")


def git(*args: str) -> str:
    run = subprocess.run(["git", *args], cwd=ROOT, stdout=subprocess.PIPE)
    if run.returncode:
        sys.exit(2)
    return run.stdout.decode("utf-8", "replace")


def words(commit: str, path: str) -> int:
    """Count the words of a file, 0 when the commit does not have it."""
    # `git show` would fail on an absent file, and `git ls-tree` tells the two cases apart.
    if not git("ls-tree", "--name-only", commit, "--", path):
        return 0
    return len(git("show", f"{commit}:{path}").split())


def main() -> int:
    args = sys.argv[1:]
    if len(args) > 2 or any(arg.startswith("-") for arg in args):
        print(__doc__)
        return 2
    base, head = args + ["origin/main", "HEAD"][len(args) :]
    start = git("merge-base", base, head).strip()
    # No rename detection: a renamed file is one removed and one added, and the sum is right.
    changed = git("diff", "--name-only", "--no-renames", "-z", start, head, "--", *PROSE)
    total = 0
    for path in filter(None, changed.split("\0")):
        net = words(head, path) - words(start, path)
        total += net
        print(f"{net:+6} {path}")
    print(f"{total:+6} net words of prose")
    if total > LIMIT:
        print(f"NOTE above the limit of {LIMIT} net words: shorten the text, or say why")
    return 0


if __name__ == "__main__":
    sys.exit(main())
