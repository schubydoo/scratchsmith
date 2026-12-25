#!/usr/bin/env python3
"""Tell ci.yml whether a pull request can change the program or how it is tested (TASK-945).

It prints ``code=true`` or ``code=false`` for ``$GITHUB_OUTPUT``. ``false`` lets ci.yml skip the
jobs that build and test the program, and run the few Rust tests that read other files instead.
A path that ``OTHER`` does not name counts as code, and so does every event but a pull request.
ci.yml, the local actions and scripts/ are code too, because the skipped jobs run them.

Before you add a path to ``OTHER``, check that no job that ci.yml skips reads it.

``--check`` finds a Rust test that reads a file of the repository outside tests/ but is not in the
``repo-file-tests`` job of ci.yml, which would then not run for a change of that file. It knows
such a test by ``CARGO_MANIFEST_DIR`` or ``include_str!("../``, so write the path in that way.

Exit codes: ``0`` done; ``1`` a fault, or git failed.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CI = ".github/workflows/ci.yml"

OTHER = re.compile(
    r"""
      [^/]+\.md
    | (docs|overrides|mike|Formula|\.clusterfuzzlite)/.+
    | \.changeset/[^/]+\.md
    | \.github/(?!workflows/ci\.yml$|actions/).+
    | mkdocs\.yml | action\.yml | install\.sh | _typos\.toml | codecov\.yml
    | knope\.toml | renovate\.json
    """,
    re.VERBOSE | re.DOTALL,
)


def is_code(path: str) -> bool:
    return OTHER.fullmatch(path) is None


def changed() -> list[str]:
    """The files that the merge commit of a pull request changes against its base."""
    # Only a merge commit has a second parent. Without it, HEAD^1 is not the base.
    git = ["git", "-C", str(ROOT)]
    subprocess.run([*git, "rev-parse", "--quiet", "--verify", "HEAD^2"], check=True, stdout=2)
    # --no-renames lists the old path of a moved file too, so src/a.rs -> docs/a.md is code.
    diff = [*git, "diff", "--name-only", "--no-renames", "-z", "HEAD^1", "HEAD"]
    out = subprocess.run(diff, check=True, stdout=subprocess.PIPE).stdout
    return [os.fsdecode(name) for name in out.split(b"\0") if name]


def classify() -> int:
    code = True
    if os.environ.get("GITHUB_EVENT_NAME") == "pull_request":
        paths = changed()
        first = next((path for path in paths if is_code(path)), None)
        code = first is not None or not paths
        why = f"{first!a} counts as code" if first else "none counts as code"
        print(f"{len(paths)} changed files, {why}", file=sys.stderr)
    print(f"code={'true' if code else 'false'}")
    return 0


def unlisted(name: str, text: str, ci: str) -> list[str]:
    """The functions of one Rust file that read a repository file and that ci.yml does not run."""
    if name.startswith("tests/") and re.search(rf"--test {Path(name).stem}\b.*# whole file", ci):
        return []
    found = []
    for use in re.finditer(r'CARGO_MANIFEST_DIR|include_(?:str|bytes)!\(\s*"\.\./', text):
        # A golden file under tests/ is code, so its test runs with all the others.
        if "/tests/" in text[max(use.start() - 60, 0) : use.end() + 60]:
            continue
        test = (re.findall(r"\bfn (\w+)", text[: use.start()]) or ["?"])[-1]
        if not re.search(rf"^ +{test}( \\)?$", ci, re.MULTILINE):
            found.append(test)
    return found


def check() -> int:
    ci = (ROOT / CI).read_text("utf-8")
    files = sorted([*(ROOT / "src").rglob("*.rs"), *(ROOT / "tests").rglob("*.rs")])
    faults = 0
    for file in files:
        name = file.relative_to(ROOT).as_posix()
        for test in unlisted(name, file.read_text("utf-8"), ci):
            print(f"FAIL {name}: {test} reads a repository file, but the job repo-file-tests of {CI} does not run it")
            faults += 1
    if faults or not files:
        return 1
    print(f"OK   {CI} runs each test that reads a repository file")
    return 0


if __name__ == "__main__":
    sys.exit(check() if sys.argv[1:] == ["--check"] else classify())
