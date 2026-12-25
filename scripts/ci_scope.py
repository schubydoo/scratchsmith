#!/usr/bin/env python3
"""Tell ci.yml whether a pull request can change the program or how it is tested (TASK-945).

It prints ``code=true`` or ``code=false`` for ``$GITHUB_OUTPUT``. ``false`` lets ci.yml skip the
jobs that build and test the program, and run the few Rust tests that read other files instead.
A path that ``OTHER`` does not name counts as code, and so does every event but a pull request.
ci.yml, the local actions and scripts/ are code too, because the skipped jobs run them.

Before you add a path to ``OTHER``, check that no job that ci.yml skips reads it.

``--check`` finds a Rust test that reads a file of the repository outside tests/ but that the
``repo-file-tests`` job of ci.yml does not run, so a change of that file would not run it. It sees
only a path written with ``CARGO_MANIFEST_DIR`` or ``include_str!("../``, and not a relative path
that a test opens. Write the path in the test itself: one in a helper function fails here, unless
the job runs the whole test file.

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


# A golden file under tests/ is code, so its test runs with all the others.
GOLDEN = re.compile(
    r"""concat!\(\s*env!\("CARGO_MANIFEST_DIR"\),\s*"/tests/"""
    r"""|format!\("\{\}/tests/[^"]*", env!\("CARGO_MANIFEST_DIR"\)"""
)


def unlisted(name: str, text: str, job: str) -> list[str]:
    """The functions of one Rust file that read a repository file and that `job` does not run."""
    target = "--lib" if name.startswith("src/") else f"--test {Path(name).stem}"
    if re.search(rf"^ +{target} +# whole file$", job, re.MULTILINE):
        return []
    # The binaries of the single tests are in the nextest command with a filter.
    runs = re.search(rf"nextest run .*{target} .*-E ", job)
    found = []
    text = GOLDEN.sub("", text)
    for use in re.finditer(r'CARGO_MANIFEST_DIR|include_(?:str|bytes)!\(\s*"\.\./', text):
        fn = (re.findall(r"(#\[test\]\s+(?:#\[.*\]\s+)*)?\bfn (\w+)", text[: use.start()]) or [("", "?")])[-1]
        if not (runs and fn[0] and re.search(rf"^ +{fn[1]}$", job, re.MULTILINE)):
            found.append(fn[1])
    return found


def check() -> int:
    job = (ROOT / CI).read_text("utf-8").partition("\n  repo-file-tests:\n")[2]
    job = re.split(r"^  \w", job, maxsplit=1, flags=re.MULTILINE)[0]
    files = sorted([*(ROOT / "src").rglob("*.rs"), *(ROOT / "tests").rglob("*.rs")])
    faults = 0
    for file in files:
        name = file.relative_to(ROOT).as_posix()
        for test in unlisted(name, file.read_text("utf-8"), job):
            print(f"FAIL {name}: {test} reads a repository file, but the job repo-file-tests of {CI} does not run it")
            faults += 1
    if faults or not files:
        return 1
    print(f"OK   {CI} runs each test that reads a repository file")
    return 0


if __name__ == "__main__":
    sys.exit(check() if sys.argv[1:] == ["--check"] else classify())
