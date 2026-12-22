#!/usr/bin/env python3
"""Check that every CI job that sets up Rust uses the toolchain it should.

* The release value is the ``toolchain:`` in ``.github/actions/release-build/action.yml``,
  the compiler that builds the shipped binaries. Every other job must pin the same value.
* The ``msrv`` job in ``ci.yml`` pins ``rust-version`` of ``Cargo.toml`` instead.
* ``rust-stable-canary.yml`` uses ``stable``, and nothing else may.
* A toolchain comes only from a setup-rust-toolchain step, the one place Renovate updates. So
  another toolchain action, a rust image, ``cargo +x``, a rustup command that picks a toolchain
  and a set ``RUSTUP_TOOLCHAIN`` all fail.

It reads every workflow and composite action, so a new file needs no entry here. It cannot see
a job that runs cargo with no setup step and so gets the runner's own Rust (``audit · deny`` in
ci.yml, for example), a script that a step calls, or the fuzzing image (.clusterfuzzlite), which
uses nightly on purpose. Stdlib only, so it reads YAML line by line, in the block style that
these files use. A setup step in another style fails, because it cannot read the step's pin.

Exit codes: ``0`` every toolchain is right; ``1`` one is not, and each is printed.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

RELEASE = ".github/actions/release-build/action.yml"
CANARY = ".github/workflows/rust-stable-canary.yml"
MSRV = (".github/workflows/ci.yml", "msrv")

SETUP = "actions-rust-lang/setup-rust-toolchain"
# This one installs the newest stable unless its input says `manual`.
SEMVER = "obi1kenobi/cargo-semver-checks-action"
OTHER_ACTION = re.compile(r"rust-toolchain@|setup-rust|actions-rs/toolchain@", re.I)
RUST_IMAGE = re.compile(r"(?:^|/)rust(?:lang/rust)?(?::|@sha256:|$)")
COMMAND = re.compile(
    r"\b(?:cargo|rustc|rustdoc)\s+\+\S"
    r"|\brustup\s+(?:-\S+\s+)*(?:default|update|install|override|run|toolchain\s+(?!list\b))"
    # reproduce.yml carries the setup step's own pin to a second directory.
    r'|\bRUSTUP_TOOLCHAIN\s*[:=](?!"\$toolchain")'
)
KEY = re.compile(r"^(\s*)(- )?([\w-]+):(?:\s+(.*))?$")


def check(name: str, text: str, want) -> tuple[list[str], int]:
    """Return the errors of one file and the number of its setup steps."""
    errors: list[str] = []
    setups = mentions = 0
    job = section = key = ""
    key_indent = 0
    step: dict | None = None

    def end_step() -> None:
        nonlocal setups
        if step is None:
            return
        action = step.get("uses", "").partition("@")[0].lower()  # GitHub ignores the case
        rules = []
        if action == SETUP:
            setups += 1
            rules.append(("toolchain", want(job)))
        if action == SEMVER or "rust-toolchain" in step:
            rules.append(("rust-toolchain", "manual"))
        for field, value in rules:
            if step.get(field) != value:
                found = step.get(field, "not set")
                errors.append(f"{name}:{step['line']}: {field} is {found}, it must be {value}")

    for number, raw in enumerate(text.splitlines(), 1):
        line = re.sub(r"(^|\s)#.*$", "", raw)
        if not line.strip():
            continue
        mentions += f"{SETUP}@" in line.lower()
        indent = len(line) - len(line.lstrip())
        match = KEY.match(line)
        # A deeper line belongs to the text of a `run:` or a `description:`, not to a new key.
        if match and not (key in ("run", "description") and indent > key_indent):
            dash, key, value = match.group(2), match.group(3), (match.group(4) or "").strip("\"' ")
            if step and indent <= step["indent"]:
                end_step()
                step = None
            if dash and step is None:
                step = {"indent": indent, "line": number}
            key_indent = indent + 2 * bool(dash)
            if key_indent == 2 and not value:
                job = key
            if step and key_indent == step["indent"] + 2:
                section = key
                if key == "uses":
                    step["uses"] = value
                    if OTHER_ACTION.search(value) and not value.lower().startswith(f"{SETUP}@"):
                        errors.append(f"{name}:{number}: use {SETUP}, not {value}")
            elif step and section == "with" and key in ("toolchain", "rust-toolchain"):
                step[key] = value
            image = key in ("container", "image") or (key == "uses" and value.startswith("docker://"))
            if image and RUST_IMAGE.search(value):
                errors.append(f"{name}:{number}: a rust image brings its own compiler: {value}")
        if (key == "run" or "RUSTUP_TOOLCHAIN" in key) and COMMAND.search(line):
            errors.append(f"{name}:{number}: only a setup step may pick a toolchain: {line.strip()}")
    end_step()
    if mentions != setups:
        errors.append(
            f"{name}: {SETUP}@ is on {mentions} line(s), but the check could read {setups} setup "
            "step(s): write each one as a block-style step with a plain `uses:` line, and do not "
            "name the action with its `@` in a `run:` or `name:` line"
        )
    return errors, setups


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    pin = re.search(r"^ +toolchain: (\d+\.\d+\.\d+)$", (root / RELEASE).read_text("utf-8"), re.M)
    msrv = re.search(r'^rust-version = "(\d+\.\d+)"$', (root / "Cargo.toml").read_text("utf-8"), re.M)
    if pin is None or msrv is None:
        print(f"FAIL no X.Y.Z toolchain in {RELEASE}, or no X.Y rust-version in Cargo.toml")
        return 1

    errors: list[str] = []
    total = 0
    for pattern in ("action.y*ml", ".github/workflows/*.y*ml", ".github/actions/**/action.y*ml"):
        for path in sorted(root.glob(pattern)):
            name = path.relative_to(root).as_posix()

            def want(job: str, name: str = name) -> str:
                if name == CANARY:
                    return "stable"
                return f"{msrv.group(1)}.0" if (name, job) == MSRV else pin.group(1)

            found, setups = check(name, path.read_text("utf-8"), want)
            errors += found
            total += setups
            if name == CANARY and not setups:
                errors.append(f"{name}: the canary has no {SETUP} step")

    if not (root / CANARY).exists():
        errors.append(f"{CANARY}: the canary is gone")
    for error in errors:
        print(f"FAIL {error}")
    if not errors:
        print(f"OK   {total} setup steps; the release toolchain is {pin.group(1)}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
