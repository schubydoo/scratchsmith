#!/usr/bin/env python3
"""Check that every CI job uses the Rust toolchain it should.

* The release value is the ``toolchain:`` in ``.github/actions/release-build/action.yml``,
  the compiler that builds the shipped binaries. Every other job must pin the same value.
* The ``msrv`` job in ``ci.yml`` pins ``rust-version`` of ``Cargo.toml`` instead.
* ``rust-stable-canary.yml`` uses ``stable``, and nothing else may.

It reads every workflow and composite action, so a new file needs no entry here. Stdlib only.

Exit codes: ``0`` every toolchain is right; ``1`` one is not, and each is printed.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

RELEASE = ".github/actions/release-build/action.yml"
CANARY = ".github/workflows/rust-stable-canary.yml"
MSRV = (".github/workflows/ci.yml", "msrv")

SETUP = re.compile(r"uses:\s*[\"']?actions-rust-lang/setup-rust-toolchain@")
TOOLCHAIN = re.compile(r"^\s*toolchain:\s*[\"']?([^\"'#]*?)[\"']?\s*(?:#.*)?$")
JOB = re.compile(r"^  ([\w-]+):\s*(?:#.*)?$")
# The ways around the action's input: `cargo +stable`, `rustup default stable`, RUSTUP_TOOLCHAIN.
STABLE = re.compile(r"\+stable\b|\b(?:rustup|RUSTUP_TOOLCHAIN|rust-toolchain@).*\bstable\b")


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    files = sorted(
        p
        for pattern in ("action.y*ml", ".github/workflows/*.y*ml", ".github/actions/**/action.y*ml")
        for p in root.glob(pattern)
    )
    errors: list[str] = []
    pins: list[tuple[str, str, int, str]] = []  # file, job, line, value
    for path in files:
        name = path.relative_to(root).as_posix()
        job, setups, values = "", 0, 0
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if line.lstrip().startswith("#"):
                continue
            if match := JOB.match(line):
                job = match.group(1)
            setups += bool(SETUP.search(line))
            if match := TOOLCHAIN.match(line):
                values += 1
                pins.append((name, job, number, match.group(1)))
            elif name != CANARY and STABLE.search(line):
                errors.append(f"{name}:{number}: only {CANARY} may use stable Rust: {line.strip()}")
        if setups != values:
            # Without the input, the action installs the newest stable.
            errors.append(
                f"{name}: {setups} setup-rust-toolchain step(s) but {values} `toolchain:` line(s); "
                "give each step its own `toolchain:` line"
            )

    release = [value for name, _, _, value in pins if name == RELEASE]
    if len(release) != 1 or re.fullmatch(r"\d+\.\d+\.\d+", release[0]) is None:
        print(f"FAIL {RELEASE}: expected one full X.Y.Z toolchain, found {release}")
        return 1
    cargo = (root / "Cargo.toml").read_text(encoding="utf-8")
    msrv = re.search(r'^rust-version = "(\d+\.\d+)"$', cargo, re.MULTILINE)
    if msrv is None:
        print('FAIL Cargo.toml: no `rust-version = "X.Y"` line')
        return 1

    for name, job, number, value in pins:
        if name == CANARY:
            want, why = "stable", "the canary must use the newest stable"
        elif (name, job) == MSRV:
            want, why = f"{msrv.group(1)}.0", "the msrv job must use rust-version from Cargo.toml"
        else:
            want, why = release[0], f"every other job must use the value in {RELEASE}"
        if value != want:
            errors.append(f"{name}:{number}: toolchain is {value!r}, not {want!r}: {why}")
    for name, job in ((CANARY, None), MSRV):
        if not any(name == n and job in (None, j) for n, j, _, _ in pins):
            errors.append(f"{name}: no toolchain found{f' in the {job} job' if job else ''}")

    for error in errors:
        print(f"FAIL {error}")
    if not errors:
        print(f"OK   {len(pins)} toolchain pins; the release value is {release[0]}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
