#!/usr/bin/env python3
"""Prune Cargo.lock to the packages that the scratchsmith package reaches.

Usage: shipped_lock.py <Cargo.lock> <out>

fuzz/ is a workspace member, so Cargo.lock also holds the fuzz harness and the crates that only
it uses (TASK-591). Those never ship. This follows the `dependencies` lists from the
`scratchsmith` entry, which cover its normal, build and dev dependencies on every target, and
writes the lock with only the entries it reaches: the graph the root lock held before fuzz/
joined it. The release SBOM scans the result, and rustsec_autofix.py uses the same set.
Stdlib only.
"""

import pathlib
import sys
import tomllib

ROOT = "scratchsmith"


def reachable(text: str) -> set[tuple[str, str]]:
    """The (name, version) pairs that ROOT reaches in the lock `text`, ROOT included."""
    packages = tomllib.loads(text)["package"]
    by_name: dict[str, list[dict]] = {}
    for p in packages:
        by_name.setdefault(p["name"], []).append(p)

    def resolve(dep: str) -> dict:
        # "name", "name version" or "name version (source)": the version is there only when
        # the lock holds more than one version of the name.
        parts = dep.split()
        found = by_name.get(parts[0], [])
        if len(parts) > 1:
            found = [p for p in found if p["version"] == parts[1]]
        if len(found) != 1:
            sys.exit(f"shipped_lock: cannot resolve dependency {dep!r} in Cargo.lock")
        return found[0]

    roots = by_name.get(ROOT, [])
    if len(roots) != 1:
        sys.exit(
            f"shipped_lock: expected one {ROOT} entry in Cargo.lock, found {len(roots)}"
        )
    seen: set[tuple[str, str]] = set()
    todo = list(roots)
    while todo:
        p = todo.pop()
        key = (p["name"], p["version"])
        if key in seen:
            continue
        seen.add(key)
        todo += [resolve(d) for d in p.get("dependencies", [])]
    return seen


def prune(text: str) -> str:
    keep = reachable(text)
    head, *blocks = text.split("\n[[package]]\n")
    out = [head]
    for block in blocks:
        p = tomllib.loads(block)
        if (p["name"], p["version"]) in keep:
            out.append(block)
    return "\n[[package]]\n".join(out)


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit("usage: shipped_lock.py <Cargo.lock> <out>")
    text = pathlib.Path(sys.argv[1]).read_text()
    pathlib.Path(sys.argv[2]).write_text(prune(text))


if __name__ == "__main__":
    main()
