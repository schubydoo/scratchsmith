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


Key = tuple[str, str, str | None]


def key(p: dict) -> Key:
    return (p["name"], p["version"], p.get("source"))


def reachable_entries(packages: list[dict]) -> set[Key]:
    """The (name, version, source) of each entry that ROOT reaches, ROOT included."""
    by_name: dict[str, list[dict]] = {}
    for p in packages:
        by_name.setdefault(p["name"], []).append(p)

    def resolve(dep: str) -> dict:
        # "name", "name version" or "name version (source)": cargo adds the version, then the
        # source, only when the name alone, then the name and version, are ambiguous.
        parts = dep.split(" ", 2)
        found = by_name.get(parts[0], [])
        if len(parts) > 1:
            found = [p for p in found if p["version"] == parts[1]]
        if len(parts) > 2:
            found = [p for p in found if f"({p.get('source')})" == parts[2]]
        if len(found) != 1:
            sys.exit(f"shipped_lock: cannot resolve dependency {dep!r} in Cargo.lock")
        return found[0]

    roots = by_name.get(ROOT, [])
    if len(roots) != 1:
        sys.exit(
            f"shipped_lock: expected one {ROOT} entry in Cargo.lock, found {len(roots)}"
        )
    seen: set[Key] = set()
    todo = list(roots)
    while todo:
        p = todo.pop()
        if key(p) in seen:
            continue
        seen.add(key(p))
        todo += [resolve(d) for d in p.get("dependencies", [])]
    return seen


def reachable(text: str) -> set[tuple[str, str]]:
    """The (name, version) pairs that ROOT reaches in the lock `text`, ROOT included."""
    return {(n, v) for n, v, _ in reachable_entries(tomllib.loads(text)["package"])}


def prune(text: str) -> str:
    packages = tomllib.loads(text)["package"]
    keep = reachable_entries(packages)
    head, *blocks = text.split("\n[[package]]\n")
    # A layout this split does not expect must fail here, not write a short lock that the
    # release SBOM then lists as complete.
    if len(blocks) != len(packages):
        sys.exit(
            f"shipped_lock: found {len(blocks)} [[package]] blocks for "
            f"{len(packages)} packages in Cargo.lock"
        )
    out = [head] + [b for b in blocks if key(tomllib.loads(b)) in keep]
    if len(out) - 1 != len(keep):
        sys.exit(f"shipped_lock: kept {len(out) - 1} blocks for {len(keep)} entries")
    return "\n[[package]]\n".join(out)


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit("usage: shipped_lock.py <Cargo.lock> <out>")
    text = pathlib.Path(sys.argv[1]).read_text()
    pathlib.Path(sys.argv[2]).write_text(prune(text))


if __name__ == "__main__":
    main()
