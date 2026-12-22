#!/usr/bin/env python3
"""Compare the inputs and outputs of ``action.yml`` with those of the last release.

They are part of the v1.0 contract (COMPATIBILITY.md). ``tests/action.released.yml`` is the
``action.yml`` of the last release, and knope's prepare-release refreshes it. A removed or renamed
input or output, a changed ``default:``, and a newly required input are breaks. An added output or
optional input is not, and neither is a changed description. The check cannot see a default that
the action's script sets, which values an input accepts, or what an input means or an output holds.

With ``--release``, for the release PR, any difference in the contract fails, an added input too:
the baseline must be this tree's.

Stdlib only, so it reads YAML line by line. It knows only the block style that ``action.yml``
uses, and any other line in ``inputs:`` or ``outputs:`` is an error, never skipped. That includes a
comment after a name, a ``required:`` value or a ``default:`` value.

Exit codes: ``0`` no break; ``1`` a break, and each one is printed; ``2`` a file that it cannot
read.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

RELEASED = "tests/action.released.yml"
CURRENT = "action.yml"
PROPERTIES = {
    "inputs": {"description", "required", "default", "deprecationMessage"},
    "outputs": {"description", "value"},
}
QUOTED = r""""[^"\\]*"|'[^']*'"""


class Unreadable(Exception):
    pass


def value_of(key: str, raw: str) -> str:
    """Return the string that a one-line value means. The contract ignores text, so any will do."""
    if key == "required":
        if raw not in ("true", "false"):
            raise Unreadable("`required` must be `true` or `false`")
        return raw
    if re.fullmatch(QUOTED, raw):
        return raw[1:-1]
    if key == "default":
        # A plain number or null can change on the way to a string, so it needs quotes.
        known = re.fullmatch(r"[a-z][a-z0-9./-]*", raw) and raw != "null"
    else:
        known = re.fullmatch(r"[\w$(](?!.*:( |$)).*", raw)
    if not known:
        raise Unreadable(f"cannot read the value of `{key}`; write it on one line, in quotes")
    return raw


def contract(text: str) -> dict[str, dict[str, dict[str, str]]]:
    """Return ``{section: {name: {property: value}}}`` for the inputs and the outputs."""
    found: dict[str, dict[str, dict[str, str]]] = {}
    seen: set[str] = set()
    section = name = ""
    block = None  # The indent of the open `>-` text, 0 before its first line.
    for number, line in enumerate(text.split("\n"), 1):
        line = line.rstrip()
        indent = len(line) - len(line.lstrip(" "))
        if block is not None and (not line or indent >= (block or 5)):
            block = block or (indent if line else 0)
            continue
        block = None
        if not line or line.lstrip(" ").startswith("#"):
            continue
        try:
            if indent == 0:
                top = re.fullmatch(r"([a-z]+):(?: +(.*))?", line)
                if not top:
                    raise Unreadable("not a plain top-level key")
                section, name = top[1], ""
                if section in seen:
                    raise Unreadable(f"`{section}:` stands twice")
                seen.add(section)
                if section in PROPERTIES:
                    if top[2]:
                        raise Unreadable(f"`{section}:` must stand alone on its line")
                    found[section] = {}
                elif top[2]:
                    value_of(section, top[2])
            elif section not in PROPERTIES:
                continue
            elif entry := re.fullmatch(r"  ([A-Za-z_][\w-]*):", line):
                name = entry[1]
                if name in found[section]:
                    raise Unreadable(f"`{name}` stands twice")
                found[section][name] = {}
            elif (prop := re.fullmatch(r"    (\w+): +(.+)", line)) and name:
                key, raw = prop[1], prop[2]
                if key not in PROPERTIES[section] or key in found[section][name]:
                    raise Unreadable(f"`{key}` is unknown here or stands twice")
                if key not in ("required", "default") and re.fullmatch(r"[>|][+-]?", raw):
                    block, raw = 0, "text"
                found[section][name][key] = value_of(key, raw)
            else:
                raise Unreadable("not in the block style that this check knows")
        except Unreadable as e:
            raise Unreadable(f"line {number}: {e}") from None
    for section in PROPERTIES:
        if not found.get(section):
            raise Unreadable(f"no `{section}:` entries")
    for name, props in found["outputs"].items():
        if "value" not in props:
            raise Unreadable(f"the output `{name}` has no `value:`")
    return found


def surface(props: dict[str, str]) -> tuple[bool, str]:
    """Return whether an input is required, and its default. No default is an empty string."""
    return props.get("required") == "true", props.get("default", "")


def breaks(old: dict, new: dict) -> list[str]:
    out = [
        f"{section}: `{name}` was removed or renamed"
        for section in PROPERTIES
        for name in old[section]
        if name not in new[section]
    ]
    for name, props in new["inputs"].items():
        required, default = surface(props)
        was_required, was_default = surface(old["inputs"].get(name, {}))
        if required and not was_required:
            out.append(f"inputs: `{name}` is newly required")
        if name in old["inputs"] and default != was_default:
            change = f"from {was_default!r} to {default!r}"
            out.append(f"inputs: the default of `{name}` changed {change}")
    return out


def main() -> int:
    if sys.argv[1:] not in ([], ["--release"]):
        print("usage: check_action_contract.py [--release]")
        return 2
    root = Path(__file__).resolve().parent.parent
    read = []
    for name in (RELEASED, CURRENT):
        try:
            read.append(contract((root / name).read_text("utf-8")))
        except (OSError, UnicodeDecodeError, Unreadable) as e:
            print(f"::error::{name}: {e}")
            return 2
    old, new = read
    if sys.argv[1:]:
        faults = [
            f"{section}: `{name}` is not the same in {RELEASED}"
            for section in PROPERTIES
            for name in sorted(old[section].keys() | new[section].keys())
            if name not in old[section]
            or name not in new[section]
            or surface(old[section][name]) != surface(new[section][name])
        ]
    else:
        faults = breaks(old, new)
    for fault in faults:
        print(f"FAIL {fault}")
    if faults:
        return 1
    print(f"OK   {len(new['inputs'])} inputs and {len(new['outputs'])} outputs, no break")
    return 0


if __name__ == "__main__":
    sys.exit(main())
