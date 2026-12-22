#!/usr/bin/env python3
"""Compare lists in the docs with the code.

Two comparisons fail: the ``src/*.rs`` files with the architecture map of AGENTS.md, and the limits
table of docs/usage.md with ``src/unpack/limits.rs``. The rest only prints notes, as does a list
that the script cannot read: the helpers in the ``src/proc.rs`` entry of AGENTS.md, and the tools
in the skip reasons of the tests that CONTRIBUTING.md does not name.
Exit codes: ``0`` no difference in the first two; ``1`` a difference, and each one is printed.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROC_USERS = ("smoke", "doctor", "rpm")
LIMITS = {
    "One layer, once decompressed": "MAX_LAYER_BYTES",
    "All layers together, once decompressed": "MAX_TOTAL_BYTES",
    "Layers that one manifest lists": "MAX_LAYERS",
    "Files, directories and links in all": "MAX_IMAGE_ENTRIES",
    "The path of one entry": "MAX_IMAGE_PATH",
    "Parent directories that one entry makes": "MAX_DIRS_PER_ENTRY",
    "The setuid, setgid and restricted directory paths": "MAX_RECORD_BYTES",
    "A GNU long name or long link": "META_MAX",
    "Every byte of the first read": "MAX_PIPE_BYTES",
    "One archive entry": "MAX_ENTRY_BYTES",
    "`index.json`, `manifest.json`": "MAX_JSON_BYTES",
}
UNITS = {"bytes": 0, "KiB": 10, "MiB": 20, "GiB": 30}
AMOUNT = r"\b\d+ (?:bytes|[KMG]iB)"


def read(path: str) -> str:
    file = ROOT / path
    return file.read_text("utf-8") if file.exists() else ""


def note(text: str) -> None:
    print(("::warning::" if os.environ.get("GITHUB_ACTIONS") == "true" else "NOTE ") + text)


def section(path: str, heading: str) -> str:
    """Return the text under a ``##`` heading, with a note when there is none."""
    _, _, text = read(path).partition(f"\n## {heading}\n")
    if not text:
        note(f"{path} has no section {heading!r}: update scripts/check_doc_lists.py")
    return text.partition("\n## ")[0]


def module_map() -> list[str]:
    text = section("AGENTS.md", "Architecture map")
    if not text:
        return []
    named = set(re.findall(r"`src/(\w+)\.rs`", text))
    for group in re.findall(r"`src/\{([\w,]+)\}\.rs`", text):
        named.update(group.split(","))
    files = {path.stem for path in (ROOT / "src").glob("*.rs")}
    return [
        f"the architecture map in AGENTS.md has no line for src/{name}.rs"
        for name in sorted(files - named - {"main"})
    ] + [
        f"the architecture map in AGENTS.md names src/{name}.rs, which does not exist"
        for name in sorted(named - files)
    ]


def limits() -> list[str]:
    code = re.sub(r"//.*", "", read("src/unpack/limits.rs"))
    values: dict[str, int] = {}
    for name, value in re.findall(r"\bconst (\w+): \w+ =\s*([^;]+);", code):
        # Names, numbers and operators only. A constant that needs more stays unknown.
        if re.fullmatch(r"[\w\s*+<>()-]+", value):
            try:
                values[name] = eval(value, {"__builtins__": {}}, values)
            except (ArithmeticError, NameError, SyntaxError, TypeError, ValueError):
                pass
    rows = re.findall(r"^\| (.+?) \| (.+?) \|$", read("docs/usage.md"), re.M)
    found = []
    for label, name in LIMITS.items():
        cells = [cell.replace(",", "") for text, cell in rows if text.startswith(label)]
        # "2 GiB plus 2 MiB (2050 MiB)" gives one amount twice, and each must be right.
        amounts = [
            sum(int(n) << UNITS[unit] for n, unit in re.findall(r"(\d+) (\w+)", text))
            for text in re.findall(rf"{AMOUNT}(?: plus {AMOUNT})*", "".join(cells))
        ]
        if len(cells) == 1 and cells[0].isdecimal():
            amounts = [int(cells[0])]
        if name not in values or len(cells) != 1 or not amounts:
            note(f"cannot compare {name} with docs/usage.md: update scripts/check_doc_lists.py")
        elif set(amounts) != {values[name]}:
            found.append(f'docs/usage.md gives "{cells[0]}" for {name}, which is {values[name]}')
    return found


def proc_helpers() -> None:
    lines = read("AGENTS.md").splitlines()
    entry = next((line for line in lines if "`src/proc.rs` runs" in line), "")
    known = set(re.findall(r"`(\w+)`", entry))
    for module in PROC_USERS:
        # The sentence on the module, from its "use" on.
        sentence = re.search(rf"`src/{module}\.rs`(?:(?!\. ).)*?\buses? (.*?)\.(?: |$)", entry)
        named = set(re.findall(r"`(\w+)`", sentence[1])) if sentence else set()
        files = [*ROOT.glob(f"src/{module}.rs"), *ROOT.glob(f"src/{module}/**/*.rs")]
        code = "\n".join(re.sub(r"//.*", "", path.read_text("utf-8")) for path in files)
        uses = " ".join(re.findall(r"\bproc::(\w+|\{[^}]*\})", code))
        for name in sorted(named ^ (known & set(re.findall(r"\w+", uses)))):
            verb = "names" if name in named else "lacks"
            note(f"the src/proc.rs entry of AGENTS.md {verb} `{name}` for src/{module}.rs")


def skips() -> None:
    spans = re.findall(r"`([^`\n]+)`", section("CONTRIBUTING.md", "Development setup"))
    listed = {word.partition(".so")[0] for word in re.findall(r"[\w.+-]+", " ".join(spans))}
    call = r'\b(?:skip_required|skip_optional|required!|optional!)\([^;]*?"([^"]* [^"]*)"\s*,?\s*\)'
    needs = r"\b(?:no|needs)(?: versioned)?(?: host)? ([a-z][\w+-]+)(?=$|,| or | to )"
    tool = needs + r"|([a-z][\w+-]+) is not installed"
    for path in sorted([*(ROOT / "src").rglob("*.rs"), *(ROOT / "tests").rglob("*.rs")]):
        for reason in sorted(set(re.findall(call, path.read_text("utf-8")))):
            for name in map("".join, re.findall(tool, reason)):
                if name not in listed:
                    where = path.relative_to(ROOT)
                    note(f'CONTRIBUTING.md does not name `{name}`: {where} skips for "{reason}"')


def main() -> int:
    proc_helpers()
    skips()
    faults = module_map() + limits()
    for fault in faults:
        print(f"FAIL {fault}")
    if faults:
        return 1
    print("OK   the architecture map and the limits table agree with the code")
    return 0


if __name__ == "__main__":
    sys.exit(main())
