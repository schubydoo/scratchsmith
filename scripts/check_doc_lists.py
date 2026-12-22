#!/usr/bin/env python3
"""Compare lists in the docs with the code.

Two comparisons fail: the ``src/*.rs`` files with the architecture map of AGENTS.md, and the limits
table of docs/usage.md with ``src/unpack/limits.rs``. The rest only prints notes: a limit that the
script cannot compare, the helpers that the ``src/proc.rs`` entry of AGENTS.md gives for smoke,
doctor and rpm, and the tools in the skip reasons of the tests that CONTRIBUTING.md does not name.
Exit codes: ``0`` no difference found in the first two; ``1`` a difference, and each one is printed.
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
AMOUNT = r"\d+ (?:bytes|[KMG]iB)"
# "500", "2 GiB plus 2 MiB (2050 MiB)", or the row on a pipe. Another form is not compared.
CELL = re.compile(
    rf"(\d+)|(?:the size of the archive file or )?({AMOUNT}(?: plus {AMOUNT})*)"
    rf"(?: \(({AMOUNT})\))?(?: for an archive read from a pipe)?"
)


def read(path: str) -> str:
    file = ROOT / path
    return file.read_text("utf-8") if file.exists() else ""


def note(text: str) -> None:
    # One line, so that a quoted text cannot put a "::" workflow command at a line start.
    text = " ".join(text.split())
    print(("::warning::" if os.environ.get("GITHUB_ACTIONS") == "true" else "NOTE ") + text)


def section(path: str, heading: str) -> str:
    return read(path).partition(f"\n## {heading}\n")[2].partition("\n## ")[0]


def module_map() -> list[str]:
    text = section("AGENTS.md", "Architecture map")
    if not text:
        return ["AGENTS.md has no section 'Architecture map': update scripts/check_doc_lists.py"]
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


def size(text: str) -> int:
    return sum(int(n) << UNITS[unit] for n, unit in re.findall(r"(\d+) (\w+)", text))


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
    first = f"| {next(iter(LIMITS))} |"
    table = next((text for text in read("docs/usage.md").split("\n\n") if first in text), "")
    rows = re.findall(r"^\| (.+?) \| (.+?) \|$", table, re.M)[1:]  # without the header
    found = []
    for text, _ in rows:
        if not text.startswith(tuple(LIMITS)):
            note(f'scripts/check_doc_lists.py does not compare the limit "{text}" of docs/usage.md')
    for name in re.findall(r"\bconst (MAX_\w+):", code):
        if name not in LIMITS.values():
            note(f"scripts/check_doc_lists.py does not compare {name}: is it in docs/usage.md?")
    for label, name in LIMITS.items():
        cells = [cell.replace(",", "") for text, cell in rows if text.startswith(label)]
        cell = CELL.fullmatch(cells[0]) if len(cells) == 1 else None
        # An amount that the cell gives twice must be right in both forms.
        texts = filter(None, cell.groups() if cell else ())
        amounts = [int(text) if text.isdecimal() else size(text) for text in texts]
        if name not in values or not amounts:
            note(f"cannot compare {name} with docs/usage.md: update scripts/check_doc_lists.py")
        elif set(amounts) != {values[name]}:
            found.append(f'docs/usage.md gives "{cells[0]}" for {name}, which is {values[name]}')
    return found


def proc_helpers() -> None:
    lines = read("AGENTS.md").splitlines()
    entry = next((line for line in lines if "`src/proc.rs` runs" in line), "")
    if not entry:
        note("AGENTS.md has no src/proc.rs entry: update scripts/check_doc_lists.py")
        return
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
    setup = section("CONTRIBUTING.md", "Development setup")
    if not setup:
        note("CONTRIBUTING.md has no 'Development setup': update scripts/check_doc_lists.py")
        return
    spans = re.findall(r"`([^`\n]+)`", setup)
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
    print("OK   no difference found in the architecture map and the limits table")
    return 0


if __name__ == "__main__":
    sys.exit(main())
