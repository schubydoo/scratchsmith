#!/usr/bin/env python3
"""Compare lists in the docs with the code.

Three comparisons fail: the ``src/*.rs`` files with the architecture map of AGENTS.md, the limits
table of docs/inspect.md with ``src/unpack/limits.rs``, and the cases of docs/security-changes.md with
its table, with "All cases" in docs/deprecations.md and with the ``security`` changesets. The rest only
prints notes: a limit that the script cannot compare, and the tools in the skip reasons of the tests
that CONTRIBUTING.md does not name.
Exit codes: ``0`` no difference found in the first three; ``1`` a difference, and each one is printed.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

from check_markdown_links import slugs

ROOT = Path(__file__).resolve().parent.parent
LIMITS = {
    "One layer, once decompressed": "MAX_TOTAL_BYTES",
    "All layers together, once decompressed": "MAX_TOTAL_BYTES",
    "Layers that one manifest lists": "MAX_LAYERS",
    "Files, directories and links in all": "MAX_IMAGE_ENTRIES",
    "Directories that whiteouts alone make": "MAX_MARKER_DIRS",
    "The path of one entry": "MAX_IMAGE_PATH",
    "The paths of one layer's entries": "MAX_LAYER_PATHS",
    "Entries, whiteouts and names of PAX global headers": "MAX_LAYER_RECORDS",
    "Parent directories that one entry makes": "MAX_DIRS_PER_ENTRY",
    "The setuid, setgid, restricted directory, device": "MAX_RECORD_BYTES",
    "The paths of lower directories": "MAX_RECORD_BYTES",
    "The names of the links that the archive itself": "MAX_RECORD_BYTES",
    "A GNU long name or long link": "META_MAX",
    "Every byte of the first read": "MAX_TOTAL_BYTES",
    "One archive entry": "MAX_ENTRY_BYTES",
    "`index.json`, `manifest.json`": "MAX_JSON_BYTES",
}
TABLE = ("docs/security-changes.md", "The cases by version")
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
    table = next((text for text in read("docs/inspect.md").split("\n\n") if first in text), "")
    rows = re.findall(r"^\| (.+?) \| (.+?) \|$", table, re.M)[1:]  # without the header
    found = [] if rows else [f'docs/inspect.md has no limits table with a row "{next(iter(LIMITS))}"']
    for text, _ in rows:
        if not text.startswith(tuple(LIMITS)):
            note(f'scripts/check_doc_lists.py does not compare the limit "{text}" of docs/inspect.md')
    for name in re.findall(r"\bconst (MAX_\w+):", code):
        if name not in LIMITS.values():
            note(f"scripts/check_doc_lists.py does not compare {name}: is it in docs/inspect.md?")
    for label, name in LIMITS.items():
        cells = [cell.replace(",", "") for text, cell in rows if text.startswith(label)]
        cell = CELL.fullmatch(cells[0]) if len(cells) == 1 else None
        # An amount that the cell gives twice must be right in both forms.
        texts = filter(None, cell.groups() if cell else ())
        amounts = [int(text) if text.isdecimal() else size(text) for text in texts]
        if name not in values or not amounts:
            note(f"cannot compare {name} with docs/inspect.md: update scripts/check_doc_lists.py")
        elif set(amounts) != {values[name]}:
            found.append(f'docs/inspect.md gives "{cells[0]}" for {name}, which is {values[name]}')
    return found


def version(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split("."))


def listed(versions: set[str]) -> str:
    names = sorted(versions, key=version)
    return " and ".join(filter(None, [", ".join(names[:-1]), names[-1]]))


def security() -> list[str]:
    page = read(TABLE[0])
    # Each case with its anchors and its text. The anchors of a case can stand in the lines before its
    # heading, down from its <details> line.
    cases: dict[str, tuple[set[str], str]] = {}
    for part in re.split(r"^(?=<details\b|## )", page, flags=re.M):
        for title in re.findall(r"^### (.+)$", part, re.M):
            cases[title] = (set().union(*slugs(part)), part)
    table = re.findall(r"^\|(?! Version |-)(.*)$", section(*TABLE), re.M)
    rows = [m.groups() for row in table if (m := re.fullmatch(r" (\d+\.\d+\.\d+) \| (.+) \|\s*", row))]
    if not cases or not rows:
        return [f"{TABLE[0]} has no cases, or no table under '{TABLE[1]}'"]
    versions = [version(number) for number, _ in rows]
    found = []
    if len(rows) != len(table):
        found.append(f"a row of the table in {TABLE[0]} does not start with a version such as 2.7.0")
    if versions != sorted(versions, reverse=True):
        found.append(f"the table in {TABLE[0]} is not in the order of the versions, newest first")
    for number, cells in rows:
        if len(re.split(r" \| ", cells)) != 3:
            found.append(f"a row for {number} in the table of {TABLE[0]} does not have four cells")
        if not any(f"](#{anchor})" in cells for anchors, _ in cases.values() for anchor in anchors):
            found.append(f"a row for {number} in the table of {TABLE[0]} links to no case")
    in_list = section("docs/deprecations.md", "All cases")
    of_case = {}
    for title, (anchors, text) in cases.items():
        of_case[title] = {n for n, cells in rows if any(f"](#{a})" in cells for a in anchors)}
        if not of_case[title]:
            found.append(f'the table in {TABLE[0]} has no row for the case "{title}"')
        elif f"\n- **Changed in:** {listed(of_case[title])}\n" not in text:
            found.append(
                f'the case "{title}" needs the line "- **Changed in:** {listed(of_case[title])}", '
                "the versions of its rows in the table"
            )
        for name in ("Before", "Now", "Also hits"):
            if f"\n- **{name}:** " not in text:
                found.append(f'the case "{title}" in {TABLE[0]} has no part "- **{name}:**"')
        if not any(f"](security-changes.md#{anchor})" in in_list for anchor in anchors):
            found.append(f'"All cases" in docs/deprecations.md has no line for the case "{title}"')
    return found + fragments(cases, of_case)


def fragments(cases: dict[str, tuple[set[str], str]], of_case: dict[str, set[str]]) -> list[str]:
    """Compare the rows with the released versions and with the changesets of the next one."""
    texts = {p: p.read_text("utf-8") for p in sorted((ROOT / ".changeset").glob("*.md"))}
    # The same front matter as in check_changesets.py.
    kinds = {p: set(re.findall(r"\A---\s*\ndefault: (\S+)\s*\n", t)) for p, t in texts.items()}
    released = set(re.findall(r"^## (\d+\.\d+\.\d+)\b", read("CHANGELOG.md"), re.M))
    number = re.search(r'^version = "(\d+)\.(\d+)\.(\d+)"', read("Cargo.toml"), re.M)
    if not number or not released:
        return ["Cargo.toml or CHANGELOG.md has no version: update scripts/check_doc_lists.py"]
    major, minor, patch = map(int, number.groups())
    pending = set().union(*kinds.values())
    if "major" in pending:
        after = f"{major + 1}.0.0"
    elif "minor" in pending:
        after = f"{major}.{minor + 1}.0"
    else:
        after = f"{major}.{minor}.{patch + 1}"
    found = []
    linked: set[str] = set()
    for path, text in texts.items():
        if "security" not in kinds[path]:
            continue
        links = set(re.findall(r"/security-changes/#([\w-]+)", text))
        titles = [title for title, (anchors, _) in cases.items() if anchors & links]
        linked.update(titles)
        name = path.relative_to(ROOT)
        if not titles:
            note(
                f"{name} links to no case of {TABLE[0]}. If it uses the security exception, write the "
                "case, and link to it with "
                "https://schubydoo.github.io/scratchsmith/latest/security-changes/#<anchor>"
            )
        elif not any(after in of_case[title] for title in titles):
            found.append(
                f'{name} links to the case "{titles[0]}", and the table in {TABLE[0]} has no row for it '
                f"with the version {after}"
            )
    for title, numbers in of_case.items():
        for n in sorted(numbers - released):
            if n != after:
                found.append(
                    f'the table in {TABLE[0]} has a row for {n} on the case "{title}". CHANGELOG.md has no '
                    f"such version. Name the release that has the change (the last one is {number[0][11:-1]}, "
                    f"the next one {after})"
                )
            elif title not in linked:
                found.append(
                    f'the table in {TABLE[0]} has a row for {n} on the case "{title}", '
                    "and no changeset of the type security links to that case"
                )
    return found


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
    skips()
    faults = module_map() + limits() + security()
    for fault in faults:
        print(f"FAIL {fault}")
    if faults:
        return 1
    print("OK   no difference found in the architecture map, the limits table and the security cases")
    return 0


if __name__ == "__main__":
    sys.exit(main())
