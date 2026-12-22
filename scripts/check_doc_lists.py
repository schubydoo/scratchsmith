#!/usr/bin/env python3
"""Check the lists in the docs that mirror the code. Each of them was wrong in a past release.

- The architecture map of AGENTS.md names every file directly under ``src/``, and no other.
- Its entry on ``src/proc.rs`` names the process helpers that three modules use, and no other.
- CONTRIBUTING.md names what each test needs: a ``skip_required`` reason in the strict list, a
  ``skip_optional`` one in the paragraph on what stays optional.
- The table of limits in docs/usage.md gives the values of ``src/unpack/limits.rs``.

A skip reason is free text. It passes when one of its words, other than the common ones, is in the
list, so the check finds a tool that the list lacks, not a wrong word about it. A reason that a
variable holds is not read.

Exit codes: ``0`` the lists and the code agree; ``1`` they do not, and each fault is printed.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# The modules whose helpers the entry on src/proc.rs lists.
PROC_USERS = ("smoke", "doctor", "rpm")
# Helpers for text, which that entry leaves out.
PROC_TEXT = {"quote_output", "limit_text"}

COMMON = set(
    """a already an and as be beside binary build building cannot dependency does for from half has
    host in installed is it lacks library make need needs no not of on or out pack present program
    proves run runs running so test that the this to with""".split()
)
# A reason that names its need in other words, and the text to look for instead.
MEANS = {r"\broot\b": "non-root user", r"\bfixture\b": "`cc`"}
# Reasons that are right with no entry in the list.
NO_ENTRY = {
    # The suite needs it everywhere, as "Development setup" says.
    "ldconfig is not installed",
    # Strict only in the ignored distro-image tests, as the text on what stays optional says.
    "no skopeo",
    # About the layout of the host, not about a tool.
    "host cannot compile, or already has the directory",
    "no host library with a dependency the program lacks",
    "the tree is laid out for an x86_64 host",
}

STRING = r'"(?:\\.|[^"\\])*"'
SKIP = re.compile(
    rf"\b(?:(skip_required|required!)|skip_optional|optional!)\s*"
    rf"\(((?:[^()\"]|{STRING}|\((?:[^()\"]|{STRING}|\([^()]*\))*\))*)\)"
)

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
COUNTS = {"MAX_LAYERS", "MAX_IMAGE_ENTRIES", "MAX_DIRS_PER_ENTRY"}


def read(path: str) -> str:
    return (ROOT / path).read_text("utf-8")


def between(text: str, start: str, end: str) -> str:
    """Return the text after ``start`` up to ``end``, or nothing when one is missing."""
    _, found, rest = text.partition(start)
    body, closed, _ = rest.partition(end)
    return body if found and closed else ""


def module_map() -> list[str]:
    section = between(read("AGENTS.md"), "## Architecture map\n", "\n## ")
    named = set(re.findall(r"`src/(\w+)\.rs`", section))
    for group in re.findall(r"`src/\{([\w,]+)\}\.rs`", section):
        named.update(group.split(","))
    # The map names main.rs only beside lib.rs.
    files = {path.stem for path in (ROOT / "src").glob("*.rs")} - {"main"}
    return [f"the map does not name src/{name}.rs" for name in sorted(files - named)] + [
        f"the map names src/{name}.rs, which does not exist" for name in sorted(named - files)
    ]


def proc_helpers() -> list[str]:
    lines = read("AGENTS.md").splitlines()
    entry = next((line for line in lines if "`src/proc.rs` runs" in line), "")
    found = []
    for module in PROC_USERS:
        # The sentence on the module, from its "use" on.
        sentence = re.search(rf"`src/{module}\.rs`(?:(?!\. ).)*?\buses? (.*?)\.(?: |$)", entry)
        named = set(re.findall(r"`(\w+)`", sentence[1])) if sentence else set()
        code = read(f"src/{module}.rs").partition("\n#[cfg(test)]\nmod tests {")[0]
        code = re.sub(r"//.*", "", code)
        used = set(re.findall(r"\bproc::([a-z]\w*|[A-Z]\w*[a-z]\w*)\b", code)) - PROC_TEXT
        for name in used - named:
            found.append(f"the src/proc.rs entry lacks {name}, which src/{module}.rs uses")
        for name in named - used:
            found.append(f"the src/proc.rs entry names {name}, which src/{module}.rs does not use")
    return sorted(found)


def skip_reasons() -> dict[tuple[bool, str], str]:
    """Return each reason, with whether it is strict, and a file that gives it."""
    sources = {
        path.relative_to(ROOT).as_posix(): path.read_text("utf-8")
        for folder in ("src", "tests")
        for path in sorted((ROOT / folder).rglob("*.rs"))
    }
    consts = {}
    for text in sources.values():
        consts.update(re.findall(rf"\bconst (\w+): &str =\s*({STRING})", text))
    reasons = {}
    for name, text in sources.items():
        if name == "src/test_support.rs":
            continue
        for call in SKIP.finditer(text):
            last = call[2].rstrip(", \n").rpartition(",")[2].strip()
            strings = re.findall(STRING, call[2])
            reason = consts.get(last) if last.isidentifier() else strings and strings[-1]
            if reason:
                reason = re.sub(r"\\\n\s*", "", reason[1:-1])
                reasons.setdefault((bool(call[1]), reason), name)
    return reasons


def skips() -> list[str]:
    doc = read("CONTRIBUTING.md")
    strict = between(doc, "These are strict in CI:", "A missing one")
    optional = between(doc, "in any case.\n", "If your own machine")
    found = [] if strict and optional else ["CONTRIBUTING.md has no strict or optional list"]
    for (required, reason), name in skip_reasons().items():
        listed = (strict if required else optional).lower()
        words = set(re.findall(r"[\w.+-]+", reason.lower())) - COMMON
        looked = [text for word, text in MEANS.items() if re.search(word, reason)] or words
        if reason in NO_ENTRY or any(
            re.search(rf"(?<![\w-]){re.escape(text)}(?![\w-])", listed) for text in looked
        ):
            continue
        kind = "strict" if required else "optional"
        found.append(f'the {kind} list of CONTRIBUTING.md has nothing for "{reason}" ({name})')
    return found


def limits() -> list[str]:
    code = re.sub(r"//.*", "", read("src/unpack/limits.rs"))
    values: dict[str, int] = {}
    for name, value in re.findall(r"const (\w+): \w+ = ([^;]+);", code):
        value = re.sub(r"[A-Z]\w+", lambda m: str(values[m[0]]), value).replace("_", "")
        if not re.fullmatch(r"[\d\s*+>()]+", value):
            return [f"cannot read the value of {name} in src/unpack/limits.rs"]
        values[name] = eval(value)  # Only digits, `*`, `+`, `>>` and parentheses.
    table = between(read("docs/usage.md"), "#### The limits of `unpack`", "</details>")
    rows = dict(re.findall(r"^\| (.+?) \| (.+?) \|$", table, re.M))
    found = []
    for start, name in LIMITS.items():
        value = values.get(name)
        cells = [cell for label, cell in rows.items() if label.startswith(start)]
        if value is None or len(cells) != 1:
            found.append(f"no single row and value for {name}: change LIMITS in this script")
            continue
        if name in COUNTS:
            text = f"{value:,}"
        else:
            units = ((30, "GiB"), (20, "MiB"), (10, "KiB"), (0, "bytes"))
            shift, unit = next(u for u in units if value % (1 << u[0]) == 0)
            text = f"{value >> shift} {unit}"
        if not re.search(rf"(?<![\d,]){text}\b", cells[0]):
            found.append(f'docs/usage.md gives "{cells[0]}" for {name}, which is {text}')
    return found


def main() -> int:
    faults = module_map() + proc_helpers() + skips() + limits()
    for fault in faults:
        print(f"FAIL {fault}")
    if faults:
        return 1
    print("OK   the lists in the docs agree with the code")
    return 0


if __name__ == "__main__":
    sys.exit(main())
