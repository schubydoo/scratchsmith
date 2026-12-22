#!/usr/bin/env python3
"""Check four lists in the docs that mirror the code.

- The architecture map of AGENTS.md names every file directly under ``src/``, except ``main.rs``,
  and no file that does not exist.
- Its entry on ``src/proc.rs`` says which helpers ``smoke.rs``, ``doctor.rs`` and ``rpm.rs`` use. A
  helper that the entry names anywhere must stand at each of these modules that uses it, and at
  none that does not. A helper that the entry does not name at all goes unseen, and so does what it
  says on ``supplychain.rs``.
- CONTRIBUTING.md names the tools that tests need: those of a ``skip_required`` reason in the strict
  list, those of a ``skip_optional`` reason there or in the paragraph on what stays optional. This
  goes one way: a tool in the list that no test needs passes.
- The table of limits in docs/usage.md gives the values of ``src/unpack/limits.rs``, each as one
  number. This covers the constants in ``LIMITS`` below, so a new constant or row goes unseen.

A skip reason is free text, so only a word that is clearly the name of a tool or a file counts (see
``tools``), and the list must have it in backticks. Another reason passes, such as one about the
user or the kernel, and so does one that a variable holds.

Only a disagreement fails. When the script cannot find a list or read a value, for example after a
heading or a constant got a new name, it prints a note, checks the rest, and needs an update.

Exit codes: ``0`` no disagreement; ``1`` there is one, and each is printed.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# The modules whose helpers the entry on src/proc.rs lists.
PROC_USERS = ("smoke", "doctor", "rpm")

# Words that stand where a tool can stand in a skip reason, but name none.
PLAIN = set(
    """access compiler disk fixture host internet kernel loader memory network permission reason
    room root route space support terminal time timezone toolchain way""".split()
)
# Strict reasons that are right with no entry in the strict list.
NO_ENTRY = {
    # The suite needs it everywhere, as "Development setup" says.
    "ldconfig is not installed",
    # Strict only in the ignored distro-image tests, as the paragraph after the list says.
    "no skopeo",
    # The list says "musl's loader at `/lib`".
    "no musl loader at /lib/ld-musl-x86_64.so.1",
}

STRING = r'"(?:\\.|[^"\\])*"'
SKIP = re.compile(
    rf"\b(?:(skip_required|required!)|skip_optional|optional!)\s*"
    rf"\(((?:[^()\"]|{STRING}|\((?:[^()\"]|{STRING}|\([^()]*\))*\))*)\)"
)
NAME = r"([a-z][\w.+-]*\w)"
TOOL = [
    re.compile(pattern)
    for pattern in (
        r"`([\w$][\w.+-]*)[^`]*`",  # code, such as `unshare -r`
        r"(?<![\w}])/(?:[\w<>.-]+/)*([\w.-]+)",  # a path, by its last part
        r"\b(lib(?!rar)\w+)",  # libz, libc.so.6
        rf"(?:^|, |\bor )no {NAME}"
        r"(?=$|,| (?:or|to|database|on this host|(?:at|on) (?:the )?PATH)\b)",
        rf"\b{NAME} (?:is )?(?:not installed|not present|unavailable)",
        rf"\bneeds (?:.* and )?(?:an? )?{NAME}$",
    )
]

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
    file = ROOT / path
    return file.read_text("utf-8") if file.exists() else ""


def note(text: str) -> None:
    prefix = "::warning::" if os.environ.get("GITHUB_ACTIONS") == "true" else "NOTE "
    print(f"{prefix}{text}. Update scripts/check_doc_lists.py")


def between(text: str, start: str, end: str) -> str:
    """Return the text between two patterns, or nothing when one is missing."""
    found = re.search(rf"{start}(.*?){end}", text, re.S)
    return found[1] if found else ""


def module_map() -> list[str]:
    section = between(read("AGENTS.md"), r"## Architecture map\n", r"\n## ")
    if not section:
        note('AGENTS.md has no section "Architecture map"')
        return []
    named = set(re.findall(r"`src/(\w+)\.rs`", section))
    for group in re.findall(r"`src/\{([\w,]+)\}\.rs`", section):
        named.update(group.split(","))
    files = {path.stem for path in (ROOT / "src").glob("*.rs")}
    return [
        f"the architecture map in AGENTS.md has no line for src/{name}.rs: add one"
        for name in sorted(files - named - {"main"})
    ] + [
        f"the architecture map in AGENTS.md names src/{name}.rs, which does not exist"
        for name in sorted(named - files)
    ]


def proc_uses(code: str) -> set[str] | None:
    """Return what a module takes from ``proc``, or None when a glob import hides it."""
    code = code.partition("\n#[cfg(test)]\nmod tests {")[0]
    code = re.sub(r"//.*", "", code)
    code = re.sub(r"#\[cfg\(test\)\]\s*(?:pub(?:\([^)]*\))? )?use [^;]*;", "", code)
    if re.search(r"\bproc::(?:\*|\{[^}]*\*)", code):
        return None
    uses = set(re.findall(r"\bproc::(\w+)", code))
    for group in re.findall(r"\bproc::\{([^}]*)\}", code):
        uses.update(re.findall(r"(?:^|,)\s*(\w+)", group))
    return uses


def proc_helpers() -> list[str]:
    lines = read("AGENTS.md").splitlines()
    entry = next((line for line in lines if "`src/proc.rs` runs" in line), "")
    known = set(re.findall(r"`(\w+)`", entry))
    found = []
    for module in PROC_USERS:
        # The sentence on the module, from its "use" on.
        sentence = re.search(rf"`src/{module}\.rs`(?:(?!\. ).)*?\buses? (.*?)\.(?: |$)", entry)
        used = proc_uses(read(f"src/{module}.rs"))
        if not sentence or used is None:
            note(f"cannot compare the src/proc.rs entry of AGENTS.md with src/{module}.rs")
            continue
        named = set(re.findall(r"`(\w+)`", sentence[1]))
        where = f"the src/proc.rs entry of AGENTS.md, in the sentence on src/{module}.rs,"
        found += [f"{where} lacks `{name}`: add it" for name in sorted(used & known - named)]
        found += [
            f"{where} names `{name}`, which the module does not use: remove it"
            for name in sorted(named - used)
        ]
    return found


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


def stem(name: str) -> str:
    """Return a name without the version of a library: libz.so.1 is libz."""
    return name.partition(".so")[0].lower()


def tools(reason: str) -> set[str]:
    """Return the words of a skip reason that clearly name a tool or a file."""
    return {stem(name) for form in TOOL for name in form.findall(reason)} - PLAIN


def in_backticks(text: str) -> set[str]:
    spans = " ".join(re.findall(r"`([^`]+)`", text))
    return {stem(name) for name in re.findall(r"[\w$][\w.+-]*", spans)}


def skips() -> list[str]:
    doc = read("CONTRIBUTING.md")
    strict = in_backticks(between(doc, r"These\s+are\s+strict\s+in\s+CI:", r"\n\n(?!- )"))
    optional = in_backticks(
        between(doc, r"The\s+opt-out\s+words\s+are[^\n]*\n(?:[^\n]+\n)*\n", r"\n\n")
    )
    if not strict or not optional:
        note("cannot find the strict list or the optional paragraph in CONTRIBUTING.md")
        return []
    found = []
    for (required, reason), name in skip_reasons().items():
        if required and reason in NO_ENTRY:
            continue
        missing = tools(reason) - strict - (set() if required else optional)
        kind = "strict list" if required else "paragraph on what stays optional"
        found += [
            f'{name} skips a test for "{reason}", but the {kind} in CONTRIBUTING.md has no '
            f"`{tool}`: add it there in backticks. If `{tool}` is no tool, add it to PLAIN in "
            "scripts/check_doc_lists.py, and if the reason needs no entry, add that to NO_ENTRY"
            for tool in sorted(missing)
        ]
    return found


def value_of(name: str, consts: dict[str, str]) -> int | None:
    """Return the value of an integer constant, or None when it is not plain arithmetic."""
    text = re.sub(r"(?<=\d)_?[ui](?:\d+|size)\b| as \w+", "", consts.get(name, "?"))
    for other in set(re.findall(r"\b[A-Za-z_]\w*(?:::\w+)*", text)):
        value = value_of(other, consts) if other != name else None
        if value is None:
            return None
        text = re.sub(rf"\b{re.escape(other)}\b", str(value), text)
    text = re.sub(r"(?<=\d)_(?=\d)", "", text).strip()
    # Decimal numbers and operators only, so that eval can run no code.
    if not re.fullmatch(r"(?:\d+|<<|>>|[\s*+()-])+", text):
        return None
    try:
        return eval(text)
    except (SyntaxError, TypeError, ValueError):
        return None


def limits() -> list[str]:
    code = re.sub(r"//.*", "", read("src/unpack/limits.rs"))
    consts = dict(re.findall(r"\bconst (\w+): \w+ =\s*([^;]+);", code))
    rows = re.findall(r"^\| (.+?) \| (.+?) \|$", read("docs/usage.md"), re.M)
    found = []
    for start, name in LIMITS.items():
        value = value_of(name, consts)
        cells = [cell for label, cell in rows if label.startswith(start)]
        if value is None or len(cells) != 1:
            what = f'"{start}" in docs/usage.md' if value is not None else "src/unpack/limits.rs"
            note(f"cannot check the limit {name}: no single row or readable value for it in {what}")
            continue
        units = {"": 0} if name in COUNTS else {" GiB": 30, " MiB": 20, " KiB": 10, " bytes": 0}
        right = [f"{value >> s}{u}" for u, s in units.items() if value and value % (1 << s) == 0]
        cell = re.sub(r"(?<=\d),(?=\d{3})", "", cells[0])
        if not any(re.search(rf"(?<![\d.]){text}\b", cell) for text in right):
            found.append(
                f'the row "{start}" of docs/usage.md gives "{cells[0]}", but {name} is '
                f"{right[0] if right else value}: write that number, as the error message does"
            )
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
