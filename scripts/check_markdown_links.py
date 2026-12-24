#!/usr/bin/env python3
"""Check the links in the tracked Markdown files that lead to a file of this repository.

The file, and an ``#anchor`` in a Markdown file, must exist, for relative links and for addresses
of GitHub's ``main`` and of the docs site under ``latest`` or ``dev``. A relative link in ``docs/``
needs an anchor that GitHub and the site both make. A heading must not end in ``{ #id }``, which
GitHub shows as text. It skips code and HTML comments, and fetches nothing. Of the links in
CHANGELOG.md, it checks only the addresses of the docs site, also those with no version.
Each anchor in ``docs_anchors.txt`` must stay on its page, because old links lead to it.
Exit codes: ``0`` no fault; ``1`` a fault, and each one is printed.
"""

from __future__ import annotations

import html
import posixpath
import re
import subprocess
import sys
import unicodedata
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent
GITHUB = "https://github.com/schubydoo/scratchsmith/"
SITE = "https://schubydoo.github.io/scratchsmith/"
ITEM = re.compile(r"[ >]*(?:[-*+]|\d+[.)]) ")
FENCE = re.compile(r"[ >]*(?:(?:[-*+]|\d+[.)]) +)*(`{3,}(?!.*`)|~{3,})")
CODE = re.compile(r"(?<!`)(`+)(?!`)((?:(?!\n\s*\n).)+?)(?<!`)\1(?!`)", re.S)
# The first of the two that starts wins: "<!--" in code is text, and so is a backtick in a comment.
CODE_OR_COMMENT = re.compile(rf"{CODE.pattern}|<!--.*?-->", re.S)
HEADING = re.compile(
    r"^[ >]*(?:[-*+] +|\d+\. +)?#{1,6} +(.*?)(?: +#+)? *$"
    r"|^ {0,3}([^\s#>|-][^\n]*)\n {0,3}(?:=+|--+) *$",  # underlined
    re.M,
)
LINK = re.compile(
    # [text](target "title"), and the target can hold (parentheses).
    r"""\]\(\s*<?((?:[^()\s>]|\([^()\s]*\))+)>?(?:\s+["'(][^\n]*?["')])?\s*\)"""
    r"""|^ {0,3}\[[^\]^][^\]]*\]:[ ]+<?([^\s>]+)>?(?:[ ]+["'(].*)?[ ]*$"""  # [name]: target
    r"""|\b(?:href|src)=["']([^"']+)["']"""  # HTML
    # A bare address, without the punctuation after it.
    rf"""|(?<![\w("'=])((?:{re.escape(GITHUB)}|{re.escape(SITE)})[^\s<>"'()\[\]|*]*[\w/#-])""",
    re.M,
)


def blank(match: re.Match[str]) -> str:
    """Take text out and keep its line breaks, so that line numbers stay right."""
    return "\n" * match[0].count("\n")


def without_code(text: str) -> str:
    """Empty the lines of code blocks and of the front matter, and take HTML comments out."""
    lines, fence, in_list, after_blank = [], "", False, True
    for line in re.sub(r"\A---\n.*?\n---\n", blank, text, flags=re.S).split("\n"):
        if fence:
            if re.fullmatch(rf"[ >]*{re.escape(fence[0])}{{{len(fence)},}} *", line):
                fence = ""
            line = ""
        elif opened := FENCE.match(line):
            fence, line, after_blank = opened[1], "", True
        elif line.strip():
            indent = len(line) - len(line.lstrip(" "))
            if ITEM.match(line) and indent < 4:
                in_list = True
            elif after_blank and indent == 0:
                in_list = False
            # In a list, the text of an item can stand at 4 spaces too.
            if after_blank and indent >= (8 if in_list else 4):
                lines.append("")
                continue
            after_blank = False
        else:
            after_blank = True
        lines.append(line)
    return CODE_OR_COMMENT.sub(lambda m: m[0] if m[1] else blank(m), "\n".join(lines))


def slugs(text: str) -> tuple[set[str], set[str]]:
    """Return the anchors that GitHub and the docs site make of a page without its code blocks."""
    github = set(re.findall(r"""<[a-z][^>]*\s(?:id|name)=["']([^"']+)["']""", CODE.sub("", text)))
    site = set(github)
    for heading in ("".join(groups) for groups in HEADING.findall(text)):
        plain = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", heading)
        # A tag in code is text.
        parts = re.split(r"(`[^`]*`)", plain)
        plain = "".join(p.strip("`") if p[:1] == "`" else unmarked(p) for p in parts)
        plain = html.unescape(plain).strip()
        add(github, re.sub(r"[^\w\- ]", "", plain.lower()).replace(" ", "-"), "-")
        ascii_only = unicodedata.normalize("NFKD", plain).encode("ascii", "ignore").decode()
        word = re.sub(r"[^\w\s-]", "", ascii_only).strip().lower()
        add(site, re.sub(r"[-\s]+", "-", word), "_")
    return github, site


def unmarked(text: str) -> str:
    """Take the HTML tags and the underscores of _emphasis_ out of a text with no code."""
    return re.sub(r"(?<!\w)_+(?=\S)(.+?)(?<=\S)_+(?!\w)", r"\1", re.sub(r"<[^>]+>", "", text))


def add(found: set[str], slug: str, joint: str) -> None:
    """Add a slug. A repeated one gets a number, as GitHub and the site do."""
    unique, number = slug, 0
    while unique in found:
        number += 1
        unique = f"{slug}{joint}{number}"
    found.add(unique)


def resolve(page: str, target: str) -> tuple[str, str, str] | None:
    """Return the file, the anchor, and the kind of the link. None is not checked."""
    path, _, anchor = target.partition("#")
    path, anchor = unquote(path.partition("?")[0]), unquote(anchor)
    # A line of a file, or the top of a page. Neither is an anchor of the text.
    if re.fullmatch(r"L\d+(?:C\d+)?(?:-L\d+(?:C\d+)?)?|top", anchor):
        anchor = ""
    if target.startswith(SITE):
        version, _, rest = path[len(SITE) :].partition("/")
        if page == "CHANGELOG.md" and version[:1].isalpha() and version not in ("latest", "dev"):
            rest = version  # The site redirects an address with no version to `latest`.
        elif version not in ("latest", "dev") or "." in rest:
            return None
        return f"docs/{rest.strip('/') or 'index'}.md", anchor, "site"
    if main := re.match(re.escape(GITHUB) + r"(?:blob|tree)/main/(.+)", path):
        return main[1].rstrip("/"), anchor, "github"
    if re.match(r"[a-z][a-z0-9+.-]*:|//", target, re.I):
        return None
    # GitHub reads a leading slash from the root, and knope copies a changeset to a file there.
    base = "" if path.startswith("/") or page.startswith(".changeset/") else posixpath.dirname(page)
    joined = posixpath.normpath(posixpath.join(base, path.lstrip("/")))
    if joined.startswith("../.."):
        return None  # An address of GitHub, not a file.
    return (joined if path else page), anchor, "relative"


def check(pages: dict[str, str], files: set[str], old: list[str]) -> list[str]:
    folders = {parent.as_posix() for name in files for parent in Path(name).parents}
    pages = {name: without_code(text) for name, text in pages.items()}
    anchors = {name: slugs(text) for name, text in pages.items()}
    faults = []
    for link in old:
        name, _, anchor = link.partition("#")
        if not any(anchor in found for found in anchors.get(name, ())):
            faults.append(f'{link}: old links lead here: put <a id="{anchor}"></a> on the page')
    for page, prose in pages.items():
        for heading in HEADING.finditer(prose):
            if re.search(r"\{:? *[#.][^}]*\}$", heading[1] or heading[2]):
                line = prose.count("\n", 0, heading.start()) + 1
                faults.append(
                    f"{page}:{line}: GitHub shows the braces of this heading as text: "
                    'put <a id="..."></a> before it instead'
                )
        prose = CODE.sub(blank, prose)
        for link in LINK.finditer(prose):
            target = html.unescape(next(filter(None, link.groups())))
            found = resolve(page, target)
            if found is None:
                continue
            name, anchor, kind = found
            if page == "CHANGELOG.md" and kind != "site":
                continue
            line = prose.count("\n", 0, link.start(link.lastindex or 0)) + 1
            where = f"{page}:{line}: {target}"
            if name not in files and name not in folders:
                faults.append(f"{where}: there is no {name}")
            elif anchor and name in anchors:
                github, site = anchors[name]
                both = kind == "relative" and page.startswith("docs/") and name.startswith("docs/")
                if kind != "site" and anchor not in github:
                    faults.append(f"{where}: GitHub makes no such anchor in {name}")
                if (kind == "site" or both) and anchor not in site:
                    faults.append(f"{where}: the docs site makes no such anchor in {name}")
    return faults


def main() -> int:
    listed = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, check=True, stdout=subprocess.PIPE)
    # A file deleted but not yet committed is still listed.
    files = {f for f in listed.stdout.decode().split("\0") if f and (ROOT / f).exists()}
    names = sorted(f for f in files if f.endswith(".md"))
    old = (ROOT / "scripts/docs_anchors.txt").read_text("utf-8").split()
    faults = check({name: (ROOT / name).read_text("utf-8") for name in names}, files, old)
    if not names:
        faults.append("no tracked Markdown files")
    if not old:
        faults.append("scripts/docs_anchors.txt has no anchors")
    for fault in faults:
        # One line, so that a link with %0A cannot put a "::" workflow command at a line start.
        print("FAIL " + " ".join(fault.split()))
    if faults:
        return 1
    print(f"OK   the links and anchors of {len(names)} Markdown files lead somewhere")
    return 0


if __name__ == "__main__":
    sys.exit(main())
