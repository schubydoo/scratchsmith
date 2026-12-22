#!/usr/bin/env python3
"""Check the links of the tracked Markdown files that lead to a file of this repository.

Each such file, and each ``#anchor`` in a Markdown file, must exist. It reads relative links, links
and bare addresses of a file on GitHub's ``main``, and those of a page of the docs site under
``latest`` or ``dev``, which must be a page of this tree. It fetches nothing, so it skips every
other address, and a relative link that leaves the repository, such as
``../../security/advisories/new``. It also skips code, HTML comments, and CHANGELOG.md, which holds
old links and is generated.

A page under ``docs/`` is read on GitHub and on the site, and the two make different anchors from
one heading: "with `--verbose`" gives ``with---verbose`` on GitHub and ``with-verbose`` on the site.
So when a page of ``docs/`` links to another, or to itself, with a relative link, the anchor must
exist in both. For any other link, the place it leads to counts. ``mkdocs build --strict`` fails on
a missing page but not on a missing anchor, and it reads only ``docs/`` and the part of README.md
that docs/index.md includes. An ``{ #id }`` after a heading is a fault, because GitHub shows it as
text. Use ``<a id="..."></a>`` before the heading.

Exit codes: ``0`` every link leads somewhere; ``1`` one does not, and each fault is printed.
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
FENCE = re.compile(r"^ *(?:> ?)*(`{3,}|~{3,}).*?^ *(?:> ?)*\1[`~]* *$", re.S | re.M)
CODE = re.compile(r"(?<!`)(`+)(?!`)((?:(?!\n\s*\n).)+?)(?<!`)\1(?!`)", re.S)
COMMENT = re.compile(r"<!--.*?-->", re.S)
HEADING = re.compile(
    r"^[ >]*(?:[-*+] +|\d+\. +)?#{1,6} +(.*?)(?: +#+)? *$"
    r"|^ {0,3}([^\s#>|-][^\n]*)\n {0,3}(?:=+|--+) *$",  # underlined
    re.M,
)
LINK = re.compile(
    r"""\]\(\s*<?([^)\s>]+)>?(?:\s+["'(][^\n]*?["')])?\s*\)"""  # [text](target "title")
    r"""|^ {0,3}\[[^\]^][^\]]*\]:\s+<?([^\s>]+)"""  # [name]: target
    r"""|\b(?:href|src)=["']([^"']+)["']"""  # HTML
    # A bare address, without the punctuation after it.
    rf"""|(?<![\w("'=])((?:{re.escape(GITHUB)}|{re.escape(SITE)})[^\s<>"'()\[\]|*]*[\w/#-])""",
    re.M,
)


def blank(match: re.Match[str]) -> str:
    """Take text out and keep its line breaks, so that line numbers stay right."""
    return "\n" * match[0].count("\n")


def slugs(text: str) -> tuple[set[str], set[str]]:
    """Return the anchors of a page on GitHub and on the docs site."""
    text = re.sub(r"\A---\n.*?\n---\n", blank, text, flags=re.S)  # front matter
    text = COMMENT.sub(blank, FENCE.sub(blank, text))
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


def resolve(page: str, target: str) -> tuple[str, str, bool] | None:
    """Return the file, the anchor, and whether the link is to the site. None is not checked."""
    path, _, anchor = target.partition("#")
    path, anchor = unquote(path.partition("?")[0]), unquote(anchor)
    # A line of a file, or the top of a page. Neither is an anchor of the text.
    if re.fullmatch(r"L\d+(?:C\d+)?(?:-L\d+(?:C\d+)?)?|top", anchor):
        anchor = ""
    if target.startswith(SITE):
        version, _, rest = path[len(SITE) :].partition("/")
        if version not in ("latest", "dev") or "." in rest:
            return None
        return f"docs/{rest.strip('/') or 'index'}.md", anchor, True
    if main := re.match(re.escape(GITHUB) + r"(?:blob|tree)/main/(.+)", path):
        return main[1].rstrip("/"), anchor, False
    if re.match(r"[a-z][a-z0-9+.-]*:|//", target, re.I):
        return None
    # GitHub reads a leading slash from the root of the repository.
    base = "" if path.startswith("/") else posixpath.dirname(page)
    joined = posixpath.normpath(posixpath.join(base, path.lstrip("/")))
    if joined.startswith(".."):
        return None  # An address of GitHub, not a file.
    return (joined if path else page), anchor, False


def check(pages: dict[str, str], files: set[str]) -> list[str]:
    folders = {parent.as_posix() for name in files for parent in Path(name).parents}
    anchors = {name: slugs(text) for name, text in pages.items()}
    faults = []
    for page, text in pages.items():
        prose = COMMENT.sub(blank, FENCE.sub(blank, text))
        if page.startswith("docs/"):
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
            name, anchor, on_site = found
            line = prose.count("\n", 0, link.start(link.lastindex or 0)) + 1
            where = f"{page}:{line}: {target}"
            if name not in files and name not in folders:
                faults.append(f"{where}: there is no {name}")
            elif anchor and name in anchors:
                github, site = anchors[name]
                docs = name.startswith("docs/")
                if not on_site and anchor not in github:
                    faults.append(f"{where}: GitHub makes no such anchor in {name}")
                if docs and (on_site or page.startswith("docs/")) and anchor not in site:
                    faults.append(f"{where}: the docs site makes no such anchor in {name}")
    return faults


def main() -> int:
    listed = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, check=True, stdout=subprocess.PIPE)
    # A file deleted but not yet committed is still listed.
    files = {f for f in listed.stdout.decode().split("\0") if f and (ROOT / f).exists()}
    names = sorted(f for f in files if f.endswith(".md") and f != "CHANGELOG.md")
    faults = check({name: (ROOT / name).read_text("utf-8") for name in names}, files)
    if not names:
        faults.append("no tracked Markdown files")
    for fault in faults:
        print(f"FAIL {fault}")
    if faults:
        return 1
    print(f"OK   the links and anchors of {len(names)} Markdown files lead somewhere")
    return 0


if __name__ == "__main__":
    sys.exit(main())
