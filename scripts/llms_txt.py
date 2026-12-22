"""MkDocs hook: write llms.txt (llmstxt.org) into the built site.

The entries come from the nav, so a new page needs no edit here. A page that the nav leaves out
is added after the others. The top-level off-site links of the nav form the "Optional" section.

Zensical, the successor of Material for MkDocs, runs no MkDocs hooks. Its built-in `llmstxt`
plugin can replace this file after a move.
"""

from html import unescape
from pathlib import Path

_nav = None
_pages = []


def on_nav(nav, config, files):
    global _nav, _pages
    _nav = nav
    _pages = nav.pages + [f.page for f in files.documentation_pages() if f.page not in nav.pages]


def on_post_build(config):
    lines = [f"# {config.site_name}", "", f"> {config.site_description}", "", "## Docs", ""]
    for page in _pages:
        topics = "; ".join(unescape(h2.title) for h1 in page.toc for h2 in h1.children)
        # With mike, the URL names the version of this build.
        link = f"- [{unescape(page.title)}]({page.canonical_url})"
        lines.append(link + (f": {topics}" if topics else ""))
    lines += ["", "## Optional", ""]
    lines += [f"- [{item.title}]({item.url})" for item in _nav.items if item.is_link]
    Path(config.site_dir, "llms.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
