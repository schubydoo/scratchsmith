---
default: patch
---

#### The warnings of `pack` about a link are true, and their advice works

With `--symlinks preserve`, `pack` now warns that a link will dangle only if it leads to nothing in the finished image. In 2.7.3, it also warned about a link to a file that a later `--add-file` or `--add-binary` adds, and about some links with a `..` in the target, and it missed some links that do dangle. When the binary is a link and `--add-file` or `--add-binary` puts a file at its path, the warning now says to leave out that entry, because the advised `--symlinks copy-unsafe` fails with it. If syft or grype fails after it started outside your project, the first warning of a `--no-build` pack now says so too, and not only the final error.
