---
default: patch
---

#### A failed write to standard output exits 1

Up to 2.6.4, outside GitHub Actions, a failed write to standard output ended scratchsmith with a panic (exit 134 in the release binary). A full disk and a closed pipe, such as `| head` after `head` exits, both did this. Now scratchsmith prints `error: writing stdout failed:` with the reason on standard error and exits 1, as it already did under GitHub Actions. Outside Actions, `pack --watch` prints that line after each round whose report is lost, and goes on.
