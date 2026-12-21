---
default: patch
---

#### A failed write to standard output exits 1

In 2.6.4 outside GitHub Actions, a failed write to standard output ended scratchsmith with a panic. The release binary aborted with exit 134. A full disk and a closed pipe, such as `| head` after `head` exits, both did this. Now scratchsmith prints `error: writing stdout failed:` with the reason on standard error and exits 1, as it already did under GitHub Actions.
