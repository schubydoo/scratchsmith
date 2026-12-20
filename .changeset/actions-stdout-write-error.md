---
default: patch
---

#### A failed write to standard output now fails the run under GitHub Actions

Under GitHub Actions, when scratchsmith could not write its standard output, for example to a full disk, it exited 0 and the output was lost. Now it prints `error: writing stdout failed:` with the reason on standard error and exits 1. A usage error still exits 2.
