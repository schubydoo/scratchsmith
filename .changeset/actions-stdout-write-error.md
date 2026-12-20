---
default: patch
---

#### A failed write to standard output now fails the run under GitHub Actions

Under GitHub Actions, when a write to standard output failed, for example on a full disk, scratchsmith could exit 0 and the output was lost. Now, when a command fails to write its output, it prints `error: writing stdout failed:` with the reason on standard error and exits 1. When `head` exits before the output ends, scratchsmith exits 1 the same way, so a step with `pipefail` fails. A `pipefail` step that runs `scratchsmith ... | head` and passed on 2.6.3 can now fail. A usage error still exits 2.
