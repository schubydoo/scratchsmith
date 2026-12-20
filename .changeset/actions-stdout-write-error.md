---
default: patch
---

#### A failed write to standard output now fails the run under GitHub Actions

Under GitHub Actions, when a write to standard output failed, for example on a full disk, scratchsmith could exit 0 and the output was lost. Now, when a command fails to write its output, it prints `error: writing stdout failed:` with the reason on standard error and exits 1. When `head` exits before scratchsmith ends its output, scratchsmith exits 1 the same way (when the pipe takes the whole output first, it exits 0), so a `pipefail` step that runs `scratchsmith ... | head` and passed on 2.6.3 can now fail. A usage error still exits 2. COMPATIBILITY.md now names this fix of a wrong exit 0 as allowed in a minor or patch.
