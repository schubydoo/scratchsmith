---
default: patch
---

#### Ctrl-C and SIGTERM now reach a running hook or tool and what it started

A Ctrl-C or SIGTERM to scratchsmith now reaches a running hook, `go install` build, syft, grype or `cosign verify`, and every process it started. They get 2 seconds to clean up, then scratchsmith kills what is left. Before, a hook or build got SIGKILL and the processes it started ran on. scratchsmith then ends by the same signal, so its exit status does not change.
