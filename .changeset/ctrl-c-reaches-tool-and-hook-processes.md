---
default: patch
---

#### An interrupt or stop signal now reaches a running hook or tool and its process group

An interrupt or stop signal to scratchsmith now reaches a running hook, `go install` build, syft, grype or cosign check, and every process in its process group. They get 2 seconds to clean up before scratchsmith kills what is left. scratchsmith then ends by the same signal, so its exit status does not change. As PID 1 of a container, it exits with 128 plus the signal number.
