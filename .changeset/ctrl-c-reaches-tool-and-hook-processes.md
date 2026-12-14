---
default: patch
---

#### Ctrl-C and SIGTERM now reach a running hook or tool and its process group

A Ctrl-C, SIGTERM, SIGHUP or SIGQUIT to scratchsmith now reaches the running hook or tool and every process in its process group. That covers hooks, the `go install` build, syft, grype and the cosign checks of `verify`. `cosign sign` and `cosign attest` get the signal too. They get 2 seconds to clean up. Then scratchsmith kills what is left and ends by the same signal, so its exit status does not change. Before, a hook or build got SIGKILL and the processes it started ran on.
