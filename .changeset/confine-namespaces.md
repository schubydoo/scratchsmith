---
default: minor
---

#### A confined cgo build cannot make a namespace on Linux 7.4

On Linux 7.4 or later, a build with `pack go --cgo --cgo-confine` can no longer make or join a namespace, such as a user namespace, also as root. The same holds for the package tools with `--packages-confine`. A build whose compiler needs a namespace, such as a wrapper that runs `unshare`, now exits `1` where it exited `0`: set `CC` to the compiler itself. On an older kernel nothing changes.
