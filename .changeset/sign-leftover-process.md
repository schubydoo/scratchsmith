---
default: patch
---

#### A process that cosign leaves running no longer holds up `pack` and `verify`

If cosign started a process that kept its output open, such as a browser for the login, `pack --sign` and `verify` waited until that process ended. Now they go on at most about 2 seconds after each cosign run.
