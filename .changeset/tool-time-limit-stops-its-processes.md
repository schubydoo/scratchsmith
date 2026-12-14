---
default: patch
---

#### A tool stopped at its time limit no longer leaves processes behind

When syft, grype or a cosign check of `verify` ran past its time limit, its helper processes kept running. Now the stop ends every process in the tool's process group, and the error quotes the tool's last messages. A terminal's Ctrl-C no longer reaches syft, grype or the verify checks: it stops scratchsmith, the kernel then kills them, and their helper processes run on. When scratchsmith ends, every tool now ends too, `cosign sign` and `cosign attest` included.
