---
default: patch
---

#### A tool stopped at its time limit no longer leaves processes behind

When syft, grype, `cosign verify` or `cosign verify-attestation` ran past its time limit, its helper processes kept running. Now the stop ends every process in the tool's process group, so a helper in that group no longer keeps the tool's last messages out of the error. A terminal's Ctrl-C no longer reaches these tools: it stops scratchsmith, the kernel then kills them, and their helper processes run on. When scratchsmith ends, every tool now ends too, `cosign sign` and `cosign attest` included.
