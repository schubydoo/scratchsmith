---
default: patch
---

#### A tool stopped at its time limit no longer leaves processes behind

When syft, grype or `cosign verify` ran past its time limit, scratchsmith stopped the tool but not the processes it had started. Those processes kept running after the pack failed. Now the stop ends them too. Even when one of them held the tool's output open, the error now quotes the tool's last messages.
