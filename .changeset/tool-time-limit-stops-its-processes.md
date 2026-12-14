---
default: patch
---

#### A tool stopped at its time limit no longer leaves processes behind

When syft, grype or a cosign check of `verify` ran past its time limit, scratchsmith stopped the tool but not the processes it had started. Those processes kept running after the pack failed. Now the stop ends them too, and the error quotes the tool's last messages even when one of them held the tool's output open. These tools now run in a process group of their own. A terminal's Ctrl-C stops scratchsmith, which then kills the tool, but a process that the tool started runs on.
