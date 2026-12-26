---
default: patch
---

#### GitHub Actions: a warning when the output filter cannot start

If the filter for workflow commands could not start, for example with too few file descriptors, scratchsmith went on without it and said nothing. Now it prints a warning. The exit code does not change.
