---
default: patch
---

#### GitHub Actions: a signal no longer cuts the last output

When a signal ended the run, such as for a cancelled job, the last output of a hook or a build could be lost. Now scratchsmith waits up to 2 seconds for it to be written.
