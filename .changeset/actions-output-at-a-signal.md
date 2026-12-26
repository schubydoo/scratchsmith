---
default: patch
---

#### GitHub Actions: a signal no longer cuts the last output

When a signal to scratchsmith, such as a SIGTERM, ended the run, the last output of a hook or a build could be lost. Now scratchsmith waits up to 2 seconds for it to be written.
