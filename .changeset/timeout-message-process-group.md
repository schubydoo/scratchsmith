---
default: patch
---

#### The message after a time limit names what scratchsmith stopped

When a hook or the build of `pack go` ran past its time limit, the error said that scratchsmith stopped every process it started. A process that left the process group, as with `setsid`, ran on. The error now says that scratchsmith stopped every process in its process group.
