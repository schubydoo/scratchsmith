---
default: patch
---

#### In GitHub Actions, a slow reader gets all of the output

In 2.6.4 in GitHub Actions, scratchsmith waited at most 5 seconds at the end for its output filter, so a slower reader lost the rest of the output, and the run exited 0. Now scratchsmith waits for as long as the reader takes. A process that scratchsmith started can keep standard output open, so that a last line with no line break is not written. If that process stays silent for 5 seconds, the run now prints an error and exits 1, where it exited 0.
