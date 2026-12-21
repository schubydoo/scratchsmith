---
default: patch
---

#### In GitHub Actions, a slow reader gets all of the output

In 2.6.4 in GitHub Actions, scratchsmith waited at most 5 seconds at the end for its output filter. A slower reader lost the rest of the output, and the run exited 0. Now scratchsmith waits for as long as the reader takes. A process that scratchsmith started can keep the stream open, so that the filter cannot write the last line of standard output. Then the run prints an error and exits 1, where it exited 0, unless the filter also got text from that process.
