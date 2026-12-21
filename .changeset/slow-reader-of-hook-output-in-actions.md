---
default: patch
---

#### In GitHub Actions, a slow reader gets all of a hook's output

In 2.6.4 in GitHub Actions, scratchsmith waited at most 5 seconds after a hook for its output filter, so a slower reader of standard error could lose the rest with no message. Now scratchsmith waits for as long as the reader takes. A process that the hook left running can keep the hook's last line from ending. If that line is lost, scratchsmith prints a warning and keeps its exit code.
