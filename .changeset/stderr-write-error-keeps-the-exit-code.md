---
default: patch
---

#### A failed write to standard error no longer aborts the run

Up to 2.6.4, a failed write to standard error, as with a full disk or a closed pipe, ended scratchsmith with a panic. The release binary aborted with exit 134. Now the message is lost, and the exit code is the one that the run earned: 0, 1 or 2. In GitHub Actions, such a write also closed the pipe that a hook or a tool writes to, which could end that program. It now runs to its end.
