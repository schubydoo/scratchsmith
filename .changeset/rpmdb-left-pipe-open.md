---
default: patch
---

#### A pack no longer waits for a process that `rpmdb` leaves holding its pipes

Through 2.6.3, a process that `rpmdb --exportdb` started could hold the pack. If `rpmdb` exited while that process kept its output or its messages open, the pack waited for the whole life of that process. Now `rpmdb` runs in a process group of its own. After it exits, scratchsmith waits 2 seconds for its pipes, then kills that group, and an error quotes what `rpmdb` said up to that point.
