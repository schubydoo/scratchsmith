---
default: patch
---

#### A pack no longer waits for a process that `rpmdb` leaves holding its pipes

If a process that `rpmdb --exportdb` started kept its output or its messages open after `rpmdb` exited, 2.6.3 held the pack for the whole life of that process. Now `rpmdb` runs in a process group of its own, which also gets the signals that scratchsmith passes on, and 2 seconds after `rpmdb` exits, scratchsmith kills that group and goes on. If `rpmdb` failed, the error quotes what it said up to that point. If a process outside the group holds the output for more than about 4 seconds, the records now fail, where 2.6.3 waited for it.
