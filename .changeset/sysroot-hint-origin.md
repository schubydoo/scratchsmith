---
default: patch
---

#### The `--sysroot` message about a file outside the root names a way that works

If a library in the root leads to a file outside it, the message said to add the directory to the `RUNPATH` of the program. An absolute path there is read under the root, so it did not help. Now the message says to add it as a path from `$ORIGIN`.
