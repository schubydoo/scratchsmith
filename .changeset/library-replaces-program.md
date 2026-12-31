---
default: patch
---

#### Warn if another file replaces the program in the image

With `--sysroot`, a library of the root can have the same path in the image as the packed program. If it replaces the program and the two differ, the program does not start from there, and `pack` now warns and names both. The same warning comes for the loader, for the link with the name that you gave, and for a program that tini of `--init` replaces. What the image holds does not change, and the exit code stays `0`.
