---
default: patch
---

#### Warn if another file replaces the program in the image

With `--sysroot`, a library of the root can have the same path in the image as the packed program. The library replaces the program, which then does not start, and `pack` said nothing. If the two differ, `pack` now warns and names both, also if a file replaces the loader or the link to the program, or if tini of `--init` replaces the program. What the image holds does not change, and the exit code stays `0`.
