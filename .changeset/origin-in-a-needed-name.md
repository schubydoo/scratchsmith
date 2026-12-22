---
default: patch
---

#### A library needed as `$ORIGIN/libx.so` is found

In the name of a needed library, glibc's loader expands `$ORIGIN` to the directory of the file that names it. scratchsmith did not, so such a pack failed with `unresolved dependencies`. `pack` and `graph` now find the library, also for `--include '$ORIGIN/libx.so'`. If a folder literally named `$ORIGIN`, `$LIB` or `$PLATFORM` holds the library, `pack` still takes that file. It now warns that the program will not start, unless the image also has the file that the loader opens. musl's loader does not expand the name, so there the library is still missing, and a note now says why.
