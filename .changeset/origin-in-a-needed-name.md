---
default: patch
---

#### A library needed as `$ORIGIN/libx.so` is found

glibc's loader expands `$ORIGIN` in the name of a needed library, and in a name given to `dlopen`, to the directory of the file that names it. scratchsmith did not, so such a pack failed with `unresolved dependencies`. `pack` and `graph` now find the library, also for `--include '$ORIGIN/libx.so'`. musl's loader does not expand the name, so for a musl program the library is still missing, and a note now says why.
