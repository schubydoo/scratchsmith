---
default: patch
---

#### `pack` and `graph` warn if musl's loader does not load a library that they found

musl reads `$ORIGIN` in another way than `pack` and `graph` do for a program at the top of `/`, such as `/app`, or with a search path entry such as `/d/`. They now warn if its loader takes another copy of a library, or finds none, so the program can fail to start: in the image for `pack`, on the host for `graph`. A pack that worked keeps its image and exit code `0`, and a library that only musl's reading finds is no longer missing.
