---
default: patch
---

#### `pack` and `graph` warn if musl's loader reads `$ORIGIN` as another directory

For a musl program at the top of `/`, such as `/app`, the loader reads `$ORIGIN` as empty, so it does not find a library beside the program. `pack` and `graph` find it, and now warn that the program can fail to load it. Write an absolute directory in the search path in place of `$ORIGIN`.
