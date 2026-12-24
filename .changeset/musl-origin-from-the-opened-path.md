---
default: patch
---

#### `pack` and `graph` read `$ORIGIN` for a musl program as musl's loader does

musl takes `$ORIGIN` from the text of the path that it opened: it is empty for a program at `/app`, and `/d/` for a library that the search entry `/d/` finds. Up to 2.7.3, scratchsmith took the directory instead. So it could report a library missing and exit `1` although the program starts, or put another copy in the image than the one that musl loads. Now it searches as musl does. If a library is only in a directory that musl does not search for it, `pack` and `graph` still take it and exit `0`, but now they warn that the program can fail to start.
