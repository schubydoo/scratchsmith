---
default: patch
---

#### `graph` prints the notes about the library search that `pack` prints

`pack` prints a note if it finds a library through a search path entry that the loader does not search, or if some CPUs load another copy of a library. Through 2.7.6, `graph` printed none of these. Now it prints them on standard error. Its report, also with `--format json`, is as before.
