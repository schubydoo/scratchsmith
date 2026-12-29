---
default: patch
---

#### `pack` warns of a second copy that comes from a hard link

If an `--add-binary` library is a hard link to a library that the image already has, the loader takes both for one file on the host, but the image gets two. `pack` now warns if a program can load both, as it does for a path through a link. The warning gives the `SRC` and the `DST` for one copy.
