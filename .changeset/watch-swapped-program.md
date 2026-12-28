---
default: patch
---

#### `pack --watch` sees a program swapped for one of the same size and time

A `cp -p` or `mv` can put another build in place that has the same size and modification time. `--watch` missed it, and now packs it. For this, it reads the program once for each pack, and again if the file changed but its size and time did not.
