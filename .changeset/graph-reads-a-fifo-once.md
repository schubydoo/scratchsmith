---
default: patch
---

#### `graph` exits `1` again for a FIFO that it refuses

When a FIFO named with `--include` gave more than 256 MiB or a damaged ELF, as in `graph --include <(cat big-file) PROGRAM`, `graph` read it a second time, listed it as a data file and exited `0` with a warning. With a named FIFO, that second read could wait forever. Now `graph` reads a FIFO once and exits `1` with the reason, as it did up to 2.7.0. A library that fits still works.
