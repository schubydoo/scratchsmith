---
default: patch
---

#### `graph` exits `1` again for a FIFO that it refuses

In 2.7.1 to 2.7.3, `graph` read a FIFO named with `--include` again if it gave more than 256 MiB or a damaged ELF, as in `graph --include <(cat big-file) PROGRAM`, and exited `0` with a warning. With a named FIFO, `graph` and `pack` could wait forever. Now both read it once and exit `1` with the reason, as in 2.0.0 to 2.7.0.
