---
default: patch
---

#### `pack` fails if it cannot read a library while it builds the loader cache

If a staged library or its directory could not be read, for example because of a disk error, `pack` left the library out of its checks or out of the loader cache, said nothing and exited `0`. It now names the file and exits `1`. A file that you have no permission to read is still skipped, as `ldconfig` does. See [History of the exit codes](https://schubydoo.github.io/scratchsmith/latest/reference/#history-of-the-exit-codes).
