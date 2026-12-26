---
default: patch
---

#### `pack` and `graph` warn about libraries that glibc loads through four rare ELF entries

glibc's loader also loads the libraries that a file names in a `DT_AUDIT`, `DT_DEPAUDIT`, `DT_FILTER` or `DT_AUXILIARY` entry. Through 2.7.4, `pack` and `graph` did not mention them, so an image could lack such a library with no word about it. Now both print a warning on stderr that names the file, the entry and the library, and says what the loader does. They still do not add the library, so name it with `--include` if the image needs it. Exit codes and reports stay the same.
