---
default: patch
---

#### `pack` and `graph` warn about libraries that glibc loads through four rare ELF entries

glibc's loader also loads the libraries that a program or library names in a `DT_FILTER` or `DT_AUXILIARY` entry and, from glibc 2.32 on, those that a program names in a `DT_AUDIT` or `DT_DEPAUDIT` entry. Through 2.7.4, `pack` and `graph` did not mention them, so an image could lack such a library with no word about it. Now both print a warning on stderr that names the file, the entry and the library, and says what the loader does. They still do not add the library, and the warning says when to name it with `--include`.
