---
default: patch
---

#### `pack` warns when a library name with `$LIB` or `$PLATFORM` will not load

glibc's loader expands `$LIB`, `$PLATFORM` and `$ORIGIN` anywhere in the name of a needed library. If a folder literally named `$LIB` held the library, `pack` took that file and at most advised `--workdir`, which does not help. It now warns that the program will not start, and names the files that the loader opens.
