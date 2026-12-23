---
default: patch
---

#### The warning about a library of another architecture is true for plugins and paths

For a glibc program, `pack` and `graph` said "the image cannot start" also when only an `--include` library or an `--add-binary` file needed the library of another architecture. Now the warning says that the program cannot start only when the packed program, or an `--add-binary` program, needs that library at its own start. Otherwise it says that the program cannot open it. For a library that is named by a path, the warning now asks for a copy at that path, because the loader does not search for another one.
