---
default: patch
---

#### `graph --sysroot` finds the libraries beside a musl program outside the root

If a musl program outside the `--sysroot` directory finds a library through `$ORIGIN`, `graph` looked for it only under that directory, listed it as missing and exited `1`. It now also looks beside the program, as it already does for a glibc program. A library that `graph` found before stays the same.
