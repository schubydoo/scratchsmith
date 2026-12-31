---
default: patch
---

#### `graph --sysroot` shows the copy that musl loads for a program outside the root

If a musl program outside the `--sysroot` directory finds a library through `$ORIGIN`, and that directory also has a copy, `graph` showed the copy under the directory. musl's loader takes the one beside the program when `$ORIGIN` comes first, and `graph` now shows that one. If a library is missing or refused in the loader's order and the order of 2.9.4 gives a better result, `graph` keeps that order and warns.
