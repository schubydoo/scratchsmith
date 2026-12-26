---
default: patch
---

#### Search a long glibc search path faster

`pack` and `graph` find the libraries of a crafted glibc program with a long search path and many needed names much faster. `pack --add-file` with `--sysroot` also needs little memory for such a program.
