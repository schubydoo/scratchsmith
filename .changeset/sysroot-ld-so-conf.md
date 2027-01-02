---
default: minor
---

#### `--sysroot` finds the libraries of `/etc/ld.so.conf`

`pack` and `graph` now find a library of a glibc program in a folder that the root's `/etc/ld.so.conf` names, such as `/usr/local/lib`. Up to 2.11.0, such a pack ended with `unresolved dependencies`. With `--sysroot`, each library that 2.11.0 found stays if it fits the program, and a warning names one that the root's loader takes from such a folder instead: 3.0 will follow the loader. `--sysroot-image` follows the loader now.
