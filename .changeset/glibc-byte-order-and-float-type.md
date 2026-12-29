---
default: patch
---

#### `pack` and `graph` skip a library of another byte order or ARM float type

If the first copy of a library on a glibc program's search path had the other byte order or, on 32-bit ARM, the other float type (hard or soft), the search took it. It now goes on to a copy that fits, as the loader of Debian does. If there is no such copy, the first one stays. All the first copies stay if a library of the program is missing or refused with the copies that fit, and none is with the first ones. The image can then hold another copy, so `--scan-fail-on`, `--max-size`, `--deny` or `--require` can give another result, and a copy whose soname has a `..` part fails the pack.
