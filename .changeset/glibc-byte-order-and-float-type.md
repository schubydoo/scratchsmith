---
default: patch
---

#### `pack` and `graph` skip a library of another byte order or ARM float type

If the first copy of a library on a glibc program's search path had the other byte order or, on 32-bit ARM, the other float type (hard or soft), the search took it. It now goes on to a copy that fits, as the loader of Debian does. With no such copy, the result stays the same. The image can then hold another copy, so `--scan-fail-on`, `--max-size` or `--deny` can give another result.
