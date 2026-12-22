---
default: deprecated
---

#### A program that names its loader with a relative path

3.0 refuses a program whose loader path (`PT_INTERP`) is relative, in `pack` and `graph`. Link it with an absolute path, such as `-Wl,--dynamic-linker=/lib64/ld-linux-x86-64.so.2`. The [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#relative-loader-path) page has the detail.
