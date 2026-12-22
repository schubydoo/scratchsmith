---
default: deprecated
---

#### A program that names its loader with a relative path

3.0 refuses a program whose loader path (`PT_INTERP`) is relative, in `pack` and `graph`. Link it with an absolute path. The [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#relative-loader-path) page has the detail.
