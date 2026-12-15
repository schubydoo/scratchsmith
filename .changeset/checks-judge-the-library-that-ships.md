---
default: security
---

#### `--deny`, `--require` and the libc checks judge the library that ships

Through 2.6.1, these checks read each library again by its path after the dependency walk. A
link swapped in at that path made them judge another file than the one that `pack` copied. Now
they judge the bytes that the walk read, which are the bytes that ship. The glibc version check
judges the loader the same way. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#a-library-loader-or-included-file-swapped-while-pack-runs).
