---
default: security
---

#### `unpack` refuses a layer that takes far more memory than its size

Through 2.7.0, a crafted archive of 10 KiB, with one very deep path in a layer, made `unpack` take more than 1 GiB of memory. Now `unpack` refuses, with exit `1`, a layer with a path that names more than 1,024 parent directories, with more than 256 MiB of paths in all, or with a long name, long link or PAX header over 1 MiB. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#an-image-that-makes-more-files-or-longer-paths-than-any-image-holds).
