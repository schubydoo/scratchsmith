---
default: security
---

#### `unpack` refuses a layer that takes far more memory than its size

Through 2.7.0, a crafted archive of 10 KiB, with one very deep path in a layer, made `unpack` take more than 1 GiB of memory. One of 1 MiB, with a very long file name in a layer, took 2 GiB. Now `unpack` refuses, with exit `1`, a path in a layer that names more than 1,024 parent directories, and a long name, long link or PAX header over 1 MiB in a layer. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#an-image-that-makes-more-files-or-longer-paths-than-any-image-holds).
