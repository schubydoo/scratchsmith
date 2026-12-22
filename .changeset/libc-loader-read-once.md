---
default: security
---

#### The NSS check and the loader cache use the libc and loader that ship

Up to 2.6.5, `pack` read libc and the loader again by their paths for these two steps. With libc and the NSS modules all swapped for files of another architecture while `pack` ran, it staged modules that the shipped libc cannot load, and exited 0. As a security exception, `pack` now refuses such modules and exits 1. A swapped loader no longer gives the image a cache for the wrong architecture. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#a-library-loader-or-included-file-swapped-while-pack-runs).
