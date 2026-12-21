---
default: security
---

#### `pack` reads the binary and each `--add-binary` file once

Up to 2.6.4, `pack` read the binary and each `--add-binary` file again by its path for its checks and for the copy. A file swapped in while `pack` ran could ship without the libraries it needs, and `pack` exited 0. Now the checks and the copy use the first read, so a file swapped in later changes nothing. If the file itself is written in place after that read, as by a build that still runs, `pack` refuses it and exits 1, as a security exception. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#a-library-loader-or-included-file-swapped-while-pack-runs).
