---
default: security
---

#### `pack` checks and copies the binary and each `--add-binary` file from one read

Up to 2.6.4, `pack` read the binary and each `--add-binary` file again by its path for its checks and for the copy, so a file swapped in while `pack` ran could ship without the libraries it needs, with exit 0. Now the checks and the copy use one read, so a file swapped in later changes nothing, or is refused when very many files are held open. As a security exception, `pack` also refuses a file that is written in place after that read, as by a build that still runs, and exits 1. A changed modification time is enough, so a `touch` during the pack is refused too. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#a-library-loader-or-included-file-swapped-while-pack-runs).
