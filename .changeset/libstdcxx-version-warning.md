---
default: minor
---

#### `pack` warns when the packed libstdc++ or libgcc_s is too old for a binary

A binary can need a `GLIBCXX_` or `CXXABI_` version that the host's libstdc++ does not define. It can also need a `GCC_` version that the host's libgcc_s does not define. Up to 2.6.5, such a glibc binary packed with no warning, and the container then failed to start. `pack` now warns as it does for glibc, and names the object, the library and the missing version. The exit code does not change.
