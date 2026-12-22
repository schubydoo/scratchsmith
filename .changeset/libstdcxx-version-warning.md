---
default: minor
---

#### `pack` warns when the packed libstdc++ is too old for a C++ binary

A C++ binary built with a newer compiler than the host's can need a `GLIBCXX_` or `CXXABI_` version that the host's libstdc++ does not define. Up to 2.6.5, such a binary packed with no warning, and the container then failed to start. `pack` now warns as it does for glibc, and names the object, the library and the missing version. The exit code does not change. A `--smoke` run that passes after such a warning also prints the deprecation warning for a missing library version.
