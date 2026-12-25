---
default: patch
---

#### Check library versions against the right copy

An image can hold two copies of one library. The warning about a missing `GLIBC_`, `GLIBCXX_`, `CXXABI_` or `GCC_` version compared every program with only one of them, so it could warn about a good program or miss a broken one. Now each program and library is checked against the copy that the loader gives it.
