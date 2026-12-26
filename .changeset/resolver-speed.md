---
default: perf
---

#### Resolve programs with very long search paths faster

A program with thousands of search path directories and hundreds of libraries could keep `graph` and `pack` busy for a minute or more. Such a program now takes a few seconds at most. So does one with a long chain of libraries that lead from a `--sysroot` root to folders outside it.
