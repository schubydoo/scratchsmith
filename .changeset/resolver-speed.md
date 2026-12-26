---
default: perf
---

#### Resolve programs with very long search paths faster

A program with thousands of search path directories and hundreds of libraries could keep `graph` and `pack` busy for a minute or more. On ext4, XFS, Btrfs and tmpfs, most such programs now take a few seconds at most. A long chain of libraries that lead from a `--sysroot` root to folders outside it resolves about ten times faster.
