---
default: patch
---

#### The error for a missing library path says which path was read

When a relative `--include` path, or a relative path that a binary or a library records, did not resolve, `pack` and `graph` printed only the name. The error now also gives the path that scratchsmith read and the file whose directory it started from. For a path in a `--sysroot` root, absolute ones included, it names the root. The text for a plain library name and the `--format json` report stay the same.
