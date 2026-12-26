---
default: patch
---

#### Show the search that counts in `--verbose` with `--sysroot`

If a library in the root needs a file outside it, scratchsmith can search more than once. Through 2.7.6, `--verbose` showed the first search, which could name another file than the result. Now it shows the one that the result comes from. An error no longer starts with a warning about a file outside the root that has nothing to do with it, and that warning no longer names a file that `ldconfig` would not cache.
