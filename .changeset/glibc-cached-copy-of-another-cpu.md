---
default: patch
---

#### `pack` and `graph` skip a library for another CPU if RPATH or RUNPATH spells out a directory with `:`

If an RPATH or RUNPATH spells out the `:` in the name of a directory, a library there loads only through the loader cache, and the loader takes from it only a library for its own CPU. If the copy there was for another CPU, it went into the image with a warning, even if a default directory had a good copy. The search now takes the good copy, unless a library of the program is missing or refused with the good copies, and none is with the first ones. The image can then hold another copy, so `--scan-fail-on`, `--max-size`, `--deny` or `--require` can give another result, and a copy whose soname has a `..` part fails the pack.
