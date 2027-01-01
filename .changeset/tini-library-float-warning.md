---
default: patch
---

#### `pack --init` warns of a library that does not fit a tini of the other ARM float type

If a static 32-bit ARM program is hard-float and a dynamic tini is soft-float, or the other way round, `pack` now warns of a library that does not fit that tini. 2.10.0 left this warning out, and the one on a tini whose loader path probably leads to no loader. The warning on a library names 3.0 only if the library does not fit the program either. The image and the exit code do not change.
