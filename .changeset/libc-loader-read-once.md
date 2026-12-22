---
default: patch
---

#### A libc or loader swapped while `pack` runs no longer misleads the NSS check and the loader cache

`pack` copies the libc and the loader that it read first, but 2.6.5 read both again by their path for two later steps. If a file for another architecture was swapped in at that path in between, `pack` could refuse good NSS modules, or build `/etc/ld.so.cache` for the wrong architecture. Both steps now use the first read.
