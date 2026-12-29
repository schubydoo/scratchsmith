---
default: patch
---

#### Warn about two libraries that the loader takes for one name

The loader reads the numbers in a library name by their value, so `lib1.so` and `lib01.so` are one name in `/etc/ld.so.cache`. If that cache lists both and they are different files, a program could get the wrong one with no warning. `pack` now warns and names them.
