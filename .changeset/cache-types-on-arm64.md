---
default: patch
---

#### On an arm64 host, the loader cache has the right type for a 32-bit and a 64-bit library that share a soname

If a 32-bit and a 64-bit library in one directory have the same soname, `ldconfig` records the type of the one that the file system lists first. Through 2.7.5, `pack` corrected that only on x86_64 hosts. Now it does so on arm64 hosts too, so the cache no longer depends on the order of the directory. On a host with glibc before 2.33, x86_64 too, the bytes of the cache no longer depend on that order either.
