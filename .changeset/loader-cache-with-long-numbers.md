---
default: patch
---

#### Find each library whose name holds a long number

An image could fail to start with exit code 127, because the loader did not find a library whose name holds a number above 2147483647, such as a hash or a time stamp. This could happen only to a library that the loader finds through `/etc/ld.so.cache` alone, and `pack` gave no warning. Now `pack` writes the cache so that the loader finds these libraries, with some entries more than once if needed. The cache of an image without such names does not change.
