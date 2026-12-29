---
default: patch
---

#### Find each library beside a name with a long number

An image could fail to start with exit code 127, because the loader missed a library in `/etc/ld.so.cache`. The cause is a library name with a number above 2147483647, such as a hash or a time stamp, and it can also hide a library with an ordinary name. Now `pack` writes the cache for the search of the loader, with some entries more than once if needed, and warns if the loader still misses a library or takes another one in its place. The cache of an image without such a name does not change.
