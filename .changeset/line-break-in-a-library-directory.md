---
default: security
---

#### A line break in a directory name adds no line to the image's `ld.so.conf`

Through 2.7.1, `pack` wrote the name of each library directory to `/etc/ld.so.conf` as it was. A name with a line break added lines that the host's `ldconfig` followed: the pack could stop responding or, with glibc 2.36 or older, show text from a file of the host in its error. Now `pack` leaves such a directory out of that file and of musl's search path file, and warns if the loader may miss a library there. So a pack that failed in `ldconfig` on such a name can now succeed, and an `ldconfig` run of more than 5 minutes now fails the pack with exit `1`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#library-directory-with-a-line-break).
