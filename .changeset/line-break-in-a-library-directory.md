---
default: security
---

#### A line break in a directory name adds no line to the image's `ld.so.conf`

Through 2.7.1, `pack` wrote the name of each library directory to `/etc/ld.so.conf` as it was. A name with a line break added lines that the host's `ldconfig` followed: the pack could stop responding or, with glibc 2.36 or older, show text from a file of the host in its error. Now `pack` leaves such a directory out of that file and of musl's search path file, and warns if the loader may miss a library there. `ldconfig` also has a time limit of 5 minutes.
