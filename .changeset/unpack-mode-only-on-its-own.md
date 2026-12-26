---
default: patch
---

#### `unpack` sets modes only on the files and directories that it writes

If another user of the machine changed the target directory while `unpack` ran, 2.7.5 could set the mode of an entry on a file or directory that is not from the image. Now `unpack` leaves the mode of such a file alone. It stops with exit `1` if another directory takes the place of one that it just made. Still unpack into a directory that other users cannot enter.
