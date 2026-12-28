---
default: patch
---

#### Pack a program whose library names hold long numbers

`pack` could crash with exit code 134 on a program with more than 20 libraries, where names hold a number above 2147483647, such as a hash or a time stamp. Now it writes the loader cache for them. In an image for another architecture than the host's, the loader also usually finds more of these libraries than before. The cache of an image without such names does not change.
