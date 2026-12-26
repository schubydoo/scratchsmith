---
default: patch
---

#### `unpack` reads an image that replaces the directory of a hard link with a file

If one layer made a hard link in a directory, and a later layer put a file in place of that directory, 2.7.5 wrote the files and then exited `1` with `Not a directory`. Now `unpack` finishes and exits `0`.
