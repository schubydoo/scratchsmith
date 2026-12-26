---
default: patch
---

#### `unpack` makes the directory of a whiteout, as container runtimes do

A layer can hold a whiteout in a directory that the image does not have. Container runtimes then make that directory, and through 2.7.6 `unpack` did not. Over a file of a lower layer, `unpack` exited `1` with `Not a directory`. Now it puts the directory in place of the file, as overlay storage does. If the file system cannot hold the directory, `unpack` leaves it out and warns.
