---
default: patch
---

#### `unpack` is much faster with many deep paths, and takes less memory with many files

Through 2.7.4, `unpack` could take over half a minute for a small archive with thousands of deep paths, and over 500 MiB of memory for a layer with 4,000,000 short file names. Now such an archive takes a few seconds, and such a layer less than 100 MiB. A layer whose paths need more than the limit of 4,000,000 directories is now normally refused before anything is written. The limits themselves are the same.
