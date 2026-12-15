---
default: perf
---

#### `unpack` no longer holds the archive in memory

Through 2.6.1, `unpack` held every blob of the archive in memory. Now it spools the blobs to one temporary file with no name, in the nearest existing directory at or above the target. That directory needs free disk space about the size of the archive, plus its largest decompressed layer. If you cannot write to it, `unpack` stops with a "making a spool file" error.
