---
default: patch
---

#### `unpack` no longer holds the archive in memory

Through 2.6.1, `unpack` kept every blob of the archive in memory, the layers of other platforms too, and decompressed each gzip layer into a second copy. Now it streams each blob through its digest check into a temporary file with no name, and decompresses the layer it applies into another one. These files are on the file system of the target directory, not in `$TMPDIR`, so that file system needs room for the archive and its largest decompressed layer. The size limits and refusals are unchanged.
