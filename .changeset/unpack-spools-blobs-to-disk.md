---
default: perf
---

#### `unpack` no longer holds the archive in memory

Through 2.6.1, `unpack` kept every blob of the archive in memory, also the layers of other platforms. It also decompressed each gzip layer into a second copy. Now it checks the digest of each blob as it writes the blob to a temporary file with no name. It decompresses the layer it applies into a second such file. These files are on the file system of the target directory, not in `$TMPDIR`. When the target does not exist yet, they are on the file system of its nearest existing parent. That file system needs room for the archive and its largest decompressed layer. The size limits and refusals do not change.
