---
default: security
---

#### `unpack` refuses an archive whose first bytes are compressed data

`docker load` decompresses an archive whose first bytes are gzip, zstd, bzip2 or xz data. Through 2.7.1, `unpack` read such a file as a plain tar, so the two could read different images from it. Now `unpack` refuses such an archive, with exit `1`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#an-archive-whose-first-bytes-are-compressed-data).
