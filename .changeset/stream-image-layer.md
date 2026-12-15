---
default: perf
---

#### A pack builds the image layer as a stream and uses less memory

`pack` no longer holds the uncompressed layer and each whole file in memory. Only the
compressed layer stays in memory. For a pack with one 300 MB file that does not compress, peak
memory went down from about 598 MB to about 323 MB. The image bytes and digests do not change.
