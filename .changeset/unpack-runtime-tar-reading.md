---
default: security
---

#### `unpack` refuses layer entries that container runtimes read another way

Docker and containerd read layers with Go's tar library, and `unpack` read some entries differently, so a crafted layer could hide files from the unpacked tree that a runtime extracts. `unpack` now refuses a layer with a directory, link, device or FIFO entry that has a size, a file entry whose name ends in `/`, or a header that is neither ustar nor GNU, and exits `1` before writing anything for that layer. It skips a PAX global header, as Docker does, instead of deleting the path it names. No image built by Docker or BuildKit holds such an entry. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#refused-without-a-deprecation-cycle).
