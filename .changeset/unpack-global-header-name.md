---
default: security
---

#### `unpack` refuses a PAX global header or an AUFS hard link that a runtime reads another way

Up to 2.7.1, `unpack` ignored the name of a PAX global header in a layer, but containerd acts on it, so the tree could differ from the running container. Now `unpack` exits `1` if [that name changes the image](https://schubydoo.github.io/scratchsmith/latest/deprecations/#a-pax-global-header-whose-name-a-runtime-acts-on), if the header is malformed or over 1 MiB, or if such names pass the limits on paths. A header at the start of a layer, as `git archive` and GNU tar write it, is not compared with that layer's own files, and an absent directory above the name only gets a warning. `unpack` also refuses [a hard link that differs from its AUFS file](https://schubydoo.github.io/scratchsmith/latest/deprecations/#a-hard-link-that-differs-from-its-aufs-file), and counts device, FIFO and AUFS file paths in its 64 MiB limit on records.
