---
default: security
---

#### `unpack` refuses a PAX global header or an AUFS hard link that a runtime reads another way

Up to 2.7.1, `unpack` did not check the name of a PAX global header in a layer, but containerd acts on it, so the tree could hold files that the running container does not have. Now `unpack` exits `1` if [that name changes the image](https://schubydoo.github.io/scratchsmith/latest/deprecations/#a-pax-global-header-whose-name-a-runtime-acts-on). A header before every entry of its layer, as `git archive` and GNU tar write it, is compared only with the layers below, and a name in a directory that the image lacks only gets a warning. A malformed header or one over 1 MiB is refused too. The limits of `unpack` on paths now count these names, and the 64 MiB limit on its records also counts device, FIFO and AUFS file paths. `unpack` also refuses [a hard link that differs from its AUFS file](https://schubydoo.github.io/scratchsmith/latest/deprecations/#a-hard-link-that-differs-from-its-aufs-file) in `.wh..wh.plnk`.
