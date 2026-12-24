---
default: security
---

#### `unpack` refuses a PAX global header or an AUFS hard link that a runtime reads another way

Through 2.7.1, `unpack` skipped every PAX global header in a layer, but containerd acts on its name, so the tree could hold files that the running container does not have. Now `unpack` exits `1` if that name is a whiteout, has a parent directory, or is in use in the image. An image from `git archive` and `docker import` still unpacks. `unpack` also refuses a hard link into the AUFS directory `.wh..wh.plnk` that gives another mode or owner than the file there. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#a-pax-global-header-whose-name-a-runtime-acts-on).
