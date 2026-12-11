---
default: security
---

#### `unpack` caps the memory, files and paths that a crafted archive can make it use

`unpack` now refuses, and exits `1`: a GNU long name, long link, PAX header or sparse extension
chain over 1 MiB, before reading it; a manifest of more than 500 layers; an image that makes more
than 4,000,000 files, directories and links; an entry path over 64 KiB, before or after its
symlinks resolve; an entry that makes more than 1,024 parent directories; and more than 64 MiB of
setuid, setgid, restricted-directory and hard-linked file paths. Every byte it reads now counts
toward a piped archive's 16 GiB limit, and a layer listed several times counts at least its
stored size each time toward the image's 16 GiB total. Overlay mounts stop near 500 layers, and an
OCI layout's names are a few hundred bytes, so no image that a runtime runs comes near these
limits. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#refused-without-a-deprecation-cycle).
