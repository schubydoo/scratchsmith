---
default: security
---

#### `unpack` bounds tar meta entries, layer listings, entries and paths

`unpack` now refuses a GNU long name, long link, PAX header or sparse extension chain over 1 MiB
in the archive before reading it, and counts every byte it reads toward the archive's limit, so
a piped archive cannot fill memory past it. Each layer listing counts at least the layer's stored
size, and a manifest may list at most 500 layers. An image may make at most 4,000,000 files,
directories and links, an entry's path may run to 64 KiB before or after its symlinks resolve,
one entry may make at most 1,024 parent directories, and the setuid and restricted-directory
records may hold at most 64 MiB of paths.
