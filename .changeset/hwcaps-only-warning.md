---
default: minor
---

#### `pack` warns about a library name that leads to a `glibc-hwcaps` copy

If the image's loader cache leads a CPU without the level to a copy from a `glibc-hwcaps` directory, or to no library, `pack` now warns with the library name and the path from that directory. A program that opens that name there can crash, or not find the library. Add a baseline copy with that name by `--include`, or leave the copy out. The exit code does not change.
