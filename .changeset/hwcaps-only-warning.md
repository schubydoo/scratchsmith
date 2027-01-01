---
default: minor
---

#### `pack` warns about a library with a `glibc-hwcaps` copy and no baseline

If the image's loader cache has a library only as a copy from a `glibc-hwcaps` directory, `pack` now warns and names the file. On a CPU without the level of that directory, a program that opens the library can crash or not find it. Add the baseline copy with `--include`, or ignore the warning if each of your CPUs has that level. `pack` also warns if the cache has both copies and still leads such a CPU to the one from `glibc-hwcaps`. The exit code does not change.
