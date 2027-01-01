---
default: minor
---

#### `pack` warns about a library that is in the image only as a `glibc-hwcaps` copy

If you add a library with `--include` from a `glibc-hwcaps` directory and its baseline copy is not in the image, `pack` now warns and names the file. On a CPU without the level of that directory, a program that opens the library can crash or not find it. Add the baseline copy with `--include` too, or ignore the warning if each of your CPUs has that level. The image and the exit code do not change.
