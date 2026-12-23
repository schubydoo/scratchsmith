---
default: minor
---

#### `pack go` warns about a relative `--include` path

`pack go` reads a relative `--include` path from the temporary directory of the build, so `../../lib/libplugin.so` is `/tmp/lib/libplugin.so` by default. It now prints a deprecation warning that says what to write. The libraries in the image and the exit code do not change.
