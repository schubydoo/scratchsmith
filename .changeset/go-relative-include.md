---
default: minor
---

#### `pack go` warns about a relative `--include` path

`pack go` reads a relative `--include` path from the temporary directory of the build, so `../../lib/libplugin.so` is `/tmp/lib/libplugin.so` by default. It now prints a deprecation warning that says what to write. If no file is there, it reads the path from `/usr/local/bin`, the program's directory in the image. The libraries in the image and the exit code of a pack that worked do not change.
