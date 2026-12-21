---
default: patch
---

#### `pack` warns when the loader cannot open a relative library path

A binary linked with `cc main.c lib/libfoo.so` can record the path `lib/libfoo.so`, and the loader opens that path from the working directory. If the image has no such file there, the program does not start. `pack` now warns about it and names the `--workdir` value to set.
