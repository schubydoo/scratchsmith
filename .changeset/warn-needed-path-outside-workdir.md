---
default: patch
---

#### `pack` warns when the loader cannot open a relative library path

A binary linked with `cc main.c ./libfoo.so` can record the path `./libfoo.so`, and the loader opens that path from the working directory. If the image has no such file there, the program does not start, and `pack` said nothing. When `pack` builds an image, it now warns about it and names the `--workdir` value to set.
