---
default: patch
---

#### `pack` warns when the binary is a link to a program of another name

On Alpine, `/usr/bin/id` is a link to busybox, and the default entrypoint is the real path. So
the image ran busybox, which printed its help. If the path you name is a link to a file of
another name, `pack` now warns. The warning names the flags that run the program by that name.
The default does not change in 2.x.
