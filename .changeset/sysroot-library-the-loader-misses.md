---
default: patch
---

#### `pack --sysroot` warns when the image's loader cannot find a library

With `--sysroot DIR`, a program can look for a library at a path that the image does not have, for example because its RUNPATH or a needed name holds `DIR`, or because `--add-binary` keeps `DIR` in its place. Through 2.7.3, `pack` could exit `0` with no warning, and the program then failed to start. Now a warning names the program, the library and the `--add-file` that fixes it. The exit code does not change.
