---
default: patch
---

#### `pack --smoke` fails when the image cannot start the program

`--smoke` used to pass three runs in which the program never started: glibc's loader refused a
library version (`version 'GLIBC_2.38' not found`, or a version lookup error), the container
engine could not run the image (exit code 125), or the pack had already warned that the binary,
an `--add-binary` file or a staged library needs a library version the image lacks. Each now
fails the pack with exit `1`. A program that itself exits 125 on its smoke run is read as an
engine failure too. Fix the missing library version, or read the engine's message in the error.
