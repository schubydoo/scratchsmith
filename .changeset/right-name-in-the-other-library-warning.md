---
default: patch
---

#### Name the right library in the warning on another library

If a library of `--add-binary` has a `DST` other than its own path, another library can take that path in the image through a soname link. `pack` could then warn that a program loads a library, "not" the same library, and only in some runs. Now each run gives the same warnings, and a warning on a program that really gets another library there names the `DST`. With `--sysroot`, a library of the host and one of the root with the same path in the image had the same fault, and there the warning gives the path of the lost one "on this machine". The image and the exit code are the same.
