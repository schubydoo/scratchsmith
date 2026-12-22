---
default: minor
---

#### `pack` and `graph` warn about a relative loader path

A program can name its loader (`PT_INTERP`) with a relative path, which scratchsmith reads from the current directory. The same program could then pack in one directory and fail in another, with no word why. `pack` and `graph` now print a deprecation warning that names the directory, and the error for a missing loader names it too. `pack` also warns when `--workdir` keeps such a program from starting. The image and the exit code do not change.
