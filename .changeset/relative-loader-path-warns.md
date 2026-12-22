---
default: minor
---

#### `pack` and `graph` warn about a relative loader path

scratchsmith reads such a path from the current directory, so one program could pack in one directory and fail in another. The warning and the error for a missing loader now name the directory. `pack` also warns when `--workdir` keeps such a program from starting.
