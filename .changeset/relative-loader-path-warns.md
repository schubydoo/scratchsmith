---
default: minor
---

#### `pack` and `graph` warn about a relative loader path

scratchsmith reads such a path from the current directory, and the warning names it. `pack` also warns when `--workdir` keeps the program from starting.
