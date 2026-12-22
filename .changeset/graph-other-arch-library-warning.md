---
default: patch
---

#### `graph` warns about a library of another architecture

`graph` listed a library of another ELF class or machine than the binary as if the program could use it. It now prints the warning that `pack` prints, and `--format json` has it in the `warnings` list. The exit code does not change.
