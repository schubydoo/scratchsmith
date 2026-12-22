---
default: patch
---

#### `graph` warns about a library of another architecture

`graph` listed a library of another ELF class or machine than the binary with no warning. It now prints the warning that `pack` prints, and `--format json` has it in the `warnings` list. The exit code does not change.
