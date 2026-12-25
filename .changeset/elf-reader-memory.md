---
default: patch
---

#### Reading an ELF file takes less memory

A crafted ELF file could make `lint`, `graph` and `pack` take far more memory than its size. Now they need little more than the size of the file. A large file that is not an ELF, but that a name in the program leads to, is now refused after its first bytes and no longer read whole. The reports and the exit codes stay the same. The error for a damaged ELF can give its cause in other words.
