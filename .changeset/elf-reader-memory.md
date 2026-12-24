---
default: patch
---

#### Reading an ELF file takes far less memory

Up to 2.7.3, `lint`, `graph` and `pack` could take over 70 times the size of an ELF file with very many short strings, so a 32 MiB file needed more than 2 GiB. Now they need little more than the size of the file. A large file that is not an ELF, but that a name in the program leads to, is now refused after its first bytes and no longer read whole. The reports and the errors stay the same.
