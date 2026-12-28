---
default: patch
---

#### Read the loader path of a program as the kernel does

Some tools leave padding after the loader path in a program. The kernel ignores it, but `pack` and `graph` took it as part of the name and failed with an unresolved dependency. Now such a program packs and starts. Also, only the file name of the loader now tells a musl program from a glibc one. A glibc loader in a folder such as `ld-musl-tools` no longer makes `pack` and `graph` refuse the program, and `lint` reports its fortify state instead of `unknown`.
