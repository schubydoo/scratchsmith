---
default: patch
---

#### Read the loader path of a program as the kernel does

Some tools leave padding after the loader path in a program. The kernel ignores it, but `pack` and `graph` took it as part of the path and failed, and so did `lint` if the padding was not UTF-8. Now such a program packs and starts, if the path is absolute. Also, a glibc loader in a folder such as `/opt/ld-musl-tools` no longer counts as musl's, so `pack` and `graph` accept the program, and `lint` reports its fortify state instead of `unknown`.
