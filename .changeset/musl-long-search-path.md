---
default: security
---

#### A search path entry of a musl program that expands past 4096 bytes is skipped

`$ORIGIN` in the search path of a musl program or library can expand to a text far longer than any path that Linux opens. Through 2.7.4, scratchsmith kept that text whole, so a crafted program could make `graph` and `pack` use over 1 GB of memory, and `graph --sysroot` could also take minutes. Now, as a security exception, both skip an entry that expands to more than 4096 bytes and go on with the next one, as musl's loader does. If only such an entry leads to a library, `graph --sysroot` reports it as missing and exits `1`, where it exited `0` before. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#an-elf-whose-names-exceed-what-any-loader-opens).
