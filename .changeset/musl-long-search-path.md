---
default: patch
---

#### A crafted search path in a musl program no longer takes much memory

`$ORIGIN` in the search path of a musl program or library can expand to a text that is far longer than any path that Linux opens. Through 2.7.4, scratchsmith kept such a text whole, so a crafted program could take `pack` and `graph` over 1 GB of memory, and `graph --sysroot` minutes. Now both skip an entry that expands to more than 4096 bytes and go on with the next one, as musl's loader does. If only such an entry leads to a library, `graph --sysroot` now reports the library as missing and exits `1` instead of `0`: musl cannot start that program.
