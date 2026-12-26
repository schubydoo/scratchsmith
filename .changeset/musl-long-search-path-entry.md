---
default: patch
---

#### Warn about a search path entry that is too long for musl

musl skips an entry of a search path that is longer than 511 bytes together with the name of the library. `pack` and `graph` found a library behind such an entry and said nothing, but the program could not start. Now they warn if no shorter entry leads to the library. The exit code stays `0`.
