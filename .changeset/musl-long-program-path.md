---
default: patch
---

#### Warn if the path of a musl program is too long for its search path

musl's loader ignores the whole search path of a program if that path holds `$ORIGIN` and the program's own path is longer than 511 bytes. So the packed program can fail to start. Through 2.7.6, `pack` and `graph` said nothing. Now they warn, and the exit code stays the same.
