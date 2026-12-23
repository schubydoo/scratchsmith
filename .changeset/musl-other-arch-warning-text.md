---
default: patch
---

#### The warning about a musl library of another architecture says what musl does

`pack` said that musl does not load such a library. That is true for a 32-bit library. musl does not check the machine, so a 64-bit library of another machine can stop the start, or load and crash the program. The warning now says so, and it no longer names the search path for a library that is named by path. It says that the program cannot start, not the image, and for a library that only a plugin needs, that the program cannot open it. The exit code does not change.
