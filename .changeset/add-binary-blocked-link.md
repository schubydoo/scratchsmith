---
default: patch
---

#### Name the path that blocks an `--add-binary` library

A library that an added one loads can need it back from a path where the image cannot have a link, because another added file or link is in the way. For a musl program, and for a library that is needed by its path, `pack` said nothing. In another case it named the wrong path as the place of the library. Now a warning names the blocked path. Also, if several programs open an added library and get another copy of what it needs, there is now one warning in place of one for each program.
