---
default: patch
---

#### An `--add-binary` library in a musl image resolves by musl's rules

A shared library added with `--add-binary` to a musl image used to have its own libraries resolved by glibc's search rules, with a note saying so. They now resolve as musl finds them when the packed program `dlopen`s the library: the library's search path, then the program's, then musl's system path, and a name the program already loaded needs no search. The note is gone.
