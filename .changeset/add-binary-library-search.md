---
default: patch
---

#### Find the libraries of an `--add-binary` library as glibc does

When a program opens a library, glibc also searches the program's RPATH for what the library needs. `pack` did not do that for a library added with `--add-binary`, so it could ship the wrong copy of a library or fail with `unresolved dependencies`. Now it ships the copy that the real loader picks, or both if two programs need different ones, so an image that worked before only because it got the system's copy can now get the program's own copy, and `--max-size` and `--scan-fail-on` judge the new files. If no program leads the library to copies that load and that `pack` accepts, also by `--deny` and `--require`, `pack` ships the files of before and warns.
