---
default: patch
---

# Find the libraries of an `--add-binary` library as glibc does

When a program opens a library, glibc also searches the program's RPATH for what the library needs. `pack` did not do that for a library added with `--add-binary`, so the image could hold the wrong copy of a library, or the pack failed with `unresolved dependencies`. Now it finds the copy that the loader takes, so the image can have other files than before, or both copies if two programs need different ones. `--max-size` and `--scan-fail-on` judge those files, so their result can change too. If no program in the image can load all that the library needs, or `--deny` or `--require` rules out what it finds, `pack` keeps the files of before and warns.
