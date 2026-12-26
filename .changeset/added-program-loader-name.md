---
default: patch
---

#### Keep the search path file of each `--add-binary` musl program

A program can give its loader another name in memory than in its file, and musl then reads another search path file. Through 2.7.5, the image got only the file for the packed program, so an added program could fail to load a library, with no warning. Now the image gets a file for each name. A `--sysroot` pack also no longer warns about such a name of an added glibc program.
