---
default: patch
---

#### `pack` warns when a glibc program gets another library in the image than on the host

An image does not keep every link of the host, so a library's name can lead to another version there. Through 2.7.5, `pack` warned only if the loader cache led to a copy in another directory. Now it also warns about another version in the same directory, and about a name that a search path entry of the program leads to. A pack of a glibc program from the host now also warns if the image's loader does not find a library at all, as a `--sysroot` pack does. The image and the exit codes stay the same.
