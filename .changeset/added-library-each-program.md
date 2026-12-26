---
default: patch
---

#### `pack` checks an `--add-binary` library for each program that can open it

A program finds the libraries of an `--add-binary` library through its own search path too. Through 2.7.5, a `--sysroot` pack checked such a library only as the packed program opens it. So it could warn about a library that another program opens without a fault, and it did not warn about an added program that cannot open one. Now the warning names the program that cannot open the library, and `pack` also warns if the library gets another version in the image than the one that `pack` found.
