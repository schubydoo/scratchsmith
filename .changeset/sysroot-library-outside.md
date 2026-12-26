---
default: security
---

#### A library in the `--sysroot` root leads to no host file that only it names

A program outside the root can find a library in the root through a link of yours. Through 2.7.5, the search path of that library could then lead `pack` and `graph` to a library of the host. Now such a library takes a file outside the root only from a folder that the program, or a library whose own file is outside the root, searches or names in a path. The folder of an `--include` path that is relative or starts with `$ORIGIN/` counts too. If another copy is found, a warning names both files. If not, `pack` and `graph` exit `1`, as a security exception, where they exited `0` before, and a hint says what to do. If your program searches the folder of its libraries, as with `$ORIGIN`, they are found as before. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#sysroot-path-that-leads-out-of-the-root).
