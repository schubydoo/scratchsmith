---
default: security
---

#### `unpack` refuses a whiteout that names no file, and a path through a link in an AUFS directory

Through 2.7.4, `unpack` could write another tree than some container runtimes for a layer that uses these special names. Now, as a security exception, it exits `1`, where it exited `0` before, for a whiteout named `.wh.`, `.wh..` or `.wh...`, and for an entry or hard link whose path leaves a directory such as `.wh..wh.plnk` through a link in it. We know of no tool that writes such a layer. Old images with files in the `.wh..wh.*` directories of Docker's AUFS storage still unpack, and a new warning names those directories, because some runtimes leave the files out. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#a-whiteout-or-entry-that-runtimes-place-differently).
