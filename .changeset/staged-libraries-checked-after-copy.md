---
default: security
---

#### `pack` copies the libraries and the loader it read, and checks NSS modules after copying them

`pack` read a library twice: once to resolve the binary's dependencies, and again by its path to
copy it. A link swapped in at that path between the two reads used to ship whatever file it
named. Now `pack` keeps each library, each `--include`d file and the loader open from the moment
it reads them, and copies that open file, so nothing swapped in at the path reaches the image.
Past 256 such files, the rest are copied by path, and each of those copies must still be the kind
of ELF that was read first, `--include`d ELFs included. An NSS module that is also one of the
binary's libraries, such as `libresolv.so.2`, is copied from that same open file. Other NSS
modules are still copied by path and checked the same way. A copy that fails the check is refused with exit `1` and removed, so an
`--output` tree keeps no part of it.
