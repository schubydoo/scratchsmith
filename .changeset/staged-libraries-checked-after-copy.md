---
default: security
---

#### `pack` copies the libraries and the loader it read, and checks NSS modules after copying them

`pack` read a library twice: once to resolve the binary's dependencies, and again by its path to
copy it. A link swapped in at that path between the two reads used to ship whatever file it
named. Now `pack` keeps each library, each `--include`d file and the loader open from the moment
it reads them, and copies that open file, so nothing swapped in at the path reaches the image.
Past 256 files held open at once, `pack` keeps the SHA-256 of each file it reads instead, and its
copy must have the same bytes, so a swapped-in file of any kind is refused, an ELF of the same
type included. An NSS module that is also one of the binary's libraries, such as
`libresolv.so.2`, is copied from that same open file. Any other NSS module is hashed when `pack`
checks it, and its copy must match that hash. A copy that fails a check is refused with exit `1`
and removed, so an `--output` tree keeps no part of it. Such a swap needs someone else who can
write the directory while `pack` runs, so no working pack depends on it. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#refused-without-a-deprecation-cycle).
