---
default: security
---

#### `pack` checks each library, the loader and NSS modules again after copying them

`pack` reads a library twice: once to resolve the binary's dependencies, and again to copy it.
A link swapped in at that path between the two reads used to ship whatever file it named. Now
`pack` checks each staged copy of a library, the loader and an NSS module, and refuses one that
is no longer the kind of ELF that it read first. The refused copy is removed, so an `--output`
tree keeps no part of it.
