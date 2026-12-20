---
default: security
---

#### The soname check holds a fixed amount of memory, and refuses an ELF with too many sonames

Before `ldconfig` runs, `pack` reads the soname of every ELF in the image. Through 2.6.3, that check held every dynamic entry of a file in memory, so a crafted library with a long dynamic section made it use more memory than the file's size. Now it holds a fixed amount. A file with more than 65536 `DT_SONAME` names to check is refused with exit `1`. A linker writes one.
