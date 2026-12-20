---
default: security
---

#### The soname check holds a fixed amount of memory, and refuses an ELF with too many sonames

Before `ldconfig` runs, `pack` reads the soname of every ELF in the image. Through 2.6.3, that check held every dynamic entry of a file and a copy of the whole name it refused, so a crafted library made it use more memory than the file's size. Now it holds a fixed amount, and it refuses a file with more than 65536 `DT_SONAME` entries to check with exit `1`. A library has one `DT_SONAME` entry.
