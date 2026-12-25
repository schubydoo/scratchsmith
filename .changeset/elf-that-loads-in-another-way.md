---
default: security
---

#### `pack` and `graph` refuse an ELF that can load in another way than it reads

Through 2.7.3, `pack` and `graph` could read a crafted ELF in another way than the kernel or the loader does, so the image and the report could miss what the program loads. Now, as a security exception, they exit `1` for such a program, loader or library, where they could exit `0`. `lint` refused some of these files before, and now refuses all of them. Linkers do not write such a file, unless you give them a loader path that is not UTF-8. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#an-elf-that-can-load-in-another-way-than-it-reads).
