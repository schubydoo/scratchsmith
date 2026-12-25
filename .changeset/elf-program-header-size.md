---
default: security
---

#### An ELF whose program headers do not have the standard size is refused

Through 2.7.4, scratchsmith ignored the size that an ELF header gives for a program header. musl's loader reads the program headers of a library by that size, so for a crafted library it could load another library than `graph` showed and `pack` staged. Now, as a security exception, `pack`, `graph` and `lint` exit `1` for a file that has program headers and gives them any size but the standard one, where they could exit `0`. Linkers do not write such a file. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#an-elf-that-the-loader-can-read-in-another-way).
