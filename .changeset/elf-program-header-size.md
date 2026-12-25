---
default: security
---

#### An ELF with program headers of another size is refused

Through 2.7.4, scratchsmith ignored the size that an ELF header gives for a program header. musl's loader reads a library by that size, so for a crafted one it could load another library than `graph` showed and `pack` staged. Now, as a security exception, `pack`, `graph` and `lint` exit `1` for a file with program headers of any other size, where they could exit `0`. Linkers do not write such a file. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#an-elf-that-the-loader-can-read-in-another-way).
