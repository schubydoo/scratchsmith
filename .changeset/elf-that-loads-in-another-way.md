---
default: security
---

#### `pack`, `graph` and `lint` refuse an ELF that the loader can read in another way

Through 2.7.3, scratchsmith could read a crafted ELF in another way than the kernel or the loader does, so the image and the report could miss what the program loads. Now, as a security exception, `pack`, `graph` and `lint` exit `1` for such a file, where they could exit `0`, also with `lint --fail-on`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#an-elf-that-the-loader-can-read-in-another-way).
