---
default: security
---

#### An ELF whose names repeat one long string no longer exhausts memory

`pack` and `graph` copied every name an ELF holds once per entry, and so did `lint` to tell glibc from musl, so a small crafted file whose entries all name one long string could make them copy gigabytes. `pack` and `graph` now refuse, and exit `1`, an ELF with a name over 4096 bytes, or with more than 65536 names or 1 MiB of names in all. `lint` stops reading the names at these limits and reports the binary's hardening as it would a glibc binary. For a `DT_RPATH` or `DT_RUNPATH` list, the 4096-byte limit applies to each path in it, not to the whole list. No loader opens a name over 4096 bytes (`PATH_MAX`), and a real binary holds tens of names, so no working binary is refused. The glibc version warning skips a file past these limits instead of failing. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#refused-without-a-deprecation-cycle).
