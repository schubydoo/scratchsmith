---
default: security
---

#### An ELF whose names repeat one long string no longer exhausts memory

`pack`, `graph` and `lint` copied every name an ELF holds once per entry, so a small crafted file whose entries all name one long string could make them copy gigabytes. They now refuse, and exit `1`, an ELF with a name over 4096 bytes, or with more than 65536 names or 1 MiB of names in all. For a `DT_RPATH` or `DT_RUNPATH` list, the 4096-byte limit applies to each path in it, not to the whole list. The glibc version check reads version names under the same limits.
