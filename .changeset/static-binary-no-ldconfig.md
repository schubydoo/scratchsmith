---
default: patch
---

#### A static binary packs on Alpine

`pack` no longer builds an `ld.so.cache` for a static binary, which has no loader to read one, so it no longer runs `ldconfig` for it. On Alpine, where `ldconfig` is a stub that exits 1, a static binary, including a default `pack go` program, failed with `ldconfig failed:` and an empty reason; it now packs. A static image no longer carries `/etc/ld.so.conf` or `/etc/ld.so.cache`, and a dynamic glibc binary still gets both.
