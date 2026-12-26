---
default: patch
---

#### Know each name under which `ldconfig` caches a library

The image can load a library from a directory whose name holds `:`, or through some other search path entries, only from its `ld.so.cache`. Through 2.7.6, `pack` did not know that `ldconfig` also caches a link such as `libfoo.so` to `libfoo.so.1`. So it failed with `unresolved dependencies`, or a note said wrongly that the image cannot find the library. The note about a search path entry that `ld.so` does not search now also knows the names that `ldconfig` skips, such as `libfoo.so.dpkg-new`.
