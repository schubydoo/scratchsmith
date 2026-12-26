---
default: patch
---

#### Find an `--add-binary` library that another library needs back by its soname

An added library can load a library that needs it back, by the name in its `DT_SONAME`. glibc has loaded the added library under that name, so it does not search for it. Through 2.7.5, `pack` did search. So it failed with `unresolved dependencies`, or it added a system library of the same name that the program does not use. `graph` had the same fault for a library that you give it.
