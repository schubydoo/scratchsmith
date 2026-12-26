---
default: patch
---

#### No false warning for two `--add-binary` libraries named through `/lib`

On most systems `/lib` is a link to `/usr/lib`. If you added a library as `/lib/…` and also one that needs it, `pack` through 2.7.5 warned that the loader can fail to load a library, although it was the file that you added. Now `pack` sees that they are the same file.
