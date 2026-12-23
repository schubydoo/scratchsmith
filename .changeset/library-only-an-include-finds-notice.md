---
default: deprecated
---

#### A library that only an `--include` library's search path finds

When the program needs such a library at its start and the loader in the image cannot find it, 3.0 refuses the pack. 2.x warns and still exits `0`. Put a copy in a directory that the loader searches for the object that the warning names. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#library-only-an-include-finds).
