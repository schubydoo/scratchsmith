---
default: security
---

#### `pack` refuses a library, loader or included file written in place while it runs

Through 2.6.2, a library, `--include`d file or the loader that `pack` held open could be
rewritten or truncated in place after scratchsmith read it. It then shipped with the changed
bytes. Now `pack` compares the number of bytes it copied and the file's modification time with
that read. It refuses a copy that differs, names the file and exits `1`. This is a security
exception in COMPATIBILITY.md, with no deprecation cycle.
See
[Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#a-library-loader-or-included-file-swapped-while-pack-runs).
