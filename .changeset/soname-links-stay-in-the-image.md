---
default: security
---

#### `pack` makes the soname links itself, only inside the image

Through 2.7.1, the host's `ldconfig` made a link named for each library's soname. With glibc 2.31 or later, a crafted library could pass the soname check, and a pack without root then made a link, or replaced a file, outside the staging directory. Now `pack` makes these links next to each library, `ldconfig` makes none, and `pack` refuses such a library with exit `1`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#soname-with-a-dot-dot-part).
