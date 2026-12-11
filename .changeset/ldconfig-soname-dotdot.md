---
default: security
---

#### `pack` refuses a library whose soname has a `..` part

The host's `ldconfig`, which builds the loader cache, makes a link named for each library's soname next to the library. A soname with a `..` part, such as `../../../bin/sh`, had it make that link elsewhere in the image, and an older `ldconfig` may make it on the host, outside the staging directory. Now `pack` reads the soname of every ELF it stages before `ldconfig` runs, and refuses one with a `..` part with exit `1`. Error messages about a soname link that cannot be made now escape the link's path, as they already escaped the soname. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#refused-without-a-deprecation-cycle).
