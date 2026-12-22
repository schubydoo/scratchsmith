---
default: security
---

#### `unpack` refuses a PAX global header between an extension header and its entry

Tar readers disagree on such an archive or layer. Docker drops the extension header, but GNU tar and Python's `tarfile` apply it to the entry, so they can show another file name. Up to 2.6.5, `unpack` read it as Docker does and exited `0`. As a security exception, it now refuses it and exits `1`. We found no tool that writes one. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#a-pax-global-header-between-an-extension-header-and-its-entry).
