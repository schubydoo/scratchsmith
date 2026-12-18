---
default: security
---

#### `unpack` refuses an archive file that changes while it runs

In 2.6.2, `unpack` used its own copy of each blob of an archive file. Now, when it uses a blob of
an archive file, it reads the blob from the file again and checks its digest again. If the blob
changed, or the archive file was cut short inside the blob, `unpack` refuses it and exits `1`. See
[Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#an-archive-file-that-changes-while-unpack-runs).
