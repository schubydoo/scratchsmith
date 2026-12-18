---
default: security
---

#### `unpack` refuses an archive file that changes while it runs

In 2.6.2, `unpack` used its own copy of each blob of an archive file. Now, when it uses a blob of
an archive file, it reads the blob from the file again and checks its digest again. If the blob
changed, or the archive file now ends before the blob does, `unpack` refuses it and exits `1`.
2.6.2 was not affected, because a later change to the file did not reach its copy. This is a new
refusal with no deprecation cycle, so COMPATIBILITY.md lists it under Security. See
[Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#an-archive-file-that-changes-while-unpack-runs).
