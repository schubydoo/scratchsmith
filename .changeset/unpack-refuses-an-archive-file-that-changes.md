---
default: security
---

#### `unpack` refuses an archive file that changes while it runs

In 2.6.2, `unpack` used its own copy of each blob of an archive file. Now, when it uses a blob of
an archive file, it reads the blob from the file again and checks its digest again. If the blob
changed, or the archive file now ends before the blob does, `unpack` refuses it and exits `1`.
2.6.2 was not affected, because a later change to the file did not reach its copy, but this new
refusal has no deprecation cycle, so the changelog lists it under Security, as COMPATIBILITY.md
requires. See
[Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#an-archive-file-that-changes-while-unpack-runs).
