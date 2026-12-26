---
default: security
---

#### `--scan-fail-on` fails if grype cannot read its own copy of a file

grype copies some files of the image, such as an archive or an RPM database, to `$TMPDIR`. Through 2.7.6, `--scan-fail-on` could pass if grype could not read such a copy back, for example on a network file system that is gone. Now, as a security exception, the pack exits `1`, where it exited `0` before. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#scan-fail-on-file-not-checked).
