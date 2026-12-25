---
default: security
---

#### The scan gate counts a file that grype lost in two more cases

Through 2.7.3, a pack with `--scan-fail-on` could exit `0` although grype had not checked each file: when it failed on its own folder in `$TMPDIR` for a file whose path in the image starts with `/gomodule-` (only a warning), or when it could not copy an archive with a name of about 245 bytes or more (no message). Now, as a security exception, it exits `1`. Give such an archive a shorter name. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#scan-fail-on-file-not-checked).
