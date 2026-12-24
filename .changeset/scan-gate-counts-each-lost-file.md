---
default: security
---

#### The scan gate counts a file that grype lost in one more case

If grype cannot copy a file of the image to `$TMPDIR`, a pack with `--scan-fail-on` fails with exit `1`. In 2.7.3, one form of that error in grype's log could count as the loss of another temporary file, so the pack only warned and exited `0`. Now, as a security exception, it fails there too, with exit `1`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#scan-fail-on-file-not-checked).
