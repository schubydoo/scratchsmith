---
default: patch
---

#### The scan gate counts a file that grype lost in one more case

If grype cannot copy a file of the image to `$TMPDIR`, a pack with `--scan-fail-on` fails with exit `1`. In 2.7.3, one form of that error in grype's log could count as the loss of another temporary file, so the pack only warned and exited `0`. Now it fails there too.
