---
default: security
---

#### `--scan-fail-on` fails after any error that kept a file from the scan

Through 2.7.5, `--scan-fail-on` failed only for a list of common errors, such as a full disk, when grype could not copy a file of the image to `$TMPDIR`. After others, such as no free memory or a network file system that is gone, the gate passed a file that was not checked. Now, as a security exception, the pack exits `1` after any such error, where it exited `0` before. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#scan-fail-on-file-not-checked).
