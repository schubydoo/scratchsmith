---
default: patch
---

#### `--strip` fails the pack when a failed strip call leaves a file behind

In 2.6.2, when a batch strip call exited with an error code, scratchsmith ran strip again on each
file. A temporary file that the failed call left beside a target then shipped in the image. Now,
when a failed call leaves a new file beside a target, the pack fails with exit code `1` and names
that file. Through 2.6.1, which ran strip once for each file, any failed strip call failed the pack
with exit code `1`. So the exit code `0` of 2.6.2 here was a mistake, and this fix restores the
exit code of 2.6.1.
