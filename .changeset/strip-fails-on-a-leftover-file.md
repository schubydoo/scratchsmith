---
default: patch
---

#### `--strip` fails the pack when a failed strip call leaves a file behind

In 2.6.2, when a batch strip call failed, scratchsmith ran strip again on each file, and a
temporary file that the failed call left beside a target could ship in the image. Now, when a
failed call leaves a new file beside a target, the pack fails with exit code 1 and names that
file.
