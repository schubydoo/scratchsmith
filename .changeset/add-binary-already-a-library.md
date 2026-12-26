---
default: patch
---

#### Pack an `--add-binary` library that the image already has

`--add-binary` failed with `is already in the image` if a program in the image also needs that library, or if another `--add-binary` library needs it by its path. Now the image gets the library once, and the pack succeeds.
