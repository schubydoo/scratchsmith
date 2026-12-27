---
default: patch
---

#### Leave no empty directories behind for a deleted one

A layer can delete a directory that only its other whiteouts make, such as `a/.wh.b` with `a/b/c/.wh.x`. If the image had no directory `a`, `unpack` left the empty directories `a/b` and `a/b/c` behind. Now it does not make them, whichever of the two whiteouts comes first. No file was ever wrong, and we know of no tool that writes such a layer.
