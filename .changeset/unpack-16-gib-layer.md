---
default: minor
---

#### `unpack` takes a layer of up to 16 GiB

Up to 2.10.0, `unpack` exited `1` for a layer of more than 2 GiB, which many machine-learning images have. It now exits `0` for one of up to 16 GiB, and the limit for all layers of an image together stays at 16 GiB. `unpack` [needs disk space](https://schubydoo.github.io/scratchsmith/latest/inspect/#temporary-files-and-the-disk-space-that-unpack-needs) for the image and for its largest layer: about 32 GiB at these limits, or about 48 GiB for an archive from a pipe, and more if it has many small files. If you unpack archives that you do not trust on a small disk, use a file system of its own or a quota.
