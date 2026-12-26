---
default: patch
---

#### `unpack` warns about an attribute that makes fuse-overlayfs show other files

The extended attribute `user.fuseoverlayfs.origin` names a path. If it is another path of the image than that of its own file or directory, a container on fuse-overlayfs, which Podman can use, can hide or replace files that `unpack` writes. Now `unpack` prints one warning line for the first such attribute in an image. The unpacked files and the exit code are the same.
