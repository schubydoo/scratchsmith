---
default: patch
---

#### `unpack` warns about an attribute that makes fuse-overlayfs show other files

The extended attribute `user.fuseoverlayfs.origin` names a path. If that is another path than that of its file, a container on fuse-overlayfs, which Podman can use, can hide or replace files that `unpack` writes. Now `unpack` prints one warning line, also for several such attributes. The unpacked files and the exit code are the same.
