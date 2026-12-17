---
default: patch
---

#### `unpack` keeps its temporary files out of an existing target directory

In 2.6.2, when the target directory existed, `unpack` kept the archive's blobs in temporary files
in that directory. On a file system with no unnamed files, such as NFS, each file then showed as
`.nfsXXXX` in the extracted tree while `unpack` ran. Now, when the parent directory of the target
is on the same file system and you can write to it, these files are in that parent directory.
