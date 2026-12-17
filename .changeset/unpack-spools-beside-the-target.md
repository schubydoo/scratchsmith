---
default: patch
---

#### `unpack` keeps its temporary files out of an existing target directory when it can

In 2.6.2, when the target directory existed, `unpack` kept the archive's blobs in temporary files in
that directory. Some file systems, such as NFS, cannot make a file with no name. There, each
temporary file showed as `.nfsXXXX` in the extracted tree while `unpack` ran. Now, when the parent
directory of the target is on the same file system, `unpack` tries it first. If it cannot make a
file there, it uses the target directory, as before.
