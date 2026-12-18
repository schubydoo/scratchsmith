---
default: patch
---

#### `unpack` no longer copies the blobs of an archive file to disk

In 2.6.2, `unpack` copied every blob of the archive to a temporary file on the file system of the target, so a sparse archive could take its full apparent size there. Now it reads the blobs of an archive file where they are. When it uses a blob, it checks the digest again and refuses an archive that changed after the first check. The temporary files hold only the layer being applied, once decompressed. An archive from a pipe keeps its blobs in a temporary file, as before.
