---
default: patch
---

#### `unpack` no longer copies the blobs of an archive file to disk

In 2.6.2, `unpack` copied every blob of the archive to a temporary file beside the target. So a sparse archive took its full apparent size there. Now it reads the blobs of an archive file where they are, and its temporary files hold only the layer it applies. When it uses a blob of an archive file, it checks the digest again and refuses a blob that changed after the first check. An archive from a pipe keeps its blobs in a temporary file, as before.
