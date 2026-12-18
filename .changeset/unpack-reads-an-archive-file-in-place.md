---
default: patch
---

#### `unpack` no longer copies the blobs of an archive file to disk

`unpack` no longer needs disk room for a copy of an archive file. In 2.6.2, it copied every blob to
a temporary file, so a sparse archive took its full apparent size. Now it reads the blobs of an
archive file where they are, and its temporary files hold only the layer it applies. An archive
from a pipe keeps its blobs in a temporary file, as before.
