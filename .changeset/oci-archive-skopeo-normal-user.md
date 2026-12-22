---
default: patch
---

#### `skopeo` reads an `--oci-archive` file as a normal user

Up to 2.6.4, `skopeo copy oci-archive:app.tar ...` failed with `operation not permitted` unless it ran as root, because the archive had no entries for its two directories. The archive now has them. The image and its digest stay the same, but the archive file has other bytes.
