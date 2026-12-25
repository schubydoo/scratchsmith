---
default: patch
---

#### `unpack` built with Rust 1.96 to 1.98 unpacks a directory that its owner cannot read

If you built scratchsmith with Rust 1.96, 1.97 or 1.98, `unpack` as a user who is not root failed with `failed to set mtime` and exit code `1` when a directory in the image gave its owner no read permission, such as mode `0311`. Now it unpacks such an image. The release binaries were not affected.
