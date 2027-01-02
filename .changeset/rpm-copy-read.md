---
default: patch
---

#### `--packages` reads the rpm database that it wrote more strictly

For the rpm records in an image, `rpmdb` writes a small database in a private temporary folder, and `pack` copies it into the image. `pack` now reads that written copy through open folders and files, takes only regular files and follows no link there. The records in the image do not change.
