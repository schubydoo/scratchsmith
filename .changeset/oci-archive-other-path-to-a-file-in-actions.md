---
default: patch
---

#### `--oci-archive /dev/fd/3 > image.tar 3>&1` keeps the archive whole in GitHub Actions

Up to 2.6.5, in GitHub Actions, the text report overwrote the first bytes of an archive at another path to the file that `>` opened as standard output, such as `/dev/fd/3` or a symbolic link to the file. The archive still starts the file, and the report now comes after it. The same holds for later text on standard error when that stream goes to the file.
