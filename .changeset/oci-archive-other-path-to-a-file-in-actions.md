---
default: patch
---

#### `--oci-archive /dev/fd/3 > image.tar 3>&1` keeps the archive whole in GitHub Actions

Up to 2.6.5, in GitHub Actions, the text report overwrote the first bytes of an archive at another path to standard output's file, such as `/dev/fd/3` or a symbolic link to the file. The archive now goes through standard output itself, as it already did at `/dev/stdout`, so the file holds the archive and then the report.
