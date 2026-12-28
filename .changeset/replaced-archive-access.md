---
default: security
---

#### A replaced `--oci-archive` keeps the group and ACL of the old file

When `pack --oci-archive` replaces a file, the new archive now keeps its group and access ACL, not only its permission bits. Now, as a security exception, if the system refuses the group or the ACL, the archive has no ACL and its group keeps only the permissions that all other users have too, or none if the old file had an ACL. If this changes the bits, a warning names the archive, and the exit code is the same. Then use `chgrp` to give the archive a group that you are in, and `chmod`. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#an-oci-archive-that-cannot-keep-the-group-or-acl-of-the-old-file).
