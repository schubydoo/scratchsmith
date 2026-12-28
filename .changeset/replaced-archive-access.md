---
default: security
---

#### A replaced `--oci-archive` keeps the group and ACL of the old file

When `pack --oci-archive` replaces a file, the new archive now keeps its group and access ACL too. If `pack` cannot keep one of them, then, as a security exception, the archive has no ACL, and its group keeps only the permissions that all other users have, or none if the old file had an ACL. A warning names the archive if its permission bits change, and the exit code is the same. To give a group access again, use `chgrp` and `chmod` ([Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#an-oci-archive-that-cannot-keep-the-group-or-acl-of-the-old-file)).
