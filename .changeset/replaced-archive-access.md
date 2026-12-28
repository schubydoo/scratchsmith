---
default: security
---

#### A replaced `--oci-archive` keeps the group and ACL of the old file

When `pack --oci-archive` replaces a file, the new archive now keeps its group and access ACL too. If `pack` cannot keep one of them, then, as a security exception, the archive has no ACL, and its group and all other users get only the permissions that the old file gave to its group, to all other users, and to each user and group that its ACL names. A warning names the archive if its permission bits change, and the exit code is the same. To give access again, use `chmod`, for one group only after `chgrp` ([Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#an-oci-archive-that-cannot-keep-the-group-or-acl-of-the-old-file)).
