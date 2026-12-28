---
default: security
---

#### A replaced `--oci-archive` keeps the group and ACL of the old file

When `pack --oci-archive` replaces a file, the new archive now keeps its group and access ACL too. If `pack` cannot keep one of them, then, as a security exception, the archive has no ACL, and its group and all other users get only the permissions that all of these had in the old file: its group, all other users, and each user and group that its ACL names. So `0644` stays, and `0640` becomes `0600`. A warning names the archive if its permission bits change, and the exit code is the same. To give access again, use `chmod`, for one group only after `chgrp` ([Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#an-oci-archive-that-cannot-keep-the-group-or-acl-of-the-old-file)).
