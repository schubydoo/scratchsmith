---
default: patch
---

#### Keep a private archive private while it is replaced

When `--oci-archive` replaces an existing file, no other user can open the new archive before it has the permission bits of the old one. A setuid, setgid or sticky bit is not kept. A new archive still gets the mode that your umask gives.
