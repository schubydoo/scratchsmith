---
default: patch
---

#### Keep a private archive private while it is replaced

When `--oci-archive` replaces an existing file, the new archive never has more open permission bits than the old one, also while it is written. The permission bits of the old file are kept as before, but a setuid, setgid or sticky bit is not. A new archive still gets the mode that your umask gives.
