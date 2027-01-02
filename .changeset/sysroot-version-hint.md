---
default: patch
---

#### The advice on a glibc that is too old fits `--sysroot`

If the program needs a newer glibc or libstdc++ than the one in the `--sysroot` root, the warning of `pack` told you to pack on a newer host, which changes nothing there. It now tells you to pack against a newer root. Without `--sysroot`, the warning is the same as before.
