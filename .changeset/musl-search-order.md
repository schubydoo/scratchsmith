---
default: patch
---

#### A musl image searches its library directories in the order of the host

`pack` sorted the directories in the `/etc/ld-musl-<arch>.path` of the image, and wrote no such file if the host's file only had `/lib`, `/usr/local/lib` and `/usr/lib` in another order. So if the image had two libraries with one name, the program could load another one than on the host. It now loads the same one, which changes the digest of such an image. If one library file has two names in two directories, the image now has both names.
