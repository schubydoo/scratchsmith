---
default: patch
---

#### Do not copy `libresolv` twice with glibc before 2.34

On a host with such a glibc, or with a `--sysroot` root that has one, such as Ubuntu 18.04 or Amazon Linux 2, the image of a program that needs `libresolv` held that library twice, for example as `libresolv-2.27.so` and as `libresolv.so.2`. Now the second one is a link to the first. The image is about 100 KB smaller, and the size report and `--max-size` count the library once. So the digest of such an image changes.
