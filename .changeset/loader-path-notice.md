---
default: deprecated
---

#### A loader path that the kernel cannot use

3.0 refuses a program, or a tini from `--init`, with [a loader path that the kernel cannot use](https://schubydoo.github.io/scratchsmith/latest/deprecations/#loader-path-that-the-kernel-cannot-use). That is a path with no NUL byte at its end, a relative one that is not UTF-8 (it works only if the image has that loader), or, with `--sysroot`, one that ends in `/` or `/.`. Link the program with the absolute path of its loader. This also applies to an image that starts the loader itself.
