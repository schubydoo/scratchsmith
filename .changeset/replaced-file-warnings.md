---
default: patch
---

#### `pack` warns about more files that lose their path in the image

If two files have one path in the image, only the last one stays. `pack` now also warns, and names both, if a file that it writes itself, such as `/etc/passwd` or `/etc/ld.so.cache`, replaces the program, a library or a link to one, if a library replaces the soname link of another one, and if a file of `--init`, `--tz` or `--ca-certs` replaces a library or a link to one. Up to 2.11.0, no warning said that the file was replaced. The image and the exit code do not change, and there is no warning if the two files are equal.
