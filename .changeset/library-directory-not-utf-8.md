---
default: patch
---

#### The loader finds a library in a directory whose name is not UTF-8

Through 2.7.3, if an image for the host's architecture had a library in such a directory, and glibc's loader looked for it in its cache, the program did not start: "cannot open shared object file". Now the loader cache holds the name of the directory as it is.
