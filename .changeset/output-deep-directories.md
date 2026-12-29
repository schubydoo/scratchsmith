---
default: patch
---

#### Write a very deep tree to `--output` faster

With `--no-build --output`, `pack` opened each directory again from the top, part by part, so the work grew with the square of the depth. An added file 1,400 directories deep took 3 million calls that open a file or directory, and now takes about 18,000. This needs Linux 5.6 or later. The files that `pack` writes and its warnings do not change.
