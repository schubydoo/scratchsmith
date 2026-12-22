---
default: patch
---

#### A crafted library no longer makes the version check of `pack` run for a long time

`pack` stops reading the symbol versions of a file after 65536 names. Up to 2.6.5, an entry whose name it could not read did not count. So a crafted file of 1.4 MB could keep `pack` busy for many seconds, and a larger file for longer. Now each entry counts.
