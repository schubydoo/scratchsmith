---
default: patch
---

#### A crafted library no longer makes the version check of `pack` run for a long time

`pack` stops reading the symbol versions of a file after 65536 names. Up to 2.6.5, a version need with an unreadable name did not count. So a crafted file of 1.4 MB kept `pack` busy for many seconds, and a larger file for longer. Now a need that `pack` skips counts too.
