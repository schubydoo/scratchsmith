---
default: patch
---

#### An ELF with many loader paths no longer takes a minute or more to check

A crafted ELF can hold thousands of `PT_INTERP` entries that name one long path. Through 2.7.4, `pack`, `graph` and `lint` read the whole path again for each entry, so a file of 9 MB could take about a minute. Now the time grows only with the size of the file.
