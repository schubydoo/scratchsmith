---
default: perf
---

#### A glibc program with a very long search path is searched quickly and in little memory

`$ORIGIN` in the search path of a program or library can expand to a long text, and `pack` and `graph` made that text for every entry before the search. Through 2.7.5, a crafted program with a search path of 1 MB could take a minute and 3 GB of memory, and with `--sysroot` a short chain of crafted libraries took as long. Now each entry is expanded only when it is searched, which takes a few seconds and less than 100 MB. `--verbose` now shows a repeated entry once, and at most 64 directories.
