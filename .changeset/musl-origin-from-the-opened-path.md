---
default: patch
---

#### A musl program whose search path uses `$ORIGIN` packs with the libraries that it loads

Up to 2.7.3, `pack` and `graph` could report a library of a musl program missing and exit `1` although the program starts, or take another copy than the one that it loads. That happened for a program at the top of `/`, such as `/app`, and for a search path such as `/d/`. Now they read `$ORIGIN` as musl does. If only the reading of 2.7.3 or the working directory `/` leads to a library, or to a copy of it that loads, they still take it and exit `0`, but warn that the program can fail to start.
