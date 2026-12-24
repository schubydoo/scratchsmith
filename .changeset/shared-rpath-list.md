---
default: patch
---

#### A long `DT_RPATH` over many libraries needs far less memory

While `pack` and `graph` searched for the libraries of a program, they kept a copy of the inherited search path for each library: `DT_RPATH` for glibc, and `DT_RUNPATH` too for musl. With thousands of entries and thousands of libraries, that took gigabytes. Now the libraries share one list. The libraries found and the reports stay the same.
