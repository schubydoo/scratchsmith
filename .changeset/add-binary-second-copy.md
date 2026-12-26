---
default: patch
---

#### Warn about a second copy of an `--add-binary` library

If you add a library through a linked directory, such as `/lib` on a host where that leads to `/usr/lib`, the image can hold it twice. A program can then load both copies, although the host has one file. `pack` now warns if it sees that a program in the image can do that, and names the `DST` that gives one copy.
