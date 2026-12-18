---
default: patch
---

#### The error for a soname with a `..` part shows at most 256 bytes of it

Before the host's `ldconfig` runs, `pack` refuses any ELF in the image whose soname has a `..`
part. Through 2.6.2, that error printed the whole soname, and in a crafted file the soname can run
to the end of the file. Now the error shows the first 256 bytes of the soname and the number of
bytes it left out.
