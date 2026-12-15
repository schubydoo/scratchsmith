---
default: security
---

#### The soname check before `ldconfig` reads each byte of a library once

Before `ldconfig` runs, `pack` refuses a library whose soname has a `..` part. Through 2.6.1,
a crafted library with many soname entries into one long string made that check copy each
name in full. A 1 MiB file was able to cost about 16 GiB of memory. Now the check reads each
byte once and copies only the name that it refuses.
