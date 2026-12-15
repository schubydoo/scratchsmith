---
default: perf
---

#### `pack` reads each library once

Through 2.6.1, `pack` read most libraries four times: three times in the dependency walk and once
for the glibc version check. With `--deny` or `--require`, it read each one again. Now the walk
reads each library once, and the checks use what it read. In a test, a pack of `ffmpeg` with 214
libraries opened 219 library files in place of 1,064. The whole pack took about 150 ms in place
of 285 ms.
