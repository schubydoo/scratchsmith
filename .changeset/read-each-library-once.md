---
default: perf
---

#### `pack` reads each library once

Through 2.6.1, `pack` read most libraries four times, and once more with `--deny` or
`--require`. Now the dependency walk reads each library once, and later checks use that read.
A test pack of `ffmpeg` (214 libraries) with `--deny` opened 219 library files in place of
1,064. Its stage step took 150 ms in place of 285 ms.
