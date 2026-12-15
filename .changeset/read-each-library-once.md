---
default: perf
---

#### `pack` reads each library once

Through 2.6.1, `pack` read most libraries four times, and once more with `--deny` or
`--require`. Now the dependency walk reads each library once, and those checks judge the bytes
that it read. A library swapped in at its path after the walk no longer changes what they judge.
A test pack of `ffmpeg` (214 libraries) opened 219 library files in place of 1,064 and took
150 ms in place of 285 ms.
