---
default: perf
---

#### `--strip` runs `strip` once for all files

Through 2.6.1, `--strip` started one `strip` process for each ELF file it stripped. Now one process
strips all of them, and a very long list is split over a few calls. If a call exits with an error,
`strip` runs again on each file, so the error still names the file. On a test host, `pack --strip` of
`ffmpeg`, with more than 200 libraries, went from about 840 ms to about 470 ms.
