---
default: perf
---

#### `unpack` is much faster with many deep paths, and takes less memory with many files

Through 2.7.4, `unpack` took about a minute for a small archive of 20,000 paths that name 1,000 directories in 2,000 bytes each, and about 560 MiB of memory for a layer of 4,000,000 short file names. Now it takes less than 10 seconds and about 95 MiB on the same machine. A layer whose paths would pass the limit of 4,000,000 files, directories and links is now normally refused before that layer writes or deletes anything. The limits themselves are the same.
