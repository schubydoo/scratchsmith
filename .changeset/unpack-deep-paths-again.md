---
default: perf
---

#### `unpack` is fast with more kinds of very deep paths

2.7.5 opened the directories of a path one by one if the path was longer than 4,096 bytes, or if it belonged to a whiteout, the target of a hard link or a PAX global header. An archive with 20,000 such files, whiteouts or hard links, each 1,000 directories deep, took 22 to 50 seconds. Now it takes 3 to 8 seconds on the same machine. The unpacked files and the refusals are the same.
