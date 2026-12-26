---
default: perf
---

#### `unpack --platform` takes less memory with long platform names

With `--platform`, 2.7.5 held the platform of each image for the error message of a run with no match, so an archive of 25 images for other platforms, with names of 3 MiB, took about 160 MiB. Now `unpack` holds only what the message shows, and takes about 20 MiB. The message is the same.
