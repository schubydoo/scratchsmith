---
default: perf
---

#### `unpack --platform` takes less memory with long platform names

If no image matched, 2.7.5 held the platform of each image in the archive in full for its error message, so 25 images with names of 3 MiB took about 160 MiB. Now `unpack` holds only what the message shows, and takes about 20 MiB. The message is the same.
