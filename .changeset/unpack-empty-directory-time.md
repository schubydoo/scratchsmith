---
default: patch
---

#### `unpack` gives an empty directory the time of its entry

In 2.6.5, every directory that `unpack` wrote had the time of the unpack. A directory now gets the modification time of its layer entry, as files do. A directory that a later entry is written into still shows the time of that write.
