---
default: perf
---

#### `unpack` takes less memory and time for some crafted archives

With `--platform`, an archive of many large image indexes or matching manifests could take over ten times its size in memory. Now `unpack` holds one of them at a time. Many whiteouts beneath a file at a deep path are also much faster.
