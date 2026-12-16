---
default: perf
---

#### `unpack` finds each entry's parent directory with one system call

Through 2.6.1, `unpack` opened the target directory again for each layer entry and then walked to
the entry's parent one directory at a time. Now it opens the target once per layer for its
entries, and opens a parent of existing directories with one `openat2` call. That call follows no
symlink, and any other case takes the old walk, so the refusals do not change. On a layer of
41,110 entries, `unpack` made about 66% fewer system calls and went from about 0.58 s to about
0.47 s.
