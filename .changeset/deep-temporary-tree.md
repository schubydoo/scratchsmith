---
default: patch
---

#### `pack` removes a very deep temporary tree

If an image had more nested directories than the limit of open files allows, 1,024 on many systems, 2.7.5 left its temporary directory behind in `$TMPDIR`, usually with no message. Now `pack` removes it.
