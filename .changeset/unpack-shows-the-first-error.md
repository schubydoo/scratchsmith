---
default: patch
---

#### `unpack` shows the first error if its cleanup fails too

If `unpack` could not make the directory of a whiteout, and then could not undo its own changes there, it showed only the second error. It now shows the first one, which is the cause. The exit code is the same.
