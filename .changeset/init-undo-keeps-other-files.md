---
default: patch
---

#### `--init` takes back only its own files

If the loader and libraries of a dynamic tini do not fit in the image, `pack` removes them again. When it staged in the `--output` directory itself, it also removed a file that another process had put there in that short time. It now removes only what it made.
