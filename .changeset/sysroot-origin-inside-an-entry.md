---
default: patch
---

#### `--sysroot` reads `$ORIGIN` in the middle of a search path as the image does

For a file under `--sysroot DIR`, `pack` and `graph` read `/x/$ORIGIN/lib` with the `DIR` prefix inside it, where the loader in the image never looks. They now look in the right place first. A library found only in the old place still ships, with a note.
