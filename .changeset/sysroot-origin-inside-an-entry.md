---
default: patch
---

#### `--sysroot` reads `$ORIGIN` in the middle of a search path as the image does

For a file under `--sysroot DIR`, a search path such as `/x/$ORIGIN/lib` was read with the `DIR` prefix inside it, where the loader in the image never looks. So `pack` and `graph` did not find a library in the right place, and `pack` could ship one that the image did not load. They now look in the right place first. A library found only in the old place still ships, with a note.
