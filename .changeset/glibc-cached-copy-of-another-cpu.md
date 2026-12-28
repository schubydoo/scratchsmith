---
default: patch
---

#### `pack` and `graph` skip a library for another CPU in a directory with `:` in its name

A library in such a directory loads only through the loader cache, which holds no library for another CPU. If the copy there was for another CPU, it went into the image with a warning, even if a default directory had a good copy. The search now takes the good copy. The image can then hold another copy, so `--scan-fail-on`, `--max-size` or `--deny` can give another result.
