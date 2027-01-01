---
default: deprecated
---

#### `diff --exit-code` with exit code 0 for special files

If two trees differ only in FIFOs, sockets or devices, `diff --exit-code` exits `0` in 2.x. 3.0 exits `1`. If your gate must not see these files, remove them from both trees first. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#diff-special-files).
