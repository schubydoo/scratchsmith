---
default: deprecated
---

#### A `--smoke` run that exits 125, or follows a library-version warning

`--smoke` still passes these two runs, but now prints a deprecation warning, and 3.0 will fail the pack:

- The run exits with code 125. If Docker, podman or nerdctl cannot run the image, they exit with this code.
- The pack warned that a file in the image needs a library version that the image does not have.

If you see either warning, fix the image or the engine before you move to 3.0. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#deprecated-input-shapes).
