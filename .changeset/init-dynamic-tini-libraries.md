---
default: minor
---

#### Start an image whose init is a dynamic tini

If the host has only a dynamic tini, `pack --init` now also stages the loader and the libraries of tini that the image lacks. In 2.7.7, such an image did not start if the program was static. The image grows by these files, so `--max-size`, `--deny` or `--scan-fail-on` can fail a pack that passed before. If `pack` cannot stage all of them, it adds none, and the warning now says why.
