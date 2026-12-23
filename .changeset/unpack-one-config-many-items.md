---
default: patch
---

#### `unpack` reads each image config once when `manifest.json` names it many times

Through 2.7.0, `unpack` read and parsed an image config again for each item of `manifest.json` that named it. A crafted archive of 8 MB could keep it busy for many minutes. Now it reads each config once for that check, with the same result.
