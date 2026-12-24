---
default: security
---

#### `unpack` refuses a character device with the number 0:0

Overlay storage reads such a device as a deleted file, so Docker hides the lower file at that path. Up to 2.7.1, `unpack` wrote an empty file there and said nothing. Now it [refuses the layer](https://schubydoo.github.io/scratchsmith/latest/deprecations/#a-character-device-with-the-number-00) and exits `1`.
