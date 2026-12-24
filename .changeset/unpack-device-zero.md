---
default: security
---

#### `unpack` refuses a character device with the number 0:0

Overlay storage reads such a device as a deleted file, so Docker hides the file at that path in the layers below. Through 2.7.1, `unpack` wrote an empty file there and said nothing. Now it refuses the layer and exits `1`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#a-character-device-with-the-number-00).
