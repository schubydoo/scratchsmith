---
default: security
---

#### `--deny` and `--require` match every name a library has in the image

Before, a denied library still shipped when the binary named it by a path or by another link, or when `--add-binary` added it. Such a pack now fails with exit `1`, and a `--require` of an added library is now met. Only a pack that shipped a library on your own `--deny` list fails. See [Gate on libraries](https://schubydoo.github.io/scratchsmith/usage/#gate-on-libraries).
