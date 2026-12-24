---
default: security
---

#### `lint` refuses a binary that loads by another layout than it declares

The first bytes of an ELF declare its class (32-bit or 64-bit) and byte order, but a kernel can ignore them. Through 2.7.1, `lint` read a crafted binary only as declared, so `--fail-on` could pass for a program without that hardening. Now `lint` refuses such a binary with exit `1`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#a-binary-that-loads-by-another-layout-than-it-declares).
