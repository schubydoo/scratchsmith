---
default: security
---

#### `unpack` refuses a layer that the image config does not name

An image config names each layer by the digest of its decompressed content, and Docker reuses a layer that it already stores under that digest on the same lower layers. Through 2.7.1, `unpack` did not compare the layers of the archive with that list, so it could show another layer than the one that Docker runs. Now `unpack` refuses an image whose list is missing or does not match its layers, with exit `1`. That includes an OCI artifact that is not a container image, such as a Helm chart. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#a-layer-that-the-image-config-does-not-name).
