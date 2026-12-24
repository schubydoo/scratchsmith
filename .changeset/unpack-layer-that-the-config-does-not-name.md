---
default: security
---

#### `unpack` refuses a layer that the image config does not name

An image config names each layer by the digest of its decompressed content, and Docker reuses a layer that it already stores under that digest on the same lower layers. Through 2.7.1, `unpack` did not compare the layers of the archive with that list, so it could show another layer than the one that Docker runs. Now `unpack` refuses an image whose list does not match its layers, with exit `1`. If the config names no layers, as that of a Helm chart, `unpack` only prints a warning. It now reads the config of every image, so it also refuses a manifest that names no config, a config that the archive lacks, one over 4 MiB, one that is broken JSON, and one with a key twice or in another case, such as `RootFS`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#a-layer-that-the-image-config-does-not-name).
