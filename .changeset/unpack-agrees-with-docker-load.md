---
default: security
---

#### `unpack` refuses two more archives that `docker load` reads as another image

Through 2.7.1, a crafted OCI archive could still show `unpack` one image and load another. Now `unpack` exits `1` when `index.json` gives one name to two images. It also does so when `manifest.json` names a second image for the platform that `index.json` gives the applied one. It also refuses the key `annotations` in another case, such as `Annotations`, because Docker reads the name from it. When `manifest.json` names an image for another platform, as `docker save` of a multi-platform image writes, `unpack` now prints a warning with its config digest. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#an-oci-archive-whose-manifestjson-names-another-image).
