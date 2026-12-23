---
default: security
---

#### `unpack` refuses an archive with `repositories` and no `manifest.json`

Through 2.7.0, a crafted OCI archive could also hold an image in the format from before Docker 1.10. `unpack` showed the image of `index.json`, but `docker load` of Docker 28 and older, with the classic image store, loaded the other one. Now `unpack` refuses such an archive, with exit `1`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#an-oci-archive-with-two-indexjson-files-or-a-name-image-tools-read-another-way).
