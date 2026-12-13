---
default: deprecated
---

#### A source named by a tag in `index --sign`

`index --sign` now warns for each source named by a tag, such as `ghcr.io/owner/app:1.0-amd64`. A tag can move after your push, so the signed index can name an image you did not push. Name each source by its digest instead, such as the `signed` value that `pack --push --sign --format json` reports. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#deprecated-input-shapes).
