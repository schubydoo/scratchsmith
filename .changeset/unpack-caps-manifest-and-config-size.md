---
default: security
---

#### `unpack` refuses an image index, manifest or config over 4 MiB

Through 2.6.2, `unpack` read `index.json`, `manifest.json` and each image index, manifest and config
blob whole into memory. A crafted archive can make one of them cost up to 2 GiB plus 2 MiB of
memory. Now `unpack` refuses any of them over 4 MiB, names the file or blob and the limit, and exits
`1`. The `distribution` registry refuses a manifest over 4 MiB too, and an `index.json` or
`manifest.json` that large needs thousands of images in one archive. This is a security exception
in COMPATIBILITY.md, with no deprecation cycle. See
[Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#an-image-index-manifest-or-config-over-4-mib).
