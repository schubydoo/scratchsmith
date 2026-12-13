---
default: security
---

#### Refused: crafted archives in `unpack`

Before, a crafted archive made `unpack` show other files than the ones Docker or containerd run. `unpack` now refuses such an archive with exit `1`:

- metadata that image tools read as another image, such as a second `index.json` or a `manifest.json` that disagrees
- tar entries that runtimes read another way, such as a PAX field (an extra entry field) that is given twice or empty, or unusual modes
- whiteouts (deletion markers) or entries that runtimes place another way, such as a path beneath a lower layer's symlink
- archives past fixed limits, such as more than 500 layers

Archives that Docker, BuildKit, skopeo or `pack --oci-archive` write are not refused.

A hard link now takes its mode as Docker sets it. In the `unpack` report, `stripped_setid` (the files whose setuid bit was removed) now lists every name of such a file. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#refused-without-a-deprecation-cycle).
