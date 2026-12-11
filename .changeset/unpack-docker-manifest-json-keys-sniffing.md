---
default: security
---

#### `unpack` refuses archives that image tools read as another image

`unpack` read an archive's `index.json` and JSON keys and picked a layer's decompression differently from the tools that load the same archive, so a crafted archive could show `unpack` one image and run another. `unpack` now refuses, and exits `1`: a `docker save` `manifest.json` that names another image than `index.json`, a second `index.json` under another name such as `/index.json`, a name that climbs above the archive's root, a link at a name image tools read, image JSON that gives a key `unpack` reads in another case or any key twice, and a layer whose first bytes are a compression format its media type does not name. Archives that Docker, BuildKit, skopeo and `pack --oci-archive` write are not refused. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#refused-without-a-deprecation-cycle).
