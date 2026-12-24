---
default: security
---

#### `unpack` refuses a layer that the image config does not name

Through 2.7.1, `unpack` did not compare the layers of the archive with the digests in the image config, so it could show another layer than the one that Docker already stores and runs. Now it exits `1` if that list does not match the layers or is not a list of strings, or if the manifest names no config or one that the archive lacks. It also exits `1` if the config is over 4 MiB, starts with `{` but is not valid JSON, or has a key twice or in another case. A config that names no layers, as that of a Helm chart, [only gets a warning](https://schubydoo.github.io/scratchsmith/latest/deprecations/#a-layer-that-the-image-config-does-not-name).
