---
default: security
---

#### `unpack` refuses an archive that `docker load` reads as another image

Through 2.7.0, a crafted OCI archive could hide a second `index.json` in its tar headers, so `unpack` showed one image and `docker load` loaded another. A layer could hide a file from `unpack` in the same way, with a zero byte in its name. Now `unpack` reads the names in the archive as Docker does, and refuses such an archive or layer with exit `1`, as well as a PAX sparse entry at the name of `index.json`, `manifest.json` or a blob, which no layout writer that we know of stores. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#an-oci-archive-whose-tar-headers-docker-load-reads-another-way).
