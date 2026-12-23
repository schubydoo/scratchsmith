---
default: security
---

#### `unpack` refuses an archive with an entry beneath a link

Through 2.7.0, a crafted OCI archive could hold a link and then a second `manifest.json` beneath it. `unpack` skipped that file, but `docker load` with the classic image store followed the link and loaded another image. Now `unpack` refuses such an archive, and one whose links take more than 64 MiB of memory, with exit `1`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#an-oci-archive-with-two-indexjson-files-or-a-name-image-tools-read-another-way).
