---
default: minor
---

#### `index` takes an image that buildx pushed with an SBOM or a build record

With an SBOM or a build record, `docker buildx build --push` pushes an image of one platform as an index of that image and its attestation manifests. Up to 2.11.0, `index` exited `1` for such a source, and it now exits `0`. The new index lists those manifests too, so `docker buildx imagetools inspect` still shows the SBOM of each platform. Any other index as a source still exits `1`. See [Multi-arch images](https://schubydoo.github.io/scratchsmith/latest/platforms/#multi-arch-images).
