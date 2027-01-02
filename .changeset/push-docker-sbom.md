---
default: minor
---

#### Docker Hub and docker scout can show the packages of an image

With `pack --push --sbom`, the new flag `--push-docker-sbom` and the key `push-docker-sbom` also push the SBOM in the form that Docker Hub and docker scout read. The push is then an image index, and the image in it keeps its digest. `--sign` signs that index and attests the SBOM to it, and `verify` takes it, also with `--sbom` and `--provenance`. The JSON report has the new field `docker_sbom` with both digests, which is null without the option. See [Push the SBOM for Docker](https://schubydoo.github.io/scratchsmith/latest/usage/#push-the-sbom-for-docker).
