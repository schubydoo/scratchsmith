---
default: patch
---

#### `docker load` of an `--oci-archive` keeps the image name

On Docker's containerd image store, an image loaded from an `--oci-archive` had no name, so `docker run scratchsmith/app:packed` failed. The archive now also carries the name in Docker's own form, `docker.io/scratchsmith/app:packed`, and names the image's platform. skopeo reads the archive as before. `podman load` now names the image `docker.io/...` instead of `localhost/...`, and the short name still runs.
