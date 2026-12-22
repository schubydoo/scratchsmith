---
default: minor
---

#### The container images are also on Docker Hub

Each release now also publishes the scratch image and the `:toolbox` image to `docker.io/scratchsmith/scratchsmith`. The tags and digests are the same as on GHCR, and the images are signed there with the same cosign identity. Up to 2.6.5, the images were only on GHCR, which does not change.
