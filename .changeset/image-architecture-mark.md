---
default: minor
---

#### The image of a 386, arm, riscv64, ppc64le or s390x program names its own architecture

`pack` now marks such an image with the program's architecture, such as `386`. Up to 2.10.0, it got the mark of the host, such as `amd64`. So the image has a new digest, and `docker run --platform linux/amd64` refuses a `386` image: name `linux/386`, or leave the option out. For any other architecture but amd64 and arm64, the mark is still the host's, and `pack` now warns. With `--runtime nerdctl`, `pack` now also loads an arm64 image on an amd64 host and the other way round, which failed before. See [the list](https://schubydoo.github.io/scratchsmith/latest/platforms/#the-architecture-of-the-image).
