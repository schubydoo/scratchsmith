---
default: patch
---

#### No wrong `--init` warning for a `386` program on an amd64 host

`pack --init` warned that an amd64 tini will not start in the image of a static `386` program. An amd64 host runs both, so the warning is gone. The image does not change.
