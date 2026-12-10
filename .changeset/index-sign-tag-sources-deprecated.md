---
default: deprecated
---

#### A tag source with `index --sign`

A source named by a tag, such as `ghcr.io/owner/app:1.0-amd64`, is deprecated with `index --sign`, and 3.0 will refuse it. Name the source by digest instead, such as `ghcr.io/owner/app@sha256:…`. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/).
