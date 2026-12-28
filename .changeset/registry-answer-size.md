---
default: security
---

#### `index` and `verify` read at most 16 MiB of a manifest or image config

Now, as a security exception, `index` and `verify` exit `1` if a manifest or an image config from a registry is over 16 MiB, where they could exit `0` before. The error names which one and the limit. An answer with an anonymous token has the same limit, also for `--push`. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#a-manifest-or-image-config-over-16-mib-from-a-registry).
