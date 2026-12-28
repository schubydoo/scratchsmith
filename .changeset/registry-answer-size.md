---
default: security
---

#### `index` and `verify` read at most 16 MiB of a manifest

Now, as a security exception, `index` and `verify` exit `1` if a manifest from a registry is over 16 MiB, where they could exit `0` before. For `index`, the same limit holds for an image config. The error names which one and the limit. `--push`, `index` and `verify` also exit `1`, where they could exit `0`, if the registry needs an anonymous token and the answer with it is over 16 MiB, from Docker Hub's token server or one at the registry's own address. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#a-manifest-or-image-config-over-16-mib-from-a-registry).
