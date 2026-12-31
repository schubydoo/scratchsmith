---
default: deprecated
---

#### An `https` registry that leads an upload or a read by digest to plain `http`

3.0 will refuse a plain `http` address that a registry with `https` names for an upload, and a redirect of a read by digest to one. Until then, each case prints one warning. Make the registry, or the proxy before it, name `https` addresses. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#https-registry-http-address).
