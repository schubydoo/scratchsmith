---
default: security
---

#### An `https` registry can no longer redirect uploads, manifest pushes, reads by tag or the login check to plain `http`, or get an anonymous token there

Through 2.9.0, `--push`, `index` and `verify` followed such a redirect, and asked an `http` token server for an anonymous token. Now, as a security exception, the command exits `1`, where it could exit `0` before, if the registry redirects an upload, a manifest push, a manifest read by its tag or, with a stored login, the login check to plain `http`, or if it needs an anonymous token from there. This can stop a registry behind a TLS proxy that still advertises `http`: make the registry or the proxy name `https` addresses. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#an-https-registry-that-leads-to-a-plain-http-address).
