---
default: security
---

#### More requests to an `https` registry stay on `https`

Now, as a security exception, for an `https` registry, `--push`, `index` and `verify` do not follow a redirect of an upload, of a manifest push, of a manifest read by its tag or of the login check to a plain `http` address, and ask no `http` token server for an anonymous token. The command then exits `1`, where it could exit `0` before. Without a stored login, a refused login check or token server is only a warning, unless the registry needs the token. This can stop a registry behind a TLS proxy that still advertises `http`: make the registry or the proxy name `https` addresses. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#an-https-registry-that-leads-to-a-plain-http-address).
