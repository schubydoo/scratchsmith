---
default: security
---

#### A registry password goes only to a realm that scratchsmith checked

Up to 2.7.0, a registry that redirected `/v2/`, or changed its answer there, could get a stored username and password sent to a realm that scratchsmith had not checked, also over plain `http`. Now `--push`, `index` and `verify` follow the redirect, check the realm, and let no later answer change where the password goes. As a security exception, a realm that is not `https` behind such a redirect, or an `http` address on the way to it, exits 1, except on a loopback address for a local registry. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#a-registry-password-sent-to-an-http-realm-or-across-a-redirect).
