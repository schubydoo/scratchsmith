---
default: security
---

#### A registry password goes only to an `https` token address

At a registry that asks for a token, as Docker Hub and GHCR do, `--push`, `index` and `verify`
trade the username and password from your Docker config for a token at the address (the realm)
that the registry names. They used to send the password there over plain `http` too, and to
follow a redirect from it, so the registry or anyone on the network path could read it. Now that
address must be `https`, or `http` on a loopback address for a local registry, and a redirect
from it is refused. Either one fails the command with exit `1`, and the error names the realm.
A registry that asks for Basic auth, or for none, still gets the login directly. `verify` now
asks the registry for pull access only. Hosted registries name an `https` address and a local
test registry keeps working, so no working push, `index` or `verify` depends on the old behavior.
If the realm is your own registry's, configure its token service to advertise an `https` realm.
See
[Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#refused-without-a-deprecation-cycle).
