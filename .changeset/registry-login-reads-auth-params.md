---
default: patch
---

#### A registry login reads the Bearer challenge as RFC 7235 parameters

Through 2.6.2, a registry login read a Bearer parameter by searching the challenge for the text
`realm="` or `service="`. Now it reads a well-formed challenge as RFC 7235 parameters, as the
registry client oci-client does. So spaces around `=`, any case of the key, escaped quotes and
unquoted values such as `service=ghcr.io` work. A repeated `service` gives its last value, as in
oci-client, where 2.6.2 gave the first. A malformed parameter, such as an unquoted realm URL,
hides the text up to the next comma, space or tab outside quotes, and the login reads on
from there. This also changes how a login finds the realm. See the Security entry "A registry
login no longer finds the realm by a text search" and
[Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#a-registry-login-challenge-with-a-hidden-or-repeated-realm).
