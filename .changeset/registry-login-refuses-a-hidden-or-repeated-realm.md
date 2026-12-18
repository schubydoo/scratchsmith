---
default: security
---

#### A registry login no longer finds the realm by a text search

Through 2.6.2, a registry login found the realm of a Bearer challenge by a text search for
`realm="` and used the first match. Now it reads the `realm` parameter by RFC 7235. When the two
reads differ, as in `Bearer xrealm="https://r"` or a repeated `realm`, the login finds no realm
or another one. A realm that passes the realm check gets the login. If the login finds none, or the
realm fails the check, it fails with exit `1`. This is a security exception in COMPATIBILITY.md,
with no deprecation cycle. See
[Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#a-registry-login-challenge-with-a-hidden-or-repeated-realm).
