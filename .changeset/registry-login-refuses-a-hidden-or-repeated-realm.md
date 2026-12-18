---
default: security
---

#### A registry login no longer finds the realm by a text search

Through 2.6.2, a registry login found the realm of a Bearer challenge by a text search for
`realm="` and used the first match. Now it reads the `realm` parameter by RFC 7235. When the two
reads differ, as they can for `Bearer xrealm="https://r"` or a repeated `realm`, the login finds
another realm, finds one where 2.6.2 found none, or finds none. A realm that is `https`, or `http`
on a loopback address for a local registry, gets the login. If the login finds no realm, or the
realm is not such a URL, it fails with exit `1`.
[PR 896](https://github.com/schubydoo/scratchsmith/pull/896) made this change. This is a security
exception in COMPATIBILITY.md, with no deprecation cycle. See
[Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#a-registry-login-challenge-with-a-hidden-or-repeated-realm).
