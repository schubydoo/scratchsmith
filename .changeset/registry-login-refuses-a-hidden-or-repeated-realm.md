---
default: security
---

#### A registry login refuses a hidden or repeated realm

Through 2.6.2, a registry login found the realm of a Bearer challenge by a text search and used
the first one. Now a malformed parameter that hides the only realm, as in
`Bearer a=b/realm="https://r"`, fails the login with exit `1`. A repeated `realm` now gives its
last value, so a login whose last realm is not `https` fails with exit `1`, where 2.6.2 used the
first. 2.6.2 leaked nothing, because it checked the realm it used. This is a security exception
in COMPATIBILITY.md, with no deprecation cycle. See
[Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#a-registry-login-challenge-with-a-hidden-or-repeated-realm).
