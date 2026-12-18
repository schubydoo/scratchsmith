---
default: security
---

#### A registry login refuses a hidden or repeated realm

Through 2.6.2, a registry login found the realm of a Bearer challenge by a text search for
`realm="` and used the first match. Now a challenge whose only `realm="` text is not a `realm`
parameter, as in `Bearer a=b/realm="https://r"` or `Bearer xrealm="https://r"`, fails the login
with exit `1`. A repeated `realm` now gives its last value, and if that value fails the realm
check, the login fails with exit `1`, where 2.6.2 used the first. This is a security exception in
COMPATIBILITY.md, with no deprecation cycle. See
[Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#a-registry-login-challenge-with-a-hidden-or-repeated-realm).
