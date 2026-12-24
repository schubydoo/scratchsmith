---
default: security
---

#### A registry login no longer comes back after a redirect to another address

When a registry redirected a request to another address, `--push`, `index` and `verify` sent it there without the login. But through 2.7.2, a second redirect at that address got the login. Now, as a security exception, the first redirect to another scheme, host or port drops the login for the rest of the request. A registry name that redirects to another registry with one more redirect there, which then asks for the login, now fails with exit `1`: name that registry in the image reference. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#login-after-a-second-redirect).
