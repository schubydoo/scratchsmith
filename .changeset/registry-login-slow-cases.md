---
default: patch
---

#### `index` keeps a stored login, and a login check waits as long as the registry asks

`index` no longer loses a username and password at a registry that asks for Basic auth first and for a token later. If a registry answers a login check with a 429 or 5xx and a `Retry-After` header, `--push`, `index` and `verify` now wait as long as it asks, up to 10 seconds. If the registry redirects the check to an address with a certificate that is not trusted, they no longer ask it four times. With `--verbose`, a line now says when a stored username and password are not used because the registry asks for no login.
