---
default: patch
---

#### A stored registry login fails faster and is kept by `index`

A registry can redirect its login challenge to another address. If that address does not respond in time, `--push`, `index` and `verify` now ask twice, not four times, before the warning, and only once if its certificate is not trusted. They also wait as long as a `Retry-After` header asks, up to 10 seconds. `index` no longer loses a username and password at a registry that asks for Basic auth first and for a token later. With `--verbose`, a line now says when a stored username and password are not used because the registry asks for no login.
