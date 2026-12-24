---
default: security
---

#### Registry errors no longer show the secret part of a URL

A registry can send a transfer to a signed storage address, whose query is a short-lived credential. Up to 2.7.2, an error of `--push`, `index` or `verify` could show that query, for example in a CI log. Now scratchsmith's own errors and warnings show a URL without its query, fragment and user info. The messages of cosign that it passes on are not changed. They also cut each text from a registry or token server to 1 KiB, where some showed all of it.
