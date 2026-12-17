---
default: patch
---

#### A registry login reads the Bearer realm the way oci-client does

Through 2.6.2, a registry login found the Bearer realm by searching the challenge for the text
`realm="`. Now it reads the challenge as RFC 7235 parameters, the way the registry client
oci-client does, so spaces around `=`, any case of the key and escaped quotes in the value work.
When the text `realm=` is inside another key or a quoted value, the login no longer takes it as
the realm. When a parameter after the realm is malformed, the login still uses the realm.
