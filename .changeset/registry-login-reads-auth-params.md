---
default: patch
---

#### A registry login reads the Bearer realm the way oci-client does

Through 2.6.2, a registry login read a Bearer parameter by searching the challenge for the text
`realm="` or `service="`. Now it reads the challenge as RFC 7235 parameters, the way the
registry client oci-client does. So spaces around `=`, any case of the key, and escaped quotes in
a value work, and a repeated key gives its last value, as in oci-client, where 2.6.2 gave the
first. When `realm=` is text inside another key or a quoted value, the login no longer takes it
as the realm. When a parameter is malformed, the login skips to the next comma, or else to the next
space, and reads on from there.
