---
default: patch
---

#### A registry login reads the Bearer challenge as RFC 7235 parameters

Through 2.6.2, a registry login read a Bearer parameter by searching the challenge for the text
`realm="` or `service="`. Now it reads a well-formed challenge as RFC 7235 parameters, as the
registry client oci-client does. So spaces around `=`, any case of the key, escaped quotes and
unquoted values such as `service=ghcr.io` work. A repeated key gives its last value, as in
oci-client, where 2.6.2 gave the first. When `realm=` is text inside another key or a quoted value,
the login no longer takes it as the realm. When a parameter is malformed, such as an unquoted realm
URL, oci-client drops the whole challenge. The login skips only that parameter, up to the next
comma, space or tab outside quotes, including any `realm=` joined to it, and reads on from there.
