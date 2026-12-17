---
default: patch
---

#### A registry login reads the Bearer realm the way oci-client does

Through 2.6.2, a registry login read a Bearer parameter by searching the challenge for the text
`realm="` or `service="`. Now it reads every challenge that the registry client oci-client
reads, the same way, as RFC 7235 parameters. So spaces around `=`, any case of the key, escaped
quotes and unquoted values such as `service=ghcr.io` work. A repeated key gives its last value, as
in oci-client, where 2.6.2 gave the first. When `realm=` is text inside another key or a quoted
value, the login no longer takes it as the realm. When a parameter is malformed, the login skips
it up to the next comma, space or tab outside quotes, including any `realm=` joined to it, and
reads on from there.
