---
default: patch
---

#### A registry login reads the Bearer challenge as RFC 7235 parameters

Through 2.6.2, a registry login read a Bearer parameter by searching the challenge for the text
`realm="` or `service="`. Now it reads a well-formed challenge as RFC 7235 parameters, as the
registry client oci-client does. So spaces around `=`, any case of the key, escaped quotes and
unquoted values such as `service=ghcr.io` work. A repeated key gives its last value, as in
oci-client, where 2.6.2 gave the first. When a parameter is malformed, such as an unquoted realm
URL, oci-client drops the whole challenge. The login skips only that parameter, up to the next
comma, space or tab outside quotes, including any `realm=` joined to it, and reads on from there.
If that hides the only realm, as in `Bearer a=b/realm="https://r"`, the login fails with exit `1`,
where 2.6.2 read the realm. oci-client drops such a challenge too, so no registry that works with
oci-client sends one.
