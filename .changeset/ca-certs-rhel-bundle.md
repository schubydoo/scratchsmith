---
default: minor
---

#### `--ca-certs` finds the CA bundle of RHEL, Rocky, openSUSE and similar hosts

Up to 2.6.5, `pack --ca-certs` read only `/etc/ssl/certs/ca-certificates.crt`, so it failed on Rocky Linux 9 and openSUSE. It now also looks at `/etc/pki/tls/certs/ca-bundle.crt`, `/etc/ssl/certs/ca-bundle.crt`, then `/etc/ssl/ca-bundle.pem`. A `--sysroot` root of these families now gives its own bundle, not the host's. The path in the image stays the same, so a program that looks only at another path, such as the `curl` of Rocky or openSUSE, needs `--env SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt`.
