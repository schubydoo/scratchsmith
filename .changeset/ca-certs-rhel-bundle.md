---
default: minor
---

#### `--ca-certs` finds the CA bundle of RHEL, Rocky and similar hosts

Up to 2.6.5, `pack --ca-certs` read only `/etc/ssl/certs/ca-certificates.crt`, so it failed on a host such as Rocky Linux 9, which has no file there. It now also looks at `/etc/pki/tls/certs/ca-bundle.crt`, then `/etc/ssl/certs/ca-bundle.crt`, and still puts the bundle at the same path in the image. A `--sysroot` root is searched in the same order before the host, so a root of that family now gives its own bundle and not the host's. A program that looks only at a RHEL path, such as Rocky's `curl`, needs `--env SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt`.
