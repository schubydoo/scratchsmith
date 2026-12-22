---
default: minor
---

#### `--ca-certs` works with the `curl` of Rocky, Fedora and openSUSE

Up to 2.6.5, a `--ca-certs` image had the CA bundle only at `/etc/ssl/certs/ca-certificates.crt` and `/etc/ssl/cert.pem`. The `curl` of Rocky, Fedora and openSUSE looks at other paths, so its TLS connections failed. Now these paths link to the bundle too, so **each `--ca-certs` image gets a new digest**. If `--add-file` or `--add-binary` put a file at such a path or above it, `pack` keeps the file and warns. [Usage](https://schubydoo.github.io/scratchsmith/latest/usage/#add-ca-certificates-or-the-time-zone) lists the paths.
