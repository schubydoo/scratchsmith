---
default: minor
---

#### Read a `--sysroot` package database behind a link inside the root

If the root's dpkg or rpm database, or a file of it, was behind an absolute link such as `/var/lib/dpkg/status -> /srv/status`, `pack` refused it. With an explicit `sbom` or `image` in `--packages` it exited `1`, and now it exits `0`. The default only warned and named no packages. Now it names them, so a scan gate such as `--scan-fail-on` can see more packages and fail. A link whose target only this host has is still refused.
