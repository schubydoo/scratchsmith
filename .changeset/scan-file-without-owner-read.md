---
default: security
---

#### The SBOM and the scan cover a file that its owner cannot read

A staged file keeps the read, write and execute bits of its source. Through 2.7.1, syft and grype left out a file whose mode gives the owner no read access, such as `0055`, and `--scan-fail-on` passed without a check of it. Now `pack` makes such a file readable while the two tools run, and then sets its mode back, so a gate can fail on a finding in it. If `pack` cannot do that, as a security exception, a pack with `--scan-fail-on` exits `1`, and a pack with `--sbom` or `--scan` alone warns. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#scan-file-without-owner-read).
