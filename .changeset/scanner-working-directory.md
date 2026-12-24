---
default: security
---

#### syft and grype read no configuration from the directory where `pack` runs

Up to 2.7.1, a `.grype.yaml`, `.syft.yaml` or similar file in the directory where `pack` runs could change the result of `--scan-fail-on`, the content of the SBOM, and where the tools write their files. Now, as a security exception, such a file has no effect unless that is your home directory, so a gate can fail on a finding that the file left out. A warning names the file, and `GRYPE_CONFIG` or `SYFT_CONFIG` turns it on again. Your other configuration applies as before, except for a relative path inside a file: see [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#scanner-configuration-in-the-working-directory).
