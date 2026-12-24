---
default: security
---

#### syft and grype read no configuration from the directory where `pack` runs

Up to 2.7.1, a `.grype.yaml`, `.syft.yaml` or similar file in the directory where `pack` runs could change the result of `--scan-fail-on`, the SBOM, and where the tools write their files. Now, as a security exception, the tools read such a file only if `GRYPE_CONFIG` or `SYFT_CONFIG` names it, and a warning names a file that is left out. Its `fail-on-severity` still counts like `--scan-fail-on`: the pack exits `1` on a finding that the file left out, on a file of the image that grype could not read, or if it cannot read that value. A relative path inside a configuration in your home or XDG directory now starts at a private folder, so write an absolute path there: see [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#scanner-configuration-in-the-working-directory).
