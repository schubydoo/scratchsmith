---
default: security
---

#### syft and grype read no configuration from the directory where `pack` runs

Up to 2.7.1, a `.grype.yaml`, `.syft.yaml` or similar file in the directory where `pack` runs could change the result of `--scan-fail-on`, the content of the SBOM, and where the tools write their files. Now, as a security exception, the tools do not read such a file, so a gate can fail on a finding that the file left out. A warning names the file, and `GRYPE_CONFIG` or `SYFT_CONFIG` turns it on again. Only `fail-on-severity` of grype still counts, like `--scan-fail-on`, and `pack` exits `1` if it cannot read that value. Files such as `~/.grype.yaml` and `~/.syft.yaml` and the ones in an XDG directory still apply, but a relative path inside them now starts at a private folder. Write an absolute path there, or name the file in the variable: see [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#scanner-configuration-in-the-working-directory).
