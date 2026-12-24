---
default: security
---

#### syft and grype read no configuration from the directory where `pack` runs

Up to 2.7.1, a `.grype.yaml`, `.syft.yaml` or similar file in the directory where `pack` runs could change the result of `--scan-fail-on`, the content of the SBOM, and where the tools write their files. Now both tools start in a private folder, and as a security exception such a file has no effect, so a gate can fail on a finding that the file left out. `--scan-fail-on` also exits 1 if `$TMPDIR` can hold no private folder. Your own configuration still applies: in your home directory, in an XDG directory, or named by `GRYPE_CONFIG` or `SYFT_CONFIG`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#scanner-configuration-in-the-working-directory).
