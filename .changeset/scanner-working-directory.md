---
default: security
---

#### syft and grype read no configuration from the directory where `pack` runs

Up to 2.7.1, a `.grype.yaml`, `.syft.yaml` or similar file in the directory where `pack` runs could change the result of `--scan-fail-on`, the SBOM, and where the tools write their files. Now, as a security exception, the tools read such a file only if `GRYPE_CONFIG` or `SYFT_CONFIG` names it or if it is the `.grype.yaml` or `.syft.yaml` of your home directory, and a warning names a file that is left out. Its `fail-on-severity` still counts like `--scan-fail-on`: the pack exits `1` on a finding that the file left out, on a file of the image that grype could not read, or if it cannot read that value. With an entry there whose name starts with `.syft` or `.grype`, the tools start in a private folder, so the pack can also exit `1` for a version manager's shim of a tool, or for a relative path inside a configuration in your home or XDG directory: see [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#scanner-configuration-in-the-working-directory).
