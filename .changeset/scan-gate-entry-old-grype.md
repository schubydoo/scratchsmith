---
default: security
---

#### `--scan-fail-on` fails if a project entry changes the scan of an old grype

A grype before 0.104, or a script in its place that does not know `--from`, can read an entry that is added to the project while it runs, such as a `.grype.yaml`. Now, as a security exception, a pack with `--scan-fail-on` exits `1` if such an entry is there when that grype ends, where it exited `0` before. In other packs with `--scan` or `--sbom`, a new configuration file gives a warning. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#a-project-entry-that-grype-reads-in-place-of-the-image).
