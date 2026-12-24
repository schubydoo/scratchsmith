---
default: security
---

#### `--sbom` no longer writes its default `sbom.json` through a link

Up to 2.7.1, `pack --sbom` without `--sbom-file` followed a link named `sbom.json` in the directory where it runs, and overwrote or created the file that the link leads to. Now, as a security exception, the SBOM takes the place of the link as a new file. A path that you name with `--sbom-file` or the `sbom-file` key works as before, also through a link or into a pipe. If the default `sbom.json` is a mount of its own, or its directory takes no new files, the pack now exits `1`: pass `--sbom-file sbom.json`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#link-at-the-default-sbom-path).
