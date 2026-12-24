---
default: security
---

#### `--sbom` no longer writes its default `sbom.json` through a link

Up to 2.7.1, `pack --sbom` without `--sbom-file` followed a link named `sbom.json` in the directory where it runs, and overwrote or created the file that the link leads to. Now, as a security exception, the SBOM takes the place of the link as a new file, and a warning says so. If the directory of the link takes no new file, the pack exits `1`. A mount, a hard link, a pipe or a device at that path still gets the SBOM in place. To write through the link as before, pass `--sbom-file sbom.json`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#link-at-the-default-sbom-path).
