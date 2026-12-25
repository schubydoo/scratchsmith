---
default: security
---

#### `pack` refuses a project entry that grype could read in place of the image

Through 2.7.4, with a file named in `GRYPE_CONFIG`, grype could read an entry of the directory where you run `pack` in place of the files of the image, so `--scan-fail-on` could pass without a check of them. Now, as a security exception, a pack with `--scan` or `--scan-fail-on` exits `1` if there is such an entry, where it could exit `0`, and the message names it. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#a-project-entry-that-grype-reads-in-place-of-the-image).
