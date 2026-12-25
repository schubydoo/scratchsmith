---
default: security
---

#### `pack` refuses a project entry that grype could read in place of the image

Through 2.7.4, with a file named in `GRYPE_CONFIG`, a `--no-build` pack that staged in the output directory itself, as with an unusable `$TMPDIR`, could let grype read an entry of the project in place of the files of the image. So `--scan-fail-on` could pass without a check of them. Now, as a security exception, such a pack with `--scan` or `--scan-fail-on` exits `1` if the project holds such an entry, where it could exit `0`, and the message names the entry. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#a-project-entry-that-grype-reads-in-place-of-the-image).
