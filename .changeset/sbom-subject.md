---
default: patch
---

#### The SBOM no longer names the temporary folder of the pack

The SBOM of a program packed by path had the staging folder in `$TMPDIR` as its subject, such as `/tmp/.tmpAbC123/rootfs`, or with `--no-build` the output directory. With `--push --sign --sbom`, that path became public. The subject is now the file name of the program in the image, such as `app`, and each file in a CycloneDX SBOM has its path in the image, also for `pack go` and `pack github`. With syft's `source.base-path`, the SBOM can still name the folder. A name that you set for syft, in `SYFT_SOURCE_NAME` or as `source.name` in its configuration, still wins for a program packed by path, and now also with `--no-build`.
