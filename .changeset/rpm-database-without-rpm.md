---
default: patch
---

#### `--packages` reads an rpm database that does not hold the `rpm` package

Some images have the `rpm` package removed from their database. Up to 2.7.0, `--packages` took such a database for none, and by default the report, the SBOM and the scan saw no packages, with no warning. Now it names the packages that are there. An rpm database that this host's `rpm` cannot read now gives a warning by default too.
