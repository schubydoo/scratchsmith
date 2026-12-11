---
default: security
---

#### `--packages` refuses a `--sysroot` database that links out of the root

Under `--sysroot`, `--packages` asks this host's `dpkg-query` or `rpm` about the database under the root, and that tool follows links the host's way. A link in the database that led out of the root, or an absolute one, made it read the host's database or another host file, so the host's packages could land in the report, the SBOM and the image. Scratchsmith now refuses such a database before the tool runs: a `sbom` or `image` that you set fails the pack, and otherwise the pack warns and names no packages. A relative link that stays in the root is read as before.

A pack with only the `report` output also no longer runs `dpkg-query -s`, whose records nothing reads, as the rpm lookup already did.
