---
default: security
---

#### `--packages` refuses a `--sysroot` database that links out of the root or cannot be listed

Under `--sysroot`, `--packages` asks this host's `dpkg-query` or `rpm` about the database under the
root, and that tool follows links the host's way. A link in the database that led out of the root,
or an absolute one, made it read the host's database or another host file, so the host's packages
could land in the report, the SBOM and the image. Scratchsmith now refuses such a database before
the tool runs. When you name `sbom` or `image` in `--packages`, the pack fails with exit `1`.
Otherwise it warns, and the report names no packages. A relative link that stays in the root, such
as Fedora's `var/lib/rpm -> ../../usr/lib/sysimage/rpm`, is read as before. The old reading listed
the host's packages, not the root's, so no working image depends on it. Replace the link with the
file it names in the root, or pack with `--packages none`. A database directory that scratchsmith
cannot list, or a directory one level down in it, is refused the same way: the check cannot see the
links in it, while the tool still opens its files by name. dpkg and rpm install these directories
readable. Make the directory readable, or pack with `--packages none`. See
[Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#refused-without-a-deprecation-cycle).
