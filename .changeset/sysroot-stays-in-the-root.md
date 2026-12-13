---
default: security
---

#### `--sysroot` no longer reaches host files through links in the root

Under `--sysroot`, every link in the root is now followed inside the root, as a chroot follows it. These cases now fail with exit `1`:

- a link at the binary, or at an `--add-binary` or `--add-file` source, whose target is not in the root (`graph` fails too)
- a relative `PT_INTERP`, the loader path written in the binary
- a package database that links out of the root, or that scratchsmith cannot list, with `sbom` or `image` in `--packages` (other `--packages` values warn)

If the database is refused, replace the link with the file it names, or make the directory readable. Otherwise, pack with `--packages none`. Also, a `$ORIGIN` in a file at the top of the root now names the root itself, not the directory beside it. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#refused-without-a-deprecation-cycle).
