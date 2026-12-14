---
default: security
---

#### Under `--sysroot`, the stager reads the NSS modules and its other copies inside the root

Through 2.6.0, the stager opened some files under `--sysroot` through the host: the NSS modules,
the locale files, each `--add-file` source, and a library copied again past 256 held files. A
directory in the root swapped for a link to a host directory during the pack made those opens
read a host file. Now each of them stays inside the root, as the resolver's reads do. So does
the read of the root's os-release for `--packages`.
