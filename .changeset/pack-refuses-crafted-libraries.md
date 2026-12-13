---
default: security
---

#### Refused: crafted or swapped libraries in `pack`

`pack` now fails with exit `1` on files that no normal build makes:

- an ELF whose library names or search paths are longer, or more numerous, than any loader accepts
- a library whose soname has a `..` part, which made `ldconfig` write a link elsewhere in the image, or on the host with an older `ldconfig`
- an NSS module (a glibc lookup plugin) that is not a library for libc's machine, such as a link to a host file
- a library, the loader or an `--include` file that someone replaced at its path while `pack` ran

`graph` refuses the oversized ELF too, and `lint` stops reading its names at the same limit. If an NSS module is refused, leave it out with `--nss`, such as `--nss files`. If a soname is refused, rebuild the library with a plain soname. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#refused-without-a-deprecation-cycle).
