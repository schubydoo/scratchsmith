---
default: security
---

#### `pack` checks each NSS module like a library

`pack` stages the NSS modules (`libnss_files.so.2`, `libnss_dns.so.2`, `libresolv.so.2`) from libc's directory by name. It followed a link at that name to any host file, such as `~/.docker/config.json`, and shipped the file in the image. Now the directory comes only from glibc's own `libc.so.6`, and each module must be a regular file and a shared object of libc's ELF class and machine. Anything else refuses the pack with exit `1`. glibc cannot load such a file, so no working lookup depended on it. To pack anyway, leave the module out with `--nss`, such as `--nss files` to drop the DNS module and `libresolv.so.2`. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#refused-without-a-deprecation-cycle).
