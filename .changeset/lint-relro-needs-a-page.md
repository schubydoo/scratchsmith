---
default: security
---

#### `lint` reports RELRO only if the loader protects a page

Through 2.7.3, `lint` reported RELRO for a binary with any `PT_GNU_RELRO` entry, even one whose range is empty or too small for the loader to protect a page. Now, as a security exception, it reads only the last entry and rounds its range to pages, as glibc and musl do. A binary for which the loader protects nothing has `RELRO: none`, and `--fail-on no-relro` and `--fail-on partial-relro` exit `1` for it, where they exited `0`. Linkers do not write such a file. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#a-binary-whose-relro-entry-protects-no-page).
