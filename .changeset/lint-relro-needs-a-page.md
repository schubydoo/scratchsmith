---
default: security
---

#### `lint` reports RELRO only if its entry leaves a page to protect

Through 2.7.3, `lint` reported RELRO for a binary with any `PT_GNU_RELRO` entry, even one whose range is empty or too small for the loader to protect a page. Now, as a security exception, it reads only the last entry and rounds both ends of its range down to a page, as the loaders of glibc and musl do. If no page is left, the report says `RELRO: none`, and `--fail-on no-relro` and `--fail-on partial-relro` exit `1`, where they could exit `0`. Linkers do not write such an entry. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#a-binary-whose-relro-entry-protects-no-page).
