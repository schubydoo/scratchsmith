---
default: patch
---

#### `lint` reports full RELRO for a file with only a `DT_BIND_NOW` entry

glibc resolves every symbol at the start of a program that has a `DT_BIND_NOW` entry. Through 2.7.4, `lint` read only the two newer forms of this setting, in `DT_FLAGS` and `DT_FLAGS_1`, so it reported `RELRO: partial` for a file that has just the entry. Now it reports `RELRO: full`, and `--fail-on partial-relro` passes for such a file.
