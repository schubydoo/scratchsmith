---
default: patch
---

#### Find the libraries of an `--add-binary` library for each program of a musl image

An `--add-binary` program can open an `--add-binary` library too, and musl then searches the search path of that program. In a musl image, `pack` did not look at the added programs, so the library could fail to load, or the pack failed with `unresolved dependencies`. Now the image also gets the copies that each added program leads to, and `--max-size` and `--scan-fail-on` judge them too.
