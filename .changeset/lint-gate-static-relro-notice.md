---
default: deprecated
---

#### A `lint` RELRO gate for a static musl program

Nothing makes the RELRO range of a static musl program read-only, but `--fail-on no-relro` and `--fail-on partial-relro` can pass for it. They now print a warning, with the same exit code. In 3.0, `lint` reports no RELRO for a static program without glibc or Android's libc, so these gates fail. Drop them, link the program dynamically, or link it statically with glibc 2.31 or later. For `partial-relro`, also link with `-z now`, and a static program as a static PIE. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#lint-gate-static-relro).
