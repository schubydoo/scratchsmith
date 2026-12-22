---
default: patch
---

#### No false version warning for a program that lld linked

A program can need a library version only weakly. It then starts without that version. The lld linker marks such versions, and Rust uses lld by default on x86_64 Linux. Up to 2.6.5, `pack` still warned that such a program will not start, for example a Rust program built on glibc 2.39 or newer and packed on Rocky Linux 9. It now gives no warning.
