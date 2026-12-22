---
default: patch
---

#### A program that lacks only a weak version gets no warning and passes `--smoke`

glibc's loader starts a program that lacks a library version it needs only weakly. The lld linker marks such versions, and Rust uses lld by default on x86_64 Linux. An example is a Rust program built on glibc 2.39 and packed on Rocky Linux 9. Up to 2.6.5, `pack` warned that such a program will not start, and from 2.6.0 `--smoke` failed the pack. Now it gives no warning and the smoke run passes.
