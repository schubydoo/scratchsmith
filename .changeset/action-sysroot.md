---
default: minor
---

#### The GitHub Action gains a `sysroot` input

The Action's new `sysroot` input passes `--sysroot`, so a CI job can pack against a pinned root, or pack an arm64 binary on an amd64 runner from an arm64 root such as `/usr/aarch64-linux-gnu`. Before, `--sysroot` went through the `args` input, which splits on whitespace, so a root path with a space could not work. Needs scratchsmith v2.4.0 or later.
