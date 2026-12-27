---
default: minor
---

#### Limit the package tools in the GitHub Action

The action has a new input, `packages-confine`. It sets `--packages-confine` for a pack with `sysroot`: `auto` or `on` lets the tools that read the root's package database write only in a private directory. It needs scratchsmith v2.8.0 or later. Empty keeps the default, `off`.
