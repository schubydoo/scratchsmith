---
default: security
---

#### `verify` anchors every alternative of an identity pattern

In a `--certificate-identity-regexp` pattern such as `^a|b`, the `^` covered only the first alternative, so through 2.7.2 an identity with `b` anywhere in it passed, and `scratchsmith verify` exited `0`. Now, as a security exception, the whole pattern matches only from the start of the identity, and `verify` exits `1` if it does not. To match further in on purpose, write `^.*b`. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#an-identity-pattern-with-an-alternative-that-is-not-anchored).
