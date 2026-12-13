---
default: deprecated
---

#### An empty or blank uid in `--user` or the `user` key

An empty uid now prints a deprecation warning, for example `--user ""` or `--user :1000`. A uid of only whitespace, such as `--user " "`, also prints it. The container runtime runs an empty uid as root, so it also gets the root warning. If you use one of these, write a uid such as `65532`, or leave `user` out for the non-root default. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#deprecated-input-shapes).
